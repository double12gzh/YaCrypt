//! CLI 终端交互、密钥选择、口令提示与输出转义辅助函数

use super::progress::run_with_cli_progress_symmetric;
use dialoguer::{Confirm, Password, Select};
use std::{
    io::{self, IsTerminal},
    path::{Path, PathBuf},
};
use yacrypt_core::{
    constants::{MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH},
    error::CryptError,
    keystore::{
        load_signing_key_with_password_with_control, resolve_signing_key_arg, scan_keystore,
        validate_key_label, GeneratedKeys, KeyringEntry,
    },
    password::generate_auto_password,
    utils::{sanitize_for_terminal, validate_password_length},
    workflow::preflight_expect_key_backup_type,
    SigningKey,
};
use zeroize::{Zeroize, Zeroizing};

pub(super) const MAX_PASSWORD_ATTEMPTS: usize = 3;

pub(super) fn is_interactive_tty() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

pub(super) fn safe_path(path: &Path) -> String {
    sanitize_for_terminal(&path.display().to_string())
}

pub(super) fn select_keyring_entry_interactively<F>(
    keystore_dir: &Path,
    prompt: &str,
    empty_err: &str,
    predicate: F,
) -> Result<KeyringEntry, Box<dyn std::error::Error>>
where
    F: Fn(&KeyringEntry) -> bool,
{
    let candidates: Vec<KeyringEntry> =
        scan_keystore(keystore_dir)?.into_iter().filter(predicate).collect();
    if candidates.is_empty() {
        return Err(empty_err.into());
    }
    let items: Vec<String> =
        candidates.iter().map(|e| sanitize_for_terminal(&e.display_name())).collect();
    let idx = Select::new().with_prompt(prompt).items(&items).default(0).interact()?;
    Ok(candidates.into_iter().nth(idx).unwrap())
}

pub(super) fn preflight_validate_new_label(
    keystore_dir: &Path,
    label: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(raw) = label.map(str::trim).filter(|s| !s.is_empty()) {
        let clean = validate_key_label(raw)?;
        let active_entries = scan_keystore(keystore_dir)?;
        if let Some(other) = active_entries.iter().find(|entry| {
            entry.label.as_deref().map(|lbl| lbl.eq_ignore_ascii_case(&clean)).unwrap_or(false)
        }) {
            return Err(format!(
                "Label '{}' is already assigned to key {}",
                clean, other.fingerprint
            )
            .into());
        }
    }
    Ok(())
}

/// 提示用户输入并确认密码，在首次输入后立即校验长度（字符数 >= 12，字节数 <= 1024），避免不合规口令白输第二次确认
pub fn prompt_password_confirm(prompt: &str) -> Option<Zeroizing<String>> {
    loop {
        let p = Zeroizing::new(Password::new().with_prompt(prompt).interact().ok()?);

        if p.chars().count() < MIN_PASSWORD_LENGTH {
            eprintln!("Password too short; must be >= {} chars", MIN_PASSWORD_LENGTH);
            continue;
        }
        if p.len() > MAX_PASSWORD_LENGTH {
            eprintln!("Password too long; must be <= {} bytes", MAX_PASSWORD_LENGTH);
            continue;
        }

        let confirm =
            Zeroizing::new(Password::new().with_prompt("Confirm password").interact().ok()?);
        if *p != *confirm {
            eprintln!("Passwords mismatched");
            continue;
        }
        return Some(p);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PasswordRetryPolicy {
    /// 仅在私钥备份解锁失败（`PrivateKeyUnlockFailed`）时重试；
    /// 若私钥已解锁成功但外层 `.pubenc` 密文 AEAD/CTX 失败（选错解密私钥或密文篡改），严禁误导性重输口令。
    PrivateKeyUnlock,
    /// 仅在对称口令文件 AEAD/CTX 认证失败（`AuthenticationFailed`）时重试。
    SymmetricAuth,
}

fn prompt_password_with_policy<T, F>(
    prompt: &str,
    policy: PasswordRetryPolicy,
    mut attempt_fn: F,
) -> Result<T, Box<dyn std::error::Error>>
where
    F: FnMut(&str) -> Result<T, CryptError>,
{
    let max_attempts = if is_interactive_tty() { MAX_PASSWORD_ATTEMPTS } else { 1 };
    for attempt in 1..=max_attempts {
        let pass = Zeroizing::new(Password::new().with_prompt(prompt).interact()?);
        match attempt_fn(&pass) {
            Ok(val) => return Ok(val),
            Err(err)
                if attempt < max_attempts
                    && matches!(
                        (policy, &err),
                        (
                            PasswordRetryPolicy::PrivateKeyUnlock,
                            CryptError::PrivateKeyUnlockFailed(_)
                        ) | (
                            PasswordRetryPolicy::SymmetricAuth,
                            CryptError::AuthenticationFailed(_)
                        )
                    ) =>
            {
                eprintln!(
                    "❌ {} ({} attempt(s) remaining)",
                    sanitize_for_terminal(&err.to_string()),
                    max_attempts - attempt
                );
            }
            Err(err) => return Err(Box::new(err)),
        }
    }
    unreachable!("loop always returns on attempt == max_attempts")
}

/// 在交互式 TTY 下针对私钥解锁口令错误（`PrivateKeyUnlockFailed`）提供最多 3 次即刻重试；
/// 对选错解密私钥/密文被篡改（`AuthenticationFailed`）或非 TTY 立即报错不误导重试。
pub(super) fn prompt_private_key_password_with_retries<T, F>(
    prompt: &str,
    attempt_fn: F,
) -> Result<T, Box<dyn std::error::Error>>
where
    F: FnMut(&str) -> Result<T, CryptError>,
{
    prompt_password_with_policy(prompt, PasswordRetryPolicy::PrivateKeyUnlock, attempt_fn)
}

/// 在交互式 TTY 下针对纯口令对称解密认证失败（`AuthenticationFailed`）提供最多 3 次即刻重试；非 TTY 严格单次尝试
pub(super) fn prompt_symmetric_password_with_retries<T, F>(
    prompt: &str,
    attempt_fn: F,
) -> Result<T, Box<dyn std::error::Error>>
where
    F: FnMut(&str) -> Result<T, CryptError>,
{
    prompt_password_with_policy(prompt, PasswordRetryPolicy::SymmetricAuth, attempt_fn)
}

/// 提示用户输入纯口令对称加密口令（直接回车可确认自动生成 64 字符高熵强口令），返回 `(口令, 是否自动生成)`
pub(super) fn prompt_symmetric_password_or_auto(
) -> Result<(Zeroizing<String>, bool), Box<dyn std::error::Error>> {
    loop {
        let p = Zeroizing::new(
            Password::new()
                .with_prompt("Enter encryption password (leave empty to auto-generate)")
                .allow_empty_password(true)
                .interact()?,
        );
        if p.is_empty() && is_interactive_tty() {
            let auto_gen = Confirm::new()
                .with_prompt("Auto-generate a 64-char high-entropy encryption password?")
                .default(true)
                .interact()?;
            if auto_gen {
                return Ok((generate_auto_password()?, true));
            }
            continue;
        }
        if p.chars().count() < MIN_PASSWORD_LENGTH {
            eprintln!("Password too short; must be >= {} chars", MIN_PASSWORD_LENGTH);
            continue;
        }
        if p.len() > MAX_PASSWORD_LENGTH {
            eprintln!("Password too long; must be <= {} bytes", MAX_PASSWORD_LENGTH);
            continue;
        }
        let confirm = Zeroizing::new(Password::new().with_prompt("Confirm password").interact()?);
        if *p != *confirm {
            eprintln!("Passwords mismatched");
            continue;
        }
        return Ok((p, false));
    }
}

/// 前置校验指定口令文件描述符的有效性（拒绝 `stdout`/`stderr`、越界、未打开或目录 FD），不读取字节也不关闭 FD
pub(super) fn preflight_validate_passphrase_fd(fd: u32) -> Result<i32, Box<dyn std::error::Error>> {
    if fd == 1 || fd == 2 {
        return Err(format!(
            "Refusing to read passphrase from fd {} (stdout/stderr); use fd 0 (stdin) or a readable fd >= 3",
            fd
        )
        .into());
    }
    let raw_fd = i32::try_from(fd)
        .map_err(|_| format!("Invalid file descriptor for --passphrase-fd: {}", fd))?;

    #[cfg(unix)]
    {
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `fstat` writes to valid `st` for the given integer fd and returns -1 on error (e.g. EBADF).
        if unsafe { libc::fstat(raw_fd, st.as_mut_ptr()) } != 0 {
            let io_err = io::Error::last_os_error();
            return Err(format!("Cannot read passphrase from fd {}: {}", fd, io_err).into());
        }
        // SAFETY: `fstat` succeeded so `st` is initialized.
        let st = unsafe { st.assume_init() };
        if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            return Err(format!("Refusing to read passphrase from directory fd {}", fd).into());
        }
        Ok(raw_fd)
    }

    #[cfg(not(unix))]
    {
        let _ = raw_fd;
        Err("--passphrase-fd is only supported on Unix platforms".into())
    }
}

/// 从指定的已打开文件描述符非交互读取单行口令（至 `\n` 或 EOF，自动剥离尾随 `\r\n`/`\n`，
/// 严格限长 `MAX_PASSWORD_LENGTH`、拒绝 stdout/stderr/目录/NUL/非法 UTF-8，全程 `Zeroizing` 包装且不关闭 FD）
pub(super) fn read_passphrase_from_fd(
    fd: u32,
    enforce_min_len: bool,
) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let raw_fd = preflight_validate_passphrase_fd(fd)?;

    #[cfg(unix)]
    {
        let mut raw = Zeroizing::new(Vec::<u8>::with_capacity(MAX_PASSWORD_LENGTH + 2));
        let mut byte = 0u8;
        loop {
            // SAFETY: reads 1 byte from `raw_fd` into valid stack slot `byte`.
            let n = unsafe { libc::read(raw_fd, (&mut byte as *mut u8).cast::<libc::c_void>(), 1) };
            if n == 0 {
                break;
            }
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                byte.zeroize();
                return Err(format!("Failed to read passphrase from fd {}: {}", fd, err).into());
            }
            let b = byte;
            byte.zeroize();
            if b == b'\n' {
                break;
            }
            if b == 0 {
                return Err(format!("Passphrase from fd {} contains forbidden NUL byte", fd).into());
            }
            // 允许末尾至多 1 字节 `\r`（稍后剥离），超出即立刻终止防内存耗尽
            if raw.len() > MAX_PASSWORD_LENGTH {
                return Err(format!(
                    "Passphrase from fd {} exceeds maximum allowed length ({} bytes)",
                    fd, MAX_PASSWORD_LENGTH
                )
                .into());
            }
            raw.push(b);
        }

        if raw.last() == Some(&b'\r') {
            if let Some(mut cr) = raw.pop() {
                cr.zeroize();
            }
        }
        if raw.len() > MAX_PASSWORD_LENGTH {
            return Err(format!(
                "Passphrase from fd {} exceeds maximum allowed length ({} bytes)",
                fd, MAX_PASSWORD_LENGTH
            )
            .into());
        }

        let pass = match String::from_utf8(std::mem::take(&mut *raw)) {
            Ok(s) => Zeroizing::new(s),
            Err(e) => {
                let mut bad = e.into_bytes();
                bad.zeroize();
                return Err(format!("Passphrase from fd {} is not valid UTF-8", fd).into());
            }
        };

        if pass.is_empty() {
            return Err(format!("Passphrase read from fd {} is empty", fd).into());
        }
        if enforce_min_len {
            validate_password_length(&pass)?;
        }
        Ok(pass)
    }

    #[cfg(not(unix))]
    {
        let _ = (raw_fd, enforce_min_len);
        Err("--passphrase-fd is only supported on Unix platforms".into())
    }
}

/// 通过 `--passphrase-fd`（单次非交互）或交互式 TTY（最多 3 次口令重试）解锁私钥
pub(super) fn unlock_private_key_with_source<T, F>(
    prompt: &str,
    passphrase_fd: Option<u32>,
    mut attempt_fn: F,
) -> Result<T, Box<dyn std::error::Error>>
where
    F: FnMut(&str) -> Result<T, CryptError>,
{
    if let Some(fd) = passphrase_fd {
        let pass = read_passphrase_from_fd(fd, false)?;
        return attempt_fn(&pass).map_err(|e| Box::new(e) as Box<dyn std::error::Error>);
    }
    prompt_private_key_password_with_retries(prompt, attempt_fn)
}

/// 通过 `--passphrase-fd`（单次非交互）或交互式 TTY（最多 3 次认证重试）解密纯口令对称文件
pub(super) fn unlock_symmetric_with_source<T, F>(
    prompt: &str,
    passphrase_fd: Option<u32>,
    mut attempt_fn: F,
) -> Result<T, Box<dyn std::error::Error>>
where
    F: FnMut(&str) -> Result<T, CryptError>,
{
    if let Some(fd) = passphrase_fd {
        let pass = read_passphrase_from_fd(fd, false)?;
        return attempt_fn(&pass).map_err(|e| Box::new(e) as Box<dyn std::error::Error>);
    }
    prompt_symmetric_password_with_retries(prompt, attempt_fn)
}

/// 提示口令（或从 `--passphrase-fd` 读取）并解锁 Ed25519 签名私钥
pub(super) fn prompt_and_load_signing_key(
    sk_path: &Path,
    passphrase_fd: Option<u32>,
) -> Result<SigningKey, Box<dyn std::error::Error>> {
    unlock_private_key_with_source("Enter signing private key password", passphrase_fd, |pass| {
        run_with_cli_progress_symmetric(|ctrl| {
            load_signing_key_with_password_with_control(sk_path, pass, ctrl)
        })
    })
}

/// 交互式询问是否自动生成备份口令（或从 `--passphrase-fd` 读取 >=12 字符口令）
pub(super) fn resolve_backup_password_choice(
    passphrase_fd: Option<u32>,
) -> Result<Option<Zeroizing<String>>, Box<dyn std::error::Error>> {
    if let Some(fd) = passphrase_fd {
        return Ok(Some(read_passphrase_from_fd(fd, true)?));
    }
    let auto_backup_pass = Confirm::new()
        .with_prompt("Auto-generate backup encryption password?")
        .default(true)
        .interact()?;

    if auto_backup_pass {
        Ok(None)
    } else {
        match prompt_password_confirm("Enter backup encryption password") {
            Some(x) => Ok(Some(x)),
            None => Err("Failed to read backup password".into()),
        }
    }
}

/// 解析纯口令对称加密口令来源：`--auto-password` > `--passphrase-fd` > 交互式输入/回车自动生成
pub(super) fn resolve_symmetric_encrypt_password(
    auto_password: bool,
    passphrase_fd: Option<u32>,
) -> Result<(Zeroizing<String>, bool), Box<dyn std::error::Error>> {
    if auto_password {
        return Ok((generate_auto_password()?, true));
    }
    if let Some(fd) = passphrase_fd {
        return Ok((read_passphrase_from_fd(fd, true)?, false));
    }
    prompt_symmetric_password_or_auto()
}

/// 打印自动生成口令（若启用）与本地别名提示
pub(super) fn print_generated_keys_notice(keys: &GeneratedKeys, label: Option<&str>) {
    if let Some(ref backup_pass) = keys.auto_generated_password {
        println!("✅ Backup password generated:");
        println!("   {}", backup_pass.as_str());
        println!("   ⚠️  IMPORTANT: Save this password securely! You will need it to decrypt your private key backup.");
    }
    if let Some(lbl) = label.map(str::trim).filter(|s| !s.is_empty()) {
        println!(
            "🏷️  Local key label: [{}] (stored only in local 0600 keystore index)",
            sanitize_for_terminal(lbl)
        );
    }
}

pub(super) fn resolve_optional_signing_key_with<F>(
    keystore_dir: &Path,
    sign_key: Option<&str>,
    select_interactive: F,
) -> Result<Option<PathBuf>, Box<dyn std::error::Error>>
where
    F: FnOnce() -> Result<KeyringEntry, Box<dyn std::error::Error>>,
{
    let sk_path = match sign_key {
        None => return Ok(None),
        Some(raw) if raw.trim().is_empty() => {
            let entry = select_interactive()?;
            let Some(path) = entry.ed25519_enc_path else {
                return Ok(None);
            };
            path
        }
        Some(sk_arg) => resolve_signing_key_arg(keystore_dir, sk_arg)?,
    };
    preflight_expect_key_backup_type(&sk_path, "ed25519", "Signing key")?;
    Ok(Some(sk_path))
}

pub(super) fn resolve_optional_signing_key(
    keystore_dir: &Path,
    sign_key: Option<&str>,
) -> Result<Option<PathBuf>, Box<dyn std::error::Error>> {
    resolve_optional_signing_key_with(keystore_dir, sign_key, || {
        if !is_interactive_tty() {
            return Err(
                "Missing value for --sign-key <path|label|fingerprint>; specify one or run on an interactive TTY"
                    .into(),
            );
        }
        select_keyring_entry_interactively(
            keystore_dir,
            "Select own Ed25519 signing key",
            "No Ed25519 signing private keys found in keystore",
            |e| e.ed25519_enc_path.is_some(),
        )
    })
}

pub(super) fn sgpg_non_file_guidance(input: &Path, version: u8, blob_type: Option<&str>) -> String {
    let safe_in = safe_path(input);
    match blob_type {
        Some("ed25519") => format!(
            "'{}' is an encrypted Ed25519 signing private key backup (SGPGv{} type=ed25519), not an encrypted data file. To export raw PKCS#8 DER, run: yacrypt decrypt-private-key {}",
            safe_in, version, safe_in
        ),
        Some("x25519") => format!(
            "'{}' is an encrypted X25519 decryption private key backup (SGPGv{} type=x25519), not an encrypted data file. Pass it via '--private-key {}' when decrypting a .pubenc file.",
            safe_in, version, safe_in
        ),
        Some(other) => format!(
            "Refusing to decrypt SGPGv{} container '{}' with type='{}' as a regular file (expected type=file)",
            version,
            safe_in,
            sanitize_for_terminal(other)
        ),
        None => format!(
            "Invalid SGPGv{} container '{}': missing 'type=file' domain tag in AAD",
            version, safe_in
        ),
    }
}
