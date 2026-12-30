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
    utils::sanitize_for_terminal,
    workflow::preflight_expect_key_backup_type,
    SigningKey,
};
use zeroize::Zeroizing;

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

/// 提示口令并解锁 Ed25519 签名私钥（交互式 TTY 遇到口令错误允许最多 3 次重试，带 Argon2id 进度条与 SIGINT 取消）
pub(super) fn prompt_and_load_signing_key(
    sk_path: &Path,
) -> Result<SigningKey, Box<dyn std::error::Error>> {
    prompt_private_key_password_with_retries("Enter signing private key password", |pass| {
        run_with_cli_progress_symmetric(|ctrl| {
            load_signing_key_with_password_with_control(sk_path, pass, ctrl)
        })
    })
}

/// 交互式询问是否自动生成备份口令（默认高熵自动生成），否则读取用户确认口令
pub(super) fn prompt_backup_password_choice(
) -> Result<Option<Zeroizing<String>>, Box<dyn std::error::Error>> {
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
