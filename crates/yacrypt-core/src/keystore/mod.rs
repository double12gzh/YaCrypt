//! 密钥管理模块：目录安全校验、密钥对类型与子模块统一导出

mod bundle;
mod labels;
mod ops;
mod verify;

#[cfg(test)]
mod tests;

pub use bundle::{
    default_bundle_output_path, export_public_key_bundle, export_public_key_bundle_with_control,
    import_public_key_bundle, PreparedKeyBundleExport,
};
pub use labels::{load_key_labels, set_key_label, validate_key_label};
pub use ops::{
    change_keypair_password, change_keypair_password_with_control, decrypt_backup_with_password,
    decrypt_backup_with_password_with_control, find_keyring_entry, generate_and_store_keys_in_dir,
    generate_and_store_keys_in_dir_with_control, generate_and_store_keys_with_label,
    generate_and_store_keys_with_label_with_control, load_signing_key_with_password,
    load_signing_key_with_password_with_control, resolve_decrypt_key_arg,
    resolve_recipient_key_arg, resolve_recipient_key_target, resolve_signing_key_arg,
    scan_keystore, ResolvedRecipientKey,
};
pub use verify::{
    read_keyring_entry_public_keys, KeyVerifyReport, PermissionWarning, PreparedKeyPasswordChange,
    PreparedKeyVerify, PublicKeyDisplay, UnlockedKeyPasswordChange,
};

use crate::error::CryptError;
use ed25519_dalek::SigningKey;
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// 密钥生成结果，持有生成的密钥和相关路径
pub struct GeneratedKeys {
    pub fingerprint: String,
    pub signing_key: SigningKey,
    pub x25519_pub_path: PathBuf,
    pub x25519_enc_path: PathBuf,
    pub enc_path: PathBuf,
    pub pub_path: PathBuf,
    pub instr_path: PathBuf,
    /// 若使用自动生成口令，则返回该口令供调用方安全展示；若为用户自设口令则为 None
    pub auto_generated_password: Option<Zeroizing<String>>,
}

/// 扫描 keystore 目录得到的本地密钥对条目
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyringEntry {
    pub fingerprint: String,
    pub label: Option<String>,
    pub ed25519_pub_path: Option<PathBuf>,
    pub ed25519_enc_path: Option<PathBuf>,
    pub x25519_pub_path: Option<PathBuf>,
    pub x25519_enc_path: Option<PathBuf>,
    pub instr_path: Option<PathBuf>,
}

impl KeyringEntry {
    /// 返回简短指纹（前 12 位 + 后 8 位）用于列表展示
    pub fn short_fingerprint(&self) -> String {
        if self.fingerprint.len() >= 20 {
            format!(
                "{}…{}",
                &self.fingerprint[..12],
                &self.fingerprint[self.fingerprint.len() - 8..]
            )
        } else {
            self.fingerprint.clone()
        }
    }

    /// 返回包含可选本地别名的友好展示名（如 `[alice] A1B2C3D4E5F6…89ABCDEF`）
    pub fn display_name(&self) -> String {
        match self.label {
            Some(ref lbl) => format!("[{}] {}", lbl, self.short_fingerprint()),
            None => self.short_fingerprint(),
        }
    }
}

/// 解析生效的本地 keystore 目录，优先级：
/// 1. 显式传入的 `--keystore-dir`
/// 2. 环境变量 `YACRYPT_KEYSTORE`
/// 3. `$HOME/.yacrypt/keystore`（严禁隐式优先读取不可信的当前工作目录 `./keystore`）
/// 4. 仅在无 `HOME` 环境变量时兜底 `./keystore`
pub fn resolve_keystore_dir(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        if !p.as_os_str().is_empty() {
            return p.to_path_buf();
        }
    }
    if let Some(env_dir) = std::env::var_os("YACRYPT_KEYSTORE") {
        if !env_dir.is_empty() {
            return PathBuf::from(env_dir);
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home).join(".yacrypt").join("keystore");
        }
    }
    PathBuf::from("keystore")
}

fn ensure_secure_dir_0700(dir: &Path) -> Result<(), CryptError> {
    use std::os::unix::fs::DirBuilderExt;

    if let Ok(meta) = fs::symlink_metadata(dir) {
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Refusing to use symlink as keystore directory: {}", dir.display()),
            )
            .into());
        }
        if !ft.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Keystore path is not a directory: {}", dir.display()),
            )
            .into());
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        return Ok(());
    }

    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Refusing to use non-regular directory as keystore: {}", dir.display()),
        )
        .into());
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// 创建并收紧 keystore 目录权限为 `0700`（拒绝符号链接，新建时即按 `0700` 创建，若父目录为 `.yacrypt` 亦强制收紧为 `0700`）
pub fn ensure_keystore_dir(keystore_dir: &Path) -> Result<(), CryptError> {
    if let Some(parent) = keystore_dir.parent() {
        if parent.file_name().and_then(|s| s.to_str()) == Some(".yacrypt") {
            ensure_secure_dir_0700(parent)?;
        }
    }
    ensure_secure_dir_0700(keystore_dir)?;
    Ok(())
}

/// 校验 X25519 公钥是否为具有贡献性的高阶点（拒绝全零及 8 阶扭曲低阶点 L-1）
pub fn is_contributory_x25519_pubkey(pub_bytes: &[u8; 32]) -> bool {
    let probe = StaticSecret::from([1u8; 32]);
    let pk = X25519PublicKey::from(*pub_bytes);
    probe.diffie_hellman(&pk).was_contributory()
}

/// 判断参数是否显式具有密钥文件路径特征（包含路径分隔符或以 `.asc` / `.enc` 结尾），防止工作目录同名裸文件遮蔽密钥环别名
pub(crate) fn is_explicit_key_path_syntax(arg: &str) -> bool {
    let lower = arg.to_ascii_lowercase();
    arg.contains('/') || arg.contains('\\') || lower.ends_with(".asc") || lower.ends_with(".enc")
}

fn extract_standard_key_backup_filename_fp<'a>(path: &'a Path, prefix: &str) -> Option<&'a str> {
    path.file_name()
        .and_then(|s| s.to_str())
        .and_then(|fname| fname.strip_prefix(prefix))
        .and_then(|rest| rest.strip_suffix(".asc.enc"))
        .filter(|fp| fp.len() == 64 && fp.chars().all(|c| c.is_ascii_hexdigit()))
}

/// 严格校验 SGPGv1 私钥备份的封闭 AAD（必须精确包含 `fp` 与 `type`，且当文件名符合标准命名时与文件名 64 位指纹一致）
pub(crate) fn validate_key_backup_aad<F>(
    aad_map: &BTreeMap<String, String>,
    expected_type: &str,
    enc_path: &Path,
    filename_prefix: &str,
    wrong_type_err: F,
) -> Result<String, CryptError>
where
    F: FnOnce(&str) -> CryptError,
{
    match aad_map.get("type").map(String::as_str) {
        Some(t) if t == expected_type => {}
        Some(other) => return Err(wrong_type_err(other)),
        None => {
            return Err(CryptError::Format(format!(
                "Missing required 'type={}' in key backup AAD",
                expected_type
            )));
        }
    }
    let Some(fp_raw) = aad_map.get("fp") else {
        return Err(CryptError::Format("Missing required 'fp' in key backup AAD".into()));
    };
    if fp_raw.len() != 64 || !fp_raw.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(CryptError::Format(
            "Invalid 'fp' in key backup AAD: expected 64 hex characters".into(),
        ));
    }
    if aad_map.len() != 2 {
        return Err(CryptError::Format(
            "Unexpected extra fields in SGPGv1 key backup AAD (expected only 'fp' and 'type')"
                .into(),
        ));
    }
    if let Some(file_fp) = extract_standard_key_backup_filename_fp(enc_path, filename_prefix) {
        if !file_fp.eq_ignore_ascii_case(fp_raw) {
            return Err(CryptError::Key(format!(
                "Key backup filename fingerprint ({}) does not match authenticated AAD fingerprint ({})",
                file_fp.to_uppercase(),
                fp_raw.to_uppercase()
            )));
        }
    }
    Ok(fp_raw.to_uppercase())
}
