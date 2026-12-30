//! 公钥 Bech32m 规范读取、只读密钥备份完好性与口令演练自检（`key-verify`）及两阶段口令轮换

use super::{
    find_keyring_entry, is_contributory_x25519_pubkey, validate_key_backup_aad, KeyringEntry,
};
use crate::constants::{
    DEFAULT_ARGON_M_COST_KIB, DEFAULT_ARGON_P_COST, DEFAULT_ARGON_T_COST, MAX_KEY_BACKUP_BYTES,
    MAX_KEY_TEXT_BYTES, SALT_LEN, XNONCE_LEN,
};
use crate::crypto::{
    decrypt_with_aad, derive_key_locked, encrypt_with_aad, pack_encrypted_blob,
    unpack_encrypted_blob_ref, validate_argon2_params,
};
use crate::error::CryptError;
use crate::progress::{OperationControl, ProgressStage};
use crate::pubkey::{
    decode_ed25519_pubkey_str, decode_x25519_pubkey_str, encode_ed25519_pubkey,
    encode_x25519_pubkey,
};
use crate::secret::LockedArray;
use crate::utils::{
    compute_fingerprint, parse_aad_map, read_regular_bytes_bounded, read_regular_string_bounded,
    sanitize_for_terminal, validate_password_length, write_file_atomic_strict,
};
use chacha20poly1305::aead::OsRng;
use ed25519_dalek::SigningKey;
use pkcs8::DecodePrivateKey;
use rand::RngCore;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// 本地密钥对的规范 Bech32m 公钥展示信息（兼容只读转换遗留 Base64 `.asc`）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeyDisplay {
    pub fingerprint: String,
    pub label: Option<String>,
    pub x25519_bech32: Option<String>,
    pub ed25519_bech32: Option<String>,
}

/// 读取并校验密钥环条目的 X25519 / Ed25519 公钥，统一以规范 Bech32m (`ycxpub1...` / `ycedpub1...`) 返回
pub fn read_keyring_entry_public_keys(
    entry: &KeyringEntry,
) -> Result<PublicKeyDisplay, CryptError> {
    let x25519_bech32 = match entry.x25519_pub_path {
        Some(ref p) => {
            let text = read_regular_string_bounded(
                p,
                MAX_KEY_TEXT_BYTES,
                "X25519 public key file not found",
            )?;
            let raw = decode_x25519_pubkey_str(&text)?;
            Some(encode_x25519_pubkey(&raw))
        }
        None => None,
    };

    let ed25519_bech32 = match entry.ed25519_pub_path {
        Some(ref p) => {
            let text = read_regular_string_bounded(
                p,
                MAX_KEY_TEXT_BYTES,
                "Ed25519 public key file not found",
            )?;
            let raw = decode_ed25519_pubkey_str(&text)?;
            let computed_fp = compute_fingerprint(&raw);
            if !computed_fp.eq_ignore_ascii_case(&entry.fingerprint) {
                return Err(CryptError::Key(format!(
                    "Ed25519 public key '{}' fingerprint ({}) does not match expected ({})",
                    sanitize_for_terminal(&p.display().to_string()),
                    computed_fp,
                    entry.fingerprint
                )));
            }
            Some(encode_ed25519_pubkey(&raw))
        }
        None => None,
    };

    Ok(PublicKeyDisplay {
        fingerprint: entry.fingerprint.clone(),
        label: entry.label.clone(),
        x25519_bech32,
        ed25519_bech32,
    })
}

/// 单项只读权限基线告警（不修改磁盘权限，仅报告宽松权限项与建议模式）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionWarning {
    pub path: PathBuf,
    pub actual_mode: u32,
    pub expected_mode: u32,
}

/// 密钥备份只读完好性与口令演练自检报告
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyVerifyReport {
    pub fingerprint: String,
    pub label: Option<String>,
    pub keystore_dir_mode: u32,
    pub keystore_dir_strict: bool,
    pub ed25519_priv_mode: u32,
    pub x25519_priv_mode: u32,
    pub ed25519_pub_verified: bool,
    pub x25519_pub_verified: bool,
    pub ed25519_argon2: (u32, u32, u32),
    pub x25519_argon2: (u32, u32, u32),
    pub permission_warnings: Vec<PermissionWarning>,
}

fn check_regular_private_backup(
    role: &str,
    path: &Path,
    present_in_scan: bool,
    display_name: &str,
) -> Result<u32, CryptError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "Refusing to operate on symlink {} key backup: {}",
                        role,
                        path.display()
                    ),
                )
                .into());
            }
            if !meta.file_type().is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "Refusing to operate on non-regular {} key backup: {}",
                        role,
                        path.display()
                    ),
                )
                .into());
            }
            Ok(meta.permissions().mode() & 0o777)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !present_in_scan => {
            Err(CryptError::Key(format!(
                "Missing {} encrypted private key backup for {}",
                role, display_name
            )))
        }
        Err(e) => Err(e.into()),
    }
}

struct LoadedKeypairBackups {
    entry: KeyringEntry,
    ed_enc_path: PathBuf,
    x_enc_path: PathBuf,
    ed_raw: Vec<u8>,
    x_raw: Vec<u8>,
    ed_priv_mode: u32,
    x_priv_mode: u32,
    ed_argon2: (u32, u32, u32),
    x_argon2: (u32, u32, u32),
    expected_ed_pub: Option<[u8; 32]>,
    expected_x_pub: Option<[u8; 32]>,
}

fn load_and_validate_keypair_backups(
    keystore_dir: &Path,
    selector: &str,
) -> Result<LoadedKeypairBackups, CryptError> {
    let entry = find_keyring_entry(keystore_dir, selector)?;
    let disp = entry.display_name();
    let ed_enc_path = entry
        .ed25519_enc_path
        .clone()
        .unwrap_or_else(|| keystore_dir.join(format!("private_{}.asc.enc", entry.fingerprint)));
    let x_enc_path = entry.x25519_enc_path.clone().unwrap_or_else(|| {
        keystore_dir.join(format!("x25519_private_{}.asc.enc", entry.fingerprint))
    });

    let ed_priv_mode = check_regular_private_backup(
        "Ed25519",
        &ed_enc_path,
        entry.ed25519_enc_path.is_some(),
        &disp,
    )?;
    let x_priv_mode = check_regular_private_backup(
        "X25519",
        &x_enc_path,
        entry.x25519_enc_path.is_some(),
        &disp,
    )?;

    let ed_raw = read_regular_bytes_bounded(
        &ed_enc_path,
        MAX_KEY_BACKUP_BYTES,
        "Ed25519 private key backup missing",
    )?;
    let x_raw = read_regular_bytes_bounded(
        &x_enc_path,
        MAX_KEY_BACKUP_BYTES,
        "X25519 private key backup missing",
    )?;

    let ed_blob = unpack_encrypted_blob_ref(&ed_raw)
        .map_err(|e| CryptError::Format(format!("Invalid Ed25519 key backup format: {}", e)))?;
    let x_blob = unpack_encrypted_blob_ref(&x_raw)
        .map_err(|e| CryptError::Format(format!("Invalid X25519 key backup format: {}", e)))?;
    validate_argon2_params(ed_blob.mem_kib, ed_blob.t_cost, ed_blob.p_cost)
        .map_err(CryptError::Format)?;
    validate_argon2_params(x_blob.mem_kib, x_blob.t_cost, x_blob.p_cost)
        .map_err(CryptError::Format)?;

    let ed_aad_map = parse_aad_map(ed_blob.aad)
        .map_err(|e| CryptError::Format(format!("Invalid Ed25519 key backup AAD: {}", e)))?;
    let x_aad_map = parse_aad_map(x_blob.aad)
        .map_err(|e| CryptError::Format(format!("Invalid X25519 key backup AAD: {}", e)))?;

    let ed_fp =
        validate_key_backup_aad(&ed_aad_map, "ed25519", &ed_enc_path, "private_", |other| {
            CryptError::Key(format!(
                "Ed25519 key backup AAD type mismatch: got '{}'",
                sanitize_for_terminal(other)
            ))
        })?;
    let x_fp =
        validate_key_backup_aad(&x_aad_map, "x25519", &x_enc_path, "x25519_private_", |other| {
            CryptError::Key(format!(
                "X25519 key backup AAD type mismatch: got '{}'",
                sanitize_for_terminal(other)
            ))
        })?;
    if ed_fp != entry.fingerprint || x_fp != entry.fingerprint {
        return Err(CryptError::Key("Key backup AAD fingerprint mismatch".into()));
    }

    let expected_ed_pub = match entry.ed25519_pub_path {
        Some(ref p) => {
            let text =
                read_regular_string_bounded(p, MAX_KEY_TEXT_BYTES, "Ed25519 pubkey missing")?;
            let raw = decode_ed25519_pubkey_str(&text)?;
            if compute_fingerprint(&raw) != entry.fingerprint {
                return Err(CryptError::Key(format!(
                    "Ed25519 public key '{}' fingerprint does not match keyring fingerprint",
                    sanitize_for_terminal(&p.display().to_string())
                )));
            }
            Some(raw)
        }
        None => None,
    };

    let expected_x_pub = match entry.x25519_pub_path {
        Some(ref p) => {
            let text = read_regular_string_bounded(p, MAX_KEY_TEXT_BYTES, "X25519 pubkey missing")?;
            Some(decode_x25519_pubkey_str(&text)?)
        }
        None => None,
    };

    let ed_argon2 = (ed_blob.mem_kib, ed_blob.t_cost, ed_blob.p_cost);
    let x_argon2 = (x_blob.mem_kib, x_blob.t_cost, x_blob.p_cost);

    Ok(LoadedKeypairBackups {
        entry,
        ed_enc_path,
        x_enc_path,
        ed_raw,
        x_raw,
        ed_priv_mode,
        x_priv_mode,
        ed_argon2,
        x_argon2,
        expected_ed_pub,
        expected_x_pub,
    })
}

fn unlock_both_private_keys_with_control(
    loaded: &LoadedKeypairBackups,
    password: &str,
    ctrl: &mut OperationControl<'_>,
) -> Result<(Zeroizing<Vec<u8>>, LockedArray<32>), CryptError> {
    ctrl.check_cancelled()?;
    ctrl.report(ProgressStage::DerivingKey, 0, 0);
    let ed_blob = unpack_encrypted_blob_ref(&loaded.ed_raw)
        .map_err(|e| CryptError::Format(format!("Invalid Ed25519 key backup format: {}", e)))?;
    let x_blob = unpack_encrypted_blob_ref(&loaded.x_raw)
        .map_err(|e| CryptError::Format(format!("Invalid X25519 key backup format: {}", e)))?;

    let ed_key =
        derive_key_locked(password, ed_blob.salt, ed_blob.mem_kib, ed_blob.t_cost, ed_blob.p_cost)?;
    ctrl.check_cancelled()?;
    let ed_plain = decrypt_with_aad(&ed_key, ed_blob.nonce, ed_blob.ciphertext, ed_blob.aad)
        .map_err(|_| {
            CryptError::PrivateKeyUnlockFailed(
                "Failed to unlock Ed25519 private key — wrong password or corrupted backup".into(),
            )
        })?;
    drop(ed_key);

    let sk = SigningKey::from_pkcs8_der(&ed_plain)
        .map_err(|e| CryptError::Key(format!("Invalid Ed25519 PKCS#8 DER payload: {}", e)))?;
    let vk_bytes = sk.verifying_key().to_bytes();
    if compute_fingerprint(&vk_bytes) != loaded.entry.fingerprint {
        return Err(CryptError::Key("Decrypted Ed25519 key does not match fingerprint".into()));
    }
    if let Some(ref exp_ed) = loaded.expected_ed_pub {
        if vk_bytes != *exp_ed {
            return Err(CryptError::Key(
                "Decrypted Ed25519 private key does not match public_<FP>.asc".into(),
            ));
        }
    }
    drop(sk);

    ctrl.check_cancelled()?;
    let x_key =
        derive_key_locked(password, x_blob.salt, x_blob.mem_kib, x_blob.t_cost, x_blob.p_cost)?;
    ctrl.check_cancelled()?;
    let x_plain =
        decrypt_with_aad(&x_key, x_blob.nonce, x_blob.ciphertext, x_blob.aad).map_err(|_| {
            CryptError::PrivateKeyUnlockFailed(
                "Failed to unlock X25519 private key — wrong password or corrupted backup".into(),
            )
        })?;
    drop(x_key);

    if x_plain.len() != 32 {
        return Err(CryptError::Key("Invalid X25519 private key payload length".into()));
    }
    let mut x_sec_locked = LockedArray::<32>::new_zeroed()?;
    x_sec_locked.copy_from_slice(&x_plain);
    drop(x_plain);

    let derived_x_pub = X25519PublicKey::from(&StaticSecret::from(*x_sec_locked)).to_bytes();
    if !is_contributory_x25519_pubkey(&derived_x_pub) {
        return Err(CryptError::Key(
            "Decrypted X25519 private key yields non-contributory public key".into(),
        ));
    }
    if let Some(ref exp_x) = loaded.expected_x_pub {
        if derived_x_pub != *exp_x {
            return Err(CryptError::Key(
                "Decrypted X25519 private key does not match x25519_public_<FP>.asc".into(),
            ));
        }
    }

    ctrl.check_cancelled()?;
    Ok((ed_plain, x_sec_locked))
}

/// 只读密钥备份完好性与口令演练预检句柄：
/// - `prepare` 在输口令前检查 keystore 目录权限（`0700`）、私钥备份权限（`0600`）、双容器头与封闭 AAD；
/// - `execute(&self, password)` 全程只读在锁页内存中解锁双私钥并核验公钥/指纹一致性，立即 `zeroize`（支持口令输错重试）。
pub struct PreparedKeyVerify {
    loaded: LoadedKeypairBackups,
    keystore_dir_mode: u32,
    keystore_dir_strict: bool,
    permission_warnings: Vec<PermissionWarning>,
}

impl PreparedKeyVerify {
    pub fn prepare(keystore_dir: &Path, selector: &str) -> Result<Self, CryptError> {
        let dir_meta = fs::symlink_metadata(keystore_dir)?;
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Keystore path is not a regular directory: {}", keystore_dir.display()),
            )
            .into());
        }
        let keystore_dir_mode = dir_meta.permissions().mode() & 0o777;
        // 与私钥文件 `(mode & !0o600) == 0` 语义一致：允许 owner-only 只读目录（如 `0500`）视作无组/其他权限泄露的严格模式
        let keystore_dir_strict = (keystore_dir_mode & !0o700) == 0;

        let loaded = load_and_validate_keypair_backups(keystore_dir, selector)?;
        let mut permission_warnings = Vec::new();

        if let Some(parent) = keystore_dir.parent() {
            if parent.file_name().and_then(|s| s.to_str()) == Some(".yacrypt") {
                if let Ok(pm) = fs::symlink_metadata(parent) {
                    if pm.file_type().is_symlink() || !pm.file_type().is_dir() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!(
                                "Refusing to use symlink/non-directory .yacrypt parent: {}",
                                parent.display()
                            ),
                        )
                        .into());
                    }
                    let pmode = pm.permissions().mode() & 0o777;
                    if (pmode & !0o700) != 0 {
                        permission_warnings.push(PermissionWarning {
                            path: parent.to_path_buf(),
                            actual_mode: pmode,
                            expected_mode: 0o700,
                        });
                    }
                }
            }
        }
        if !keystore_dir_strict {
            permission_warnings.push(PermissionWarning {
                path: keystore_dir.to_path_buf(),
                actual_mode: keystore_dir_mode,
                expected_mode: 0o700,
            });
        }
        if (loaded.ed_priv_mode & !0o600) != 0 {
            permission_warnings.push(PermissionWarning {
                path: loaded.ed_enc_path.clone(),
                actual_mode: loaded.ed_priv_mode,
                expected_mode: 0o600,
            });
        }
        if (loaded.x_priv_mode & !0o600) != 0 {
            permission_warnings.push(PermissionWarning {
                path: loaded.x_enc_path.clone(),
                actual_mode: loaded.x_priv_mode,
                expected_mode: 0o600,
            });
        }
        let labels_path = keystore_dir.join("labels.tsv");
        if let Ok(lm) = fs::symlink_metadata(&labels_path) {
            if lm.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Refusing symlink labels.tsv in keystore: {}", labels_path.display()),
                )
                .into());
            }
            let lmode = lm.permissions().mode() & 0o777;
            if (lmode & !0o600) != 0 {
                permission_warnings.push(PermissionWarning {
                    path: labels_path,
                    actual_mode: lmode,
                    expected_mode: 0o600,
                });
            }
        }

        Ok(Self { loaded, keystore_dir_mode, keystore_dir_strict, permission_warnings })
    }

    pub fn fingerprint(&self) -> &str {
        &self.loaded.entry.fingerprint
    }

    pub fn display_name(&self) -> String {
        self.loaded.entry.display_name()
    }

    /// 在内存中执行双私钥解锁与公钥/指纹一致性核验（全程零落盘，返回前自动 `zeroize` 全部私钥材料）
    pub fn execute(&self, password: &str) -> Result<KeyVerifyReport, CryptError> {
        let mut ctrl = OperationControl::none();
        self.execute_with_control(password, &mut ctrl)
    }

    /// 在内存中执行双私钥解锁与公钥/指纹一致性核验（支持两次 Argon2id 之间协作取消）
    pub fn execute_with_control(
        &self,
        password: &str,
        ctrl: &mut OperationControl<'_>,
    ) -> Result<KeyVerifyReport, CryptError> {
        let (ed_plain, x_sec_locked) =
            unlock_both_private_keys_with_control(&self.loaded, password, ctrl)?;
        drop(ed_plain);
        drop(x_sec_locked);

        Ok(KeyVerifyReport {
            fingerprint: self.loaded.entry.fingerprint.clone(),
            label: self.loaded.entry.label.clone(),
            keystore_dir_mode: self.keystore_dir_mode,
            keystore_dir_strict: self.keystore_dir_strict,
            ed25519_priv_mode: self.loaded.ed_priv_mode,
            x25519_priv_mode: self.loaded.x_priv_mode,
            ed25519_pub_verified: self.loaded.expected_ed_pub.is_some(),
            x25519_pub_verified: self.loaded.expected_x_pub.is_some(),
            ed25519_argon2: self.loaded.ed_argon2,
            x25519_argon2: self.loaded.x_argon2,
            permission_warnings: self.permission_warnings.clone(),
        })
    }
}

/// 两阶段密钥对备份口令轮换句柄（先验证当前旧口令再提示输入两遍新口令，且不重复执行旧口令 Argon2id）
pub struct PreparedKeyPasswordChange {
    loaded: LoadedKeypairBackups,
}

/// 已用旧口令在锁页内存中解锁待重加密的双私钥句柄（若用户取消输入新口令，析构时自动 `zeroize`）
pub struct UnlockedKeyPasswordChange {
    fingerprint: String,
    ed_enc_path: PathBuf,
    x_enc_path: PathBuf,
    ed_old_raw: Vec<u8>,
    ed_plain: Zeroizing<Vec<u8>>,
    x_sec_locked: LockedArray<32>,
}

impl PreparedKeyPasswordChange {
    pub fn prepare(keystore_dir: &Path, selector: &str) -> Result<Self, CryptError> {
        let loaded = load_and_validate_keypair_backups(keystore_dir, selector)?;
        Ok(Self { loaded })
    }

    pub fn display_name(&self) -> String {
        self.loaded.entry.display_name()
    }

    /// 验证当前旧口令并在内存中解锁双私钥（借用 `&self`，支持旧口令输错重试）
    pub fn unlock_with_old_password(
        &self,
        old_password: &str,
    ) -> Result<UnlockedKeyPasswordChange, CryptError> {
        let mut ctrl = OperationControl::none();
        self.unlock_with_old_password_with_control(old_password, &mut ctrl)
    }

    /// 验证当前旧口令并在内存中解锁双私钥（支持两次 Argon2id 之间协作取消）
    pub fn unlock_with_old_password_with_control(
        &self,
        old_password: &str,
        ctrl: &mut OperationControl<'_>,
    ) -> Result<UnlockedKeyPasswordChange, CryptError> {
        let (ed_plain, x_sec_locked) =
            unlock_both_private_keys_with_control(&self.loaded, old_password, ctrl)?;
        Ok(UnlockedKeyPasswordChange {
            fingerprint: self.loaded.entry.fingerprint.clone(),
            ed_enc_path: self.loaded.ed_enc_path.clone(),
            x_enc_path: self.loaded.x_enc_path.clone(),
            ed_old_raw: self.loaded.ed_raw.clone(),
            ed_plain,
            x_sec_locked,
        })
    }
}

impl UnlockedKeyPasswordChange {
    /// 使用新口令以随机 salt/nonce 与 RFC 9106 默认成本同步原子重加密双私钥备份（第二步失败尽力回滚首文件）
    pub fn finish_rotation(self, new_password: &str) -> Result<String, CryptError> {
        let mut ctrl = OperationControl::none();
        self.finish_rotation_with_control(new_password, &mut ctrl)
    }

    /// 使用新口令同步原子重加密双私钥备份（支持两次 Argon2id 之间与落盘前协作取消，取消时原私钥文件完好无损）
    pub fn finish_rotation_with_control(
        self,
        new_password: &str,
        ctrl: &mut OperationControl<'_>,
    ) -> Result<String, CryptError> {
        ctrl.check_cancelled()?;
        validate_password_length(new_password)?;
        ctrl.report(ProgressStage::DerivingKey, 0, 0);

        let mem_kib = DEFAULT_ARGON_M_COST_KIB;
        let t_cost = DEFAULT_ARGON_T_COST;
        let p_cost = DEFAULT_ARGON_P_COST;
        let canonical_ed_aad = format!("fp={}|type=ed25519", self.fingerprint);
        let canonical_x_aad = format!("fp={}|type=x25519", self.fingerprint);

        let mut new_ed_salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut new_ed_salt);
        let mut new_ed_nonce = [0u8; XNONCE_LEN];
        OsRng.fill_bytes(&mut new_ed_nonce);
        let new_ed_key = derive_key_locked(new_password, &new_ed_salt, mem_kib, t_cost, p_cost)?;
        ctrl.check_cancelled()?;
        let new_ed_ct = encrypt_with_aad(
            &new_ed_key,
            &new_ed_nonce,
            &self.ed_plain,
            canonical_ed_aad.as_bytes(),
        )?;
        drop(new_ed_key);
        let new_ed_packed = pack_encrypted_blob(
            mem_kib,
            t_cost,
            p_cost,
            &new_ed_salt,
            &new_ed_nonce,
            canonical_ed_aad.as_bytes(),
            &new_ed_ct,
        )?;

        ctrl.check_cancelled()?;
        let mut new_x_salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut new_x_salt);
        let mut new_x_nonce = [0u8; XNONCE_LEN];
        OsRng.fill_bytes(&mut new_x_nonce);
        let new_x_key = derive_key_locked(new_password, &new_x_salt, mem_kib, t_cost, p_cost)?;
        ctrl.check_cancelled()?;
        let new_x_ct = encrypt_with_aad(
            &new_x_key,
            &new_x_nonce,
            &*self.x_sec_locked,
            canonical_x_aad.as_bytes(),
        )?;
        drop(new_x_key);
        let new_x_packed = pack_encrypted_blob(
            mem_kib,
            t_cost,
            p_cost,
            &new_x_salt,
            &new_x_nonce,
            canonical_x_aad.as_bytes(),
            &new_x_ct,
        )?;

        ctrl.check_cancelled()?;
        ctrl.report(ProgressStage::Committing, 0, 0);
        write_file_atomic_strict(&self.ed_enc_path, &new_ed_packed)?;
        if let Err(e) = write_file_atomic_strict(&self.x_enc_path, &new_x_packed) {
            let _ = write_file_atomic_strict(&self.ed_enc_path, &self.ed_old_raw);
            return Err(e.into());
        }

        Ok(self.fingerprint)
    }
}
