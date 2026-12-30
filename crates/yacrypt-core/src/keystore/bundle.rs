//! Ed25519 自签名绑定的合并公钥包导出与导入校验

use super::{
    ensure_keystore_dir, find_keyring_entry, is_contributory_x25519_pubkey,
    load_signing_key_with_password_with_control, scan_keystore, set_key_label,
    validate_key_backup_aad, validate_key_label,
};
use crate::constants::{MAX_KEY_BACKUP_BYTES, MAX_KEY_TEXT_BYTES};
use crate::crypto::{unpack_encrypted_blob_ref, validate_argon2_params};
use crate::error::CryptError;
use crate::progress::{OperationControl, ProgressStage};
use crate::pubkey::{
    decode_ed25519_pubkey_str, decode_x25519_pubkey_str, encode_ed25519_pubkey,
    encode_x25519_pubkey,
};
use crate::utils::{
    compute_fingerprint, parse_aad_map, preflight_check_output_path,
    preflight_check_output_path_against, read_regular_bytes_bounded, read_regular_string_bounded,
    sanitize_for_terminal, write_file_atomic_strict, write_file_atomic_strict_with_options,
    write_file_strict_with_options,
};
use base64::{engine::general_purpose, Engine as _};
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

pub(super) const BUNDLE_HEADER: &str = "-----BEGIN YACRYPT PUBLIC KEY BUNDLE V1-----";
pub(super) const BUNDLE_FOOTER: &str = "-----END YACRYPT PUBLIC KEY BUNDLE V1-----";
const BUNDLE_SIGN_DOMAIN: &[u8] = b"yacrypt-keybundle-v1:";

pub(super) fn build_bundle_signing_payload(
    ed25519_pub: &[u8; 32],
    x25519_pub: &[u8; 32],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(BUNDLE_SIGN_DOMAIN.len() + 64);
    msg.extend_from_slice(BUNDLE_SIGN_DOMAIN);
    msg.extend_from_slice(ed25519_pub);
    msg.extend_from_slice(x25519_pub);
    msg
}

/// 默认公钥包导出文件名：`yacrypt_pubkey_<前16位指纹>.asc`
pub fn default_bundle_output_path(fingerprint: &str) -> PathBuf {
    let short = if fingerprint.len() >= 16 { &fingerprint[..16] } else { fingerprint };
    PathBuf::from(format!("yacrypt_pubkey_{}.asc", short))
}

/// 两阶段自签名合并公钥包导出事务句柄：
/// - 阶段 1 (`prepare` / `prepare_to_stdout`) 在提示口令前一次性完成密钥环解析、双公钥校验、L-1 低阶点检查、Ed25519 私钥备份头校验及全量防自覆盖预检；
/// - 阶段 2 (`execute` / `execute_attempt` / `execute_to_string_attempt`) 仅接收口令解锁 Ed25519 私钥并签发导出内容（支持失败重试）。
pub struct PreparedKeyBundleExport {
    fingerprint: String,
    display_name: String,
    ed_enc_path: PathBuf,
    ed_pub: [u8; 32],
    x_pub: [u8; 32],
    out_path: Option<PathBuf>,
    force: bool,
}

impl PreparedKeyBundleExport {
    fn prepare_inner(
        keystore_dir: &Path,
        selector: &str,
        out_spec: Option<Option<&Path>>,
        force: bool,
    ) -> Result<Self, CryptError> {
        let entry = find_keyring_entry(keystore_dir, selector)?;
        let ed_pub_path = entry.ed25519_pub_path.as_ref().ok_or_else(|| {
            CryptError::Key(format!("Missing Ed25519 public key for {}", entry.display_name()))
        })?;
        let x_pub_path = entry.x25519_pub_path.as_ref().ok_or_else(|| {
            CryptError::Key(format!("Missing X25519 public key for {}", entry.display_name()))
        })?;
        let ed_enc_path = entry.ed25519_enc_path.as_ref().ok_or_else(|| {
            CryptError::Key(format!(
                "Cannot sign public key bundle for {}: Ed25519 private key backup is not in local keystore",
                entry.display_name()
            ))
        })?;

        let out_path = match out_spec {
            Some(explicit) => {
                let target = match explicit {
                    Some(p) => p.to_path_buf(),
                    None => default_bundle_output_path(&entry.fingerprint),
                };
                let mut protected: Vec<&Path> =
                    vec![ed_pub_path.as_path(), x_pub_path.as_path(), ed_enc_path.as_path()];
                if let Some(ref x_enc_path) = entry.x25519_enc_path {
                    protected.push(x_enc_path.as_path());
                }
                if let Some(ref instr_path) = entry.instr_path {
                    protected.push(instr_path.as_path());
                }
                preflight_check_output_path_against(&protected, &target, force)?;
                Some(target)
            }
            None => None,
        };

        // 前置校验 Ed25519 签名私钥备份格式、Argon2 参数与封闭 AAD
        let ed_enc_bytes = read_regular_bytes_bounded(
            ed_enc_path,
            MAX_KEY_BACKUP_BYTES,
            "Ed25519 signing key file not found",
        )?;
        let blob = unpack_encrypted_blob_ref(&ed_enc_bytes)
            .map_err(|s| CryptError::Format(format!("Invalid signing key blob format: {}", s)))?;
        validate_argon2_params(blob.mem_kib, blob.t_cost, blob.p_cost)
            .map_err(CryptError::Format)?;
        let aad_map = parse_aad_map(blob.aad)
            .map_err(|s| CryptError::Format(format!("Invalid signing key AAD: {}", s)))?;
        let aad_fp =
            validate_key_backup_aad(&aad_map, "ed25519", ed_enc_path, "private_", |other| {
                CryptError::Key(format!(
                    "Expected Ed25519 signing key (private_<FP>.asc.enc), got key type '{}'",
                    sanitize_for_terminal(other)
                ))
            })?;
        if !aad_fp.eq_ignore_ascii_case(&entry.fingerprint) {
            return Err(CryptError::Key("Ed25519 private key backup fingerprint mismatch".into()));
        }

        let ed_text = read_regular_string_bounded(
            ed_pub_path,
            MAX_KEY_TEXT_BYTES,
            "Ed25519 public key missing",
        )?;
        let ed_pub = decode_ed25519_pubkey_str(&ed_text)?;

        let x_text = read_regular_string_bounded(
            x_pub_path,
            MAX_KEY_TEXT_BYTES,
            "X25519 public key missing",
        )?;
        let x_pub = decode_x25519_pubkey_str(&x_text)?;

        if !is_contributory_x25519_pubkey(&x_pub) {
            return Err(CryptError::Key(
                "Refusing to export non-contributory / low-order X25519 public key".into(),
            ));
        }

        let computed_fp = compute_fingerprint(&ed_pub);
        if !computed_fp.eq_ignore_ascii_case(&entry.fingerprint) {
            return Err(CryptError::Key("Ed25519 public key fingerprint mismatch".into()));
        }

        Ok(Self {
            fingerprint: computed_fp,
            display_name: entry.display_name(),
            ed_enc_path: ed_enc_path.clone(),
            ed_pub,
            x_pub,
            out_path,
            force,
        })
    }

    /// 执行免口令前置校验并返回待签发文件导出句柄。
    pub fn prepare(
        keystore_dir: &Path,
        selector: &str,
        out: Option<&Path>,
        force: bool,
    ) -> Result<Self, CryptError> {
        Self::prepare_inner(keystore_dir, selector, Some(out), force)
    }

    /// 执行免口令前置校验并返回面向标准输出 (`-o -`) 的内存签发导出句柄（零文件落盘）。
    pub fn prepare_to_stdout(keystore_dir: &Path, selector: &str) -> Result<Self, CryptError> {
        Self::prepare_inner(keystore_dir, selector, None, false)
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    pub fn output_path(&self) -> Option<&Path> {
        self.out_path.as_deref()
    }

    /// 使用口令解锁 Ed25519 私钥并生成自签名合并公钥包文本（可安全重试，不落盘）。
    pub fn execute_to_string_attempt(
        &self,
        password: &str,
    ) -> Result<(String, String), CryptError> {
        let mut ctrl = OperationControl::none();
        self.execute_to_string_attempt_with_control(password, &mut ctrl)
    }

    /// 使用口令解锁 Ed25519 私钥并生成自签名合并公钥包文本（支持 Argon2id 后协作取消）。
    pub fn execute_to_string_attempt_with_control(
        &self,
        password: &str,
        ctrl: &mut OperationControl<'_>,
    ) -> Result<(String, String), CryptError> {
        let signing_key =
            load_signing_key_with_password_with_control(&self.ed_enc_path, password, ctrl)?;
        if signing_key.verifying_key().to_bytes() != self.ed_pub {
            return Err(CryptError::Key(
                "Ed25519 private key does not match public key file in keystore".into(),
            ));
        }

        let payload = build_bundle_signing_payload(&self.ed_pub, &self.x_pub);
        let sig = signing_key.sign(&payload);

        let bundle_text = format!(
            "{hdr}\n\
            fingerprint={fp}\n\
            ed25519_pub={ed}\n\
            x25519_pub={x}\n\
            binding_sig={sig}\n\
            {ftr}\n",
            hdr = BUNDLE_HEADER,
            fp = self.fingerprint,
            ed = general_purpose::STANDARD.encode(self.ed_pub),
            x = general_purpose::STANDARD.encode(self.x_pub),
            sig = general_purpose::STANDARD.encode(sig.to_bytes()),
            ftr = BUNDLE_FOOTER,
        );
        Ok((self.fingerprint.clone(), bundle_text))
    }

    /// 使用口令解锁 Ed25519 私钥并写入自签名合并公钥包文件（借用 `&self`，支持口令失败重试）。
    pub fn execute_attempt(&self, password: &str) -> Result<(String, PathBuf), CryptError> {
        let mut ctrl = OperationControl::none();
        self.execute_attempt_with_control(password, &mut ctrl)
    }

    /// 使用口令解锁 Ed25519 私钥并写入自签名合并公钥包文件（支持 Argon2id 后及落盘前协作取消）。
    pub fn execute_attempt_with_control(
        &self,
        password: &str,
        ctrl: &mut OperationControl<'_>,
    ) -> Result<(String, PathBuf), CryptError> {
        let out_path = self.out_path.as_ref().ok_or_else(|| {
            CryptError::Format("Stdout export handle has no target output file path".into())
        })?;
        let (fp, bundle_text) = self.execute_to_string_attempt_with_control(password, ctrl)?;
        ctrl.check_cancelled()?;
        ctrl.report(ProgressStage::Committing, 0, 0);
        write_file_strict_with_options(out_path, bundle_text.as_bytes(), self.force)?;
        Ok((fp, out_path.clone()))
    }

    /// 消费预检句柄，使用口令解锁 Ed25519 私钥并写入自签名合并公钥包。
    pub fn execute(self, password: &str) -> Result<(String, PathBuf), CryptError> {
        self.execute_attempt(password)
    }
}

/// 合并导出 Ed25519 + X25519 公钥包，并使用自有 Ed25519 私钥签署自绑定证明（严守 M-3：绝不包含本地别名或身份信息）
pub fn export_public_key_bundle(
    keystore_dir: &Path,
    selector: &str,
    password: &str,
    out: Option<&Path>,
    force: bool,
) -> Result<(String, PathBuf), CryptError> {
    PreparedKeyBundleExport::prepare(keystore_dir, selector, out, force)?.execute(password)
}

/// 合并导出自签名公钥包（支持 Argon2id 后与落盘前协作取消）
pub fn export_public_key_bundle_with_control(
    keystore_dir: &Path,
    selector: &str,
    password: &str,
    out: Option<&Path>,
    force: bool,
    ctrl: &mut OperationControl<'_>,
) -> Result<(String, PathBuf), CryptError> {
    ctrl.check_cancelled()?;
    PreparedKeyBundleExport::prepare(keystore_dir, selector, out, force)?
        .execute_attempt_with_control(password, ctrl)
}

/// 验证并导入合并公钥包（强制验证 Ed25519 对 X25519 公钥的自签名绑定与 L-1 低阶点检查）
pub fn import_public_key_bundle(
    keystore_dir: &Path,
    bundle_path: &Path,
    label: Option<&str>,
    force: bool,
) -> Result<String, CryptError> {
    let raw = read_regular_string_bounded(
        bundle_path,
        MAX_KEY_TEXT_BYTES,
        "Public key bundle file not found",
    )?;

    let clean_label = match label.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_lbl) => Some(validate_key_label(raw_lbl)?),
        None => None,
    };

    let lines: Vec<&str> = raw.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if lines.len() < 6
        || lines.first() != Some(&BUNDLE_HEADER)
        || lines.last() != Some(&BUNDLE_FOOTER)
    {
        return Err(CryptError::Format(
            "Invalid public key bundle armor: missing BEGIN/END YACRYPT PUBLIC KEY BUNDLE V1 markers"
                .into(),
        ));
    }

    let mut fields: BTreeMap<&str, &str> = BTreeMap::new();
    for line in &lines[1..lines.len() - 1] {
        let (k, v) = line.split_once('=').ok_or_else(|| {
            CryptError::Format(format!("Malformed bundle line: {}", sanitize_for_terminal(line)))
        })?;
        if !matches!(k, "fingerprint" | "ed25519_pub" | "x25519_pub" | "binding_sig") {
            return Err(CryptError::Format(format!(
                "Unsupported field in bundle: {}",
                sanitize_for_terminal(k)
            )));
        }
        if fields.insert(k, v).is_some() {
            return Err(CryptError::Format(format!(
                "Duplicate field in bundle: {}",
                sanitize_for_terminal(k)
            )));
        }
    }

    let fp_str = fields
        .get("fingerprint")
        .ok_or_else(|| CryptError::Format("Bundle missing 'fingerprint'".into()))?;
    if fp_str.len() != 64 || !fp_str.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(CryptError::Format("Bundle 'fingerprint' must be 64 hex characters".into()));
    }
    let fp = fp_str.to_uppercase();

    let ed_raw = general_purpose::STANDARD
        .decode(
            fields
                .get("ed25519_pub")
                .ok_or_else(|| CryptError::Format("Bundle missing 'ed25519_pub'".into()))?,
        )
        .map_err(|e| CryptError::Format(format!("Invalid bundle ed25519_pub Base64: {}", e)))?;
    let ed_pub: [u8; 32] = ed_raw
        .try_into()
        .map_err(|_| CryptError::Key("Invalid bundle Ed25519 public key length".into()))?;

    let x_raw = general_purpose::STANDARD
        .decode(
            fields
                .get("x25519_pub")
                .ok_or_else(|| CryptError::Format("Bundle missing 'x25519_pub'".into()))?,
        )
        .map_err(|e| CryptError::Format(format!("Invalid bundle x25519_pub Base64: {}", e)))?;
    let x_pub: [u8; 32] = x_raw
        .try_into()
        .map_err(|_| CryptError::Key("Invalid bundle X25519 public key length".into()))?;

    let sig_raw = general_purpose::STANDARD
        .decode(
            fields
                .get("binding_sig")
                .ok_or_else(|| CryptError::Format("Bundle missing 'binding_sig'".into()))?,
        )
        .map_err(|e| CryptError::Format(format!("Invalid bundle binding_sig Base64: {}", e)))?;
    let sig_bytes: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| CryptError::Key("Invalid bundle Ed25519 signature length".into()))?;

    let vk = VerifyingKey::from_bytes(&ed_pub)
        .map_err(|e| CryptError::Key(format!("Invalid Ed25519 public key in bundle: {}", e)))?;
    if vk.is_weak() {
        return Err(CryptError::Key(
            "Refusing to import weak / small-order Ed25519 public key".into(),
        ));
    }
    let actual_fp = compute_fingerprint(&ed_pub);
    if actual_fp != fp {
        return Err(CryptError::Key(format!(
            "Bundle fingerprint mismatch: header claims {}, actual SHA-256 is {}",
            fp, actual_fp
        )));
    }
    if !is_contributory_x25519_pubkey(&x_pub) {
        return Err(CryptError::Key(
            "Refusing to import non-contributory / low-order X25519 public key (L-1)".into(),
        ));
    }

    let payload = build_bundle_signing_payload(&ed_pub, &x_pub);
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(&payload, &sig).map_err(|_| {
        CryptError::SignatureFailed(
            "Public key bundle self-signature verification FAILED — X25519 key is not authentically bound to Ed25519 identity"
                .into(),
        )
    })?;

    if let Some(ref lbl) = clean_label {
        let active = scan_keystore(keystore_dir)?;
        if let Some(other) = active.iter().find(|e| {
            e.fingerprint != fp
                && e.label
                    .as_ref()
                    .is_some_and(|existing_lbl| existing_lbl.eq_ignore_ascii_case(lbl))
        }) {
            return Err(CryptError::InvalidLabel(format!(
                "Label '{}' is already assigned to key {}",
                lbl, other.fingerprint
            )));
        }
    }

    let pub_path = keystore_dir.join(format!("public_{}.asc", fp));
    let x_pub_path = keystore_dir.join(format!("x25519_public_{}.asc", fp));
    let ed_priv_path = keystore_dir.join(format!("private_{}.asc.enc", fp));
    let x_priv_path = keystore_dir.join(format!("x25519_private_{}.asc.enc", fp));
    let has_local_priv =
        fs::symlink_metadata(&ed_priv_path).is_ok() || fs::symlink_metadata(&x_priv_path).is_ok();
    if has_local_priv {
        let existing_x_text = read_regular_string_bounded(
            &x_pub_path,
            MAX_KEY_TEXT_BYTES,
            "Local X25519 public key file missing while local private key backup exists",
        )
        .map_err(|e| {
            CryptError::Key(format!(
                "Refusing to overwrite local keypair {}'s public keys while local private key backup exists (cannot verify existing x25519_public_{}.asc: {})",
                fp, fp, e
            ))
        })?;
        let existing_x_bytes = decode_x25519_pubkey_str(&existing_x_text).map_err(|e| {
            CryptError::Key(format!(
                "Refusing to overwrite local keypair {}'s public keys while local private key backup exists (corrupted existing x25519_public_{}.asc: {})",
                fp, fp, e
            ))
        })?;
        if existing_x_bytes.as_slice() != x_pub.as_slice() {
            return Err(CryptError::Key(format!(
                "Refusing to overwrite local keypair {}'s X25519 public key with a different key while local private key backup exists",
                fp
            )));
        }
    }

    if fs::symlink_metadata(keystore_dir).is_ok() {
        preflight_check_output_path(Some(bundle_path), &pub_path, force)?;
        preflight_check_output_path(Some(bundle_path), &x_pub_path, force)?;
    }
    ensure_keystore_dir(keystore_dir)?;
    preflight_check_output_path(Some(bundle_path), &pub_path, force)?;
    preflight_check_output_path(Some(bundle_path), &x_pub_path, force)?;

    let had_pub = fs::symlink_metadata(&pub_path).is_ok();
    let old_pub = if had_pub {
        read_regular_bytes_bounded(&pub_path, MAX_KEY_TEXT_BYTES, "Public key missing").ok()
    } else {
        None
    };
    let had_x_pub = fs::symlink_metadata(&x_pub_path).is_ok();
    let old_x_pub = if had_x_pub {
        read_regular_bytes_bounded(&x_pub_path, MAX_KEY_TEXT_BYTES, "X25519 public key missing")
            .ok()
    } else {
        None
    };

    write_file_atomic_strict_with_options(
        &pub_path,
        encode_ed25519_pubkey(&ed_pub).as_bytes(),
        force,
    )?;
    if let Err(e) = write_file_atomic_strict_with_options(
        &x_pub_path,
        encode_x25519_pubkey(&x_pub).as_bytes(),
        force,
    ) {
        if let Some(prev) = old_pub {
            let _ = write_file_atomic_strict(&pub_path, &prev);
        } else if !had_pub {
            let _ = fs::remove_file(&pub_path);
        }
        return Err(e.into());
    }

    if let Some(ref lbl) = clean_label {
        if let Err(e) = set_key_label(keystore_dir, &fp, Some(lbl)) {
            if let Some(prev) = old_pub {
                let _ = write_file_atomic_strict(&pub_path, &prev);
            } else if !had_pub {
                let _ = fs::remove_file(&pub_path);
            }
            if let Some(prev_x) = old_x_pub {
                let _ = write_file_atomic_strict(&x_pub_path, &prev_x);
            } else if !had_x_pub {
                let _ = fs::remove_file(&x_pub_path);
            }
            return Err(e);
        }
    }

    Ok(fp)
}
