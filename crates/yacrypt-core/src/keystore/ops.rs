//! 密钥对生成、扫描、选择器解析、DER 导出与口令轮换

use super::{
    ensure_keystore_dir, is_explicit_key_path_syntax, load_key_labels, set_key_label,
    validate_key_backup_aad, validate_key_label, GeneratedKeys, KeyringEntry,
};
use crate::constants::{
    DEFAULT_ARGON_M_COST_KIB, DEFAULT_ARGON_P_COST, DEFAULT_ARGON_T_COST, MAX_KEY_BACKUP_BYTES,
    MAX_KEY_TEXT_BYTES, SALT_LEN, XNONCE_LEN,
};
use crate::crypto::{
    decrypt_with_aad, derive_key_locked, encrypt_with_aad, pack_encrypted_blob,
    unpack_encrypted_blob_ref,
};
use crate::error::CryptError;
use crate::pubkey::{
    decode_x25519_pubkey_str, encode_ed25519_pubkey, encode_x25519_pubkey, is_inline_bech32_pubkey,
};
use crate::secret::LockedArray;
use crate::utils::{
    compute_fingerprint, default_der_output_path, parse_aad_map, preflight_check_output_path,
    read_regular_bytes_bounded, read_regular_string_bounded, sanitize_for_terminal,
    validate_password_length, write_file_atomic_strict, write_file_strict,
    write_file_strict_with_options,
};
use base64::{engine::general_purpose, Engine as _};
use chacha20poly1305::aead::OsRng;
use ed25519_dalek::{SigningKey, VerifyingKey};
use pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rand::RngCore;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

/// 在指定 keystore 目录下生成 Ed25519 签名密钥对与 X25519 加密密钥对。
///
/// - 当 `password` 为 `Some(pass)` 时校验口令长度并使用用户口令；
/// - 当 `password` 为 `None` 时自动生成 48 字节 URL-safe Base64 高熵随机口令并随结果返回；
/// - 先在内存中完成全部 Argon2id 密钥派生与私钥加密，全部成功后再一次性写入 `keystore_dir`（0700），
///   杜绝中途失败或崩溃留下孤儿公钥 (H-2)。
pub fn generate_and_store_keys_in_dir(
    keystore_dir: &Path,
    password: Option<&str>,
) -> Result<GeneratedKeys, CryptError> {
    if let Some(pw) = password {
        validate_password_length(pw)?;
    }

    // 1. 在页隔离锁页内存中生成 Ed25519 签名密钥对
    let mut secret_bytes = LockedArray::<32>::new_zeroed()?;
    OsRng.fill_bytes(&mut *secret_bytes);
    let signing_key = SigningKey::from_bytes(&secret_bytes);
    drop(secret_bytes);
    let verifying_key: VerifyingKey = signing_key.verifying_key();

    // Export PKCS#8 encoded private key (DER, SecretDocument drops with zeroize)
    let pkcs8_doc = signing_key
        .to_pkcs8_der()
        .map_err(|e| CryptError::Key(format!("PKCS#8 encoding failed: {}", e)))?;
    let pkcs8_der = pkcs8_doc.as_bytes();

    // compute fingerprint on Ed25519 public key bytes
    let pub_bytes = verifying_key.to_bytes();
    let fingerprint = compute_fingerprint(&pub_bytes);

    // 2. 在页隔离锁页内存中生成 X25519 加密密钥对
    let x25519_secret = StaticSecret::random_from_rng(OsRng);
    let x25519_public = X25519PublicKey::from(&x25519_secret);
    let x25519_public_bytes = x25519_public.to_bytes();
    let x25519_secret_bytes = LockedArray::<32>::from_array(x25519_secret.to_bytes())?;
    drop(x25519_secret);

    // 3. 准备备份口令
    let (backup_pass, auto_generated_password): (Zeroizing<String>, Option<Zeroizing<String>>) =
        match password {
            Some(user_pw) => (Zeroizing::new(user_pw.to_owned()), None),
            None => {
                let mut rnd = LockedArray::<48>::new_zeroed()?;
                OsRng.fill_bytes(&mut *rnd);
                let auto_pw = Zeroizing::new(general_purpose::URL_SAFE_NO_PAD.encode(*rnd));
                drop(rnd);
                (auto_pw.clone(), Some(auto_pw))
            }
        };

    // Argon2 params
    let mem_kib = DEFAULT_ARGON_M_COST_KIB;
    let t_cost = DEFAULT_ARGON_T_COST;
    let p_cost = DEFAULT_ARGON_P_COST;

    // 4. 在内存中派生锁页密钥并加密两把私钥。AAD 仅绑定指纹与密钥类型；不再写入姓名/邮箱摘要 (M-3)
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let mut nonce = [0u8; XNONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

    let sym_key = derive_key_locked(&backup_pass, &salt, mem_kib, t_cost, p_cost)?;
    let aad_str = format!("fp={}|type=ed25519", fingerprint);
    let aad_bytes = aad_str.as_bytes();
    let ciphertext = encrypt_with_aad(&sym_key, &nonce, pkcs8_der, aad_bytes)?;
    drop(sym_key);
    let blob = pack_encrypted_blob(mem_kib, t_cost, p_cost, &salt, &nonce, aad_bytes, &ciphertext)?;

    let mut x25519_salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut x25519_salt);
    let mut x25519_nonce = [0u8; XNONCE_LEN];
    OsRng.fill_bytes(&mut x25519_nonce);

    let x25519_sym_key = derive_key_locked(&backup_pass, &x25519_salt, mem_kib, t_cost, p_cost)?;
    let x25519_aad_str = format!("fp={}|type=x25519", fingerprint);
    let x25519_aad_bytes = x25519_aad_str.as_bytes();
    let x25519_ciphertext =
        encrypt_with_aad(&x25519_sym_key, &x25519_nonce, &*x25519_secret_bytes, x25519_aad_bytes)?;
    drop(x25519_sym_key);
    drop(x25519_secret_bytes);
    let x25519_blob = pack_encrypted_blob(
        mem_kib,
        t_cost,
        p_cost,
        &x25519_salt,
        &x25519_nonce,
        x25519_aad_bytes,
        &x25519_ciphertext,
    )?;

    // 5. 全部密码学运算成功后，一次性落盘写入 keystore（若任一文件写入失败则回滚清理）
    ensure_keystore_dir(keystore_dir)?;

    let pub_fname = format!("public_{}.asc", fingerprint);
    let x25519_pub_fname = format!("x25519_public_{}.asc", fingerprint);
    let ed_enc_fname = format!("private_{}.asc.enc", fingerprint);
    let x25519_enc_fname = format!("x25519_private_{}.asc.enc", fingerprint);
    let pub_path = keystore_dir.join(&pub_fname);
    let x25519_pub_path = keystore_dir.join(&x25519_pub_fname);
    let enc_path = keystore_dir.join(&ed_enc_fname);
    let x25519_enc_path = keystore_dir.join(&x25519_enc_fname);
    let instr_path = keystore_dir.join(format!("recovery_instructions_{}.txt", fingerprint));

    let instr = format!(
        "Recovery Instructions\n\
        ====================\n\n\
        Fingerprint: {fp}\n\n\
        === Decrypt an encrypted file ===\n\n\
        To decrypt a .pubenc file encrypted with this keypair:\n\n\
          yacrypt decrypt <file.pubenc> \\\n\
              --private-key <keystore>/{x25519_enc}\n\n\
        You will be prompted for the backup password from key generation (auto-generated or user-set).\n\n\
        === Advanced: Decrypt private key only ===\n\n\
        To export the raw private key (DER format, written next to the backup in the 0700 keystore by default):\n\n\
          yacrypt decrypt-private-key <keystore>/{ed_enc}\n\n\
        ⚠️  SECURITY WARNING:\n\
        - Do NOT store the backup password with the encrypted file\n\
        - Keep the backup password in a secure password manager\n\
        - Store the encrypted backup in a safe location\n\
        - The backup password is required to decrypt the private key\n",
        fp = fingerprint,
        x25519_enc = x25519_enc_fname,
        ed_enc = ed_enc_fname,
    );

    let write_all_files = || -> std::io::Result<()> {
        write_file_strict(&pub_path, encode_ed25519_pubkey(&pub_bytes).as_bytes())?;
        write_file_strict(&x25519_pub_path, encode_x25519_pubkey(&x25519_public_bytes).as_bytes())?;
        write_file_strict(&enc_path, &blob)?;
        write_file_strict(&x25519_enc_path, &x25519_blob)?;
        write_file_strict(&instr_path, instr.as_bytes())?;
        Ok(())
    };

    if let Err(e) = write_all_files() {
        for p in [&pub_path, &x25519_pub_path, &enc_path, &x25519_enc_path, &instr_path] {
            let _ = fs::remove_file(p);
        }
        return Err(e.into());
    }

    Ok(GeneratedKeys {
        fingerprint,
        signing_key,
        x25519_pub_path,
        x25519_enc_path,
        enc_path,
        pub_path,
        instr_path,
        auto_generated_password,
    })
}

/// 从加密的 Ed25519 私钥备份文件加载 SigningKey（纯函数，接收调用方提供的口令，强制校验封闭 AAD `type=ed25519` 与解锁后指纹一致性）
pub fn load_signing_key_with_password(
    enc_path: &Path,
    password: &str,
) -> Result<SigningKey, CryptError> {
    let data =
        read_regular_bytes_bounded(enc_path, MAX_KEY_BACKUP_BYTES, "Signing key file not found")?;

    let blob = unpack_encrypted_blob_ref(&data)
        .map_err(|s| CryptError::Format(format!("Invalid signing key blob format: {}", s)))?;

    let aad_map = parse_aad_map(blob.aad)
        .map_err(|s| CryptError::Format(format!("Invalid signing key AAD: {}", s)))?;
    let expected_fp =
        validate_key_backup_aad(&aad_map, "ed25519", enc_path, "private_", |other| {
            CryptError::Key(format!(
                "Expected Ed25519 signing key (private_<FP>.asc.enc), got key type '{}'",
                sanitize_for_terminal(other)
            ))
        })?;

    let key = derive_key_locked(password, blob.salt, blob.mem_kib, blob.t_cost, blob.p_cost)?;
    let plaintext =
        decrypt_with_aad(&key, blob.nonce, blob.ciphertext, blob.aad).map_err(|_| {
            CryptError::PrivateKeyUnlockFailed(
                "Failed to unlock Ed25519 signing key — wrong password or corrupted key backup"
                    .into(),
            )
        })?;
    drop(key);

    let signing_key = SigningKey::from_pkcs8_der(&plaintext)
        .map_err(|e| CryptError::Key(format!("Invalid Ed25519 PKCS#8 DER private key: {}", e)))?;
    let actual_fp = compute_fingerprint(&signing_key.verifying_key().to_bytes());
    if actual_fp != expected_fp {
        return Err(CryptError::Key(format!(
            "Unlocked Ed25519 signing key fingerprint ({}) does not match AAD fingerprint ({})",
            actual_fp, expected_fp
        )));
    }

    Ok(signing_key)
}

/// 生成密钥对并可选写入本地 `0600` 别名（在 Argon2id 派生前校验别名与活跃密钥环冲突，若别名写入失败则回滚）
pub fn generate_and_store_keys_with_label(
    keystore_dir: &Path,
    password: Option<&str>,
    label: Option<&str>,
) -> Result<GeneratedKeys, CryptError> {
    let clean_label = match label.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let clean = validate_key_label(raw)?;
            let active = scan_keystore(keystore_dir)?;
            if let Some(other) = active
                .iter()
                .find(|e| e.label.as_ref().is_some_and(|l| l.eq_ignore_ascii_case(&clean)))
            {
                return Err(CryptError::InvalidLabel(format!(
                    "Label '{}' is already assigned to key {}",
                    clean, other.fingerprint
                )));
            }
            Some(clean)
        }
        None => None,
    };

    let keys = generate_and_store_keys_in_dir(keystore_dir, password)?;
    if let Some(ref lbl) = clean_label {
        if let Err(e) = set_key_label(keystore_dir, &keys.fingerprint, Some(lbl)) {
            for p in [
                &keys.pub_path,
                &keys.x25519_pub_path,
                &keys.enc_path,
                &keys.x25519_enc_path,
                &keys.instr_path,
            ] {
                let _ = fs::remove_file(p);
            }
            return Err(e);
        }
    }
    Ok(keys)
}

/// 解密备份文件并输出 Ed25519 PKCS#8 DER 私钥到目标文件，返回实际写入路径
pub fn decrypt_backup_with_password(
    enc_path: &Path,
    password: &str,
    out: Option<&Path>,
    force: bool,
) -> Result<PathBuf, CryptError> {
    let data =
        read_regular_bytes_bounded(enc_path, MAX_KEY_BACKUP_BYTES, "Encrypted file not found")?;

    let out_path = match out {
        Some(p) => p.to_path_buf(),
        None => default_der_output_path(enc_path),
    };
    preflight_check_output_path(Some(enc_path), &out_path, force)?;

    let blob = unpack_encrypted_blob_ref(&data)
        .map_err(|s| CryptError::Format(format!("Invalid blob format: {}", s)))?;

    // 强制校验封闭 AAD `type=ed25519` 与 `fp`，防止误导出 X25519 私钥或缺失类型标记 (L-5)
    let aad_map = parse_aad_map(blob.aad)
        .map_err(|s| CryptError::Format(format!("Invalid blob AAD: {}", s)))?;
    let expected_fp = validate_key_backup_aad(
        &aad_map,
        "ed25519",
        enc_path,
        "private_",
        |key_type| {
            CryptError::Key(format!(
                "Cannot export '{}' key as PKCS#8 DER — please provide Ed25519 backup (private_<FP>.asc.enc)",
                sanitize_for_terminal(key_type)
            ))
        },
    )?;

    let key = derive_key_locked(password, blob.salt, blob.mem_kib, blob.t_cost, blob.p_cost)?;

    let mut plaintext =
        decrypt_with_aad(&key, blob.nonce, blob.ciphertext, blob.aad).map_err(|_| {
            CryptError::PrivateKeyUnlockFailed(
                "Failed to unlock Ed25519 private key — wrong password or corrupted key backup"
                    .into(),
            )
        })?;
    drop(key);

    let Ok(sk) = SigningKey::from_pkcs8_der(&plaintext) else {
        plaintext.zeroize();
        return Err(CryptError::Key(
            "Decrypted payload is not a valid Ed25519 PKCS#8 DER private key".into(),
        ));
    };
    let actual_fp = compute_fingerprint(&sk.verifying_key().to_bytes());
    if actual_fp != expected_fp {
        plaintext.zeroize();
        return Err(CryptError::Key(format!(
            "Unlocked Ed25519 private key fingerprint ({}) does not match AAD fingerprint ({})",
            actual_fp, expected_fp
        )));
    }

    write_file_strict_with_options(&out_path, &plaintext, force)?;
    plaintext.zeroize();

    Ok(out_path)
}

/// 扫描指定 keystore 目录，按 64 位十六进制指纹聚合本地密钥对条目及本地别名
pub fn scan_keystore(keystore_dir: &Path) -> Result<Vec<KeyringEntry>, CryptError> {
    if !keystore_dir.exists() {
        return Ok(Vec::new());
    }

    let labels = load_key_labels(keystore_dir);
    let mut map: BTreeMap<String, KeyringEntry> = BTreeMap::new();

    for entry_res in fs::read_dir(keystore_dir)? {
        let entry = entry_res?;
        // 仅接受普通文件条目，绝不跟随 keystore 目录内的符号链接
        if !entry.file_type().is_ok_and(|ft| ft.is_file()) {
            continue;
        }
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };

        let matched = if let Some(fp) =
            fname.strip_prefix("x25519_public_").and_then(|s| s.strip_suffix(".asc"))
        {
            Some((fp, "x25519_pub"))
        } else if let Some(fp) = fname.strip_prefix("public_").and_then(|s| s.strip_suffix(".asc"))
        {
            Some((fp, "ed25519_pub"))
        } else if let Some(fp) =
            fname.strip_prefix("x25519_private_").and_then(|s| s.strip_suffix(".asc.enc"))
        {
            Some((fp, "x25519_enc"))
        } else if let Some(fp) =
            fname.strip_prefix("private_").and_then(|s| s.strip_suffix(".asc.enc"))
        {
            Some((fp, "ed25519_enc"))
        } else {
            fname
                .strip_prefix("recovery_instructions_")
                .and_then(|s| s.strip_suffix(".txt"))
                .map(|fp| (fp, "instr"))
        };

        if let Some((fp_raw, kind)) = matched {
            if fp_raw.len() == 64 && fp_raw.chars().all(|c| c.is_ascii_hexdigit()) {
                let fp = fp_raw.to_uppercase();
                let item = map.entry(fp.clone()).or_insert_with(|| KeyringEntry {
                    label: labels.get(&fp).cloned(),
                    fingerprint: fp,
                    ed25519_pub_path: None,
                    ed25519_enc_path: None,
                    x25519_pub_path: None,
                    x25519_enc_path: None,
                    instr_path: None,
                });
                match kind {
                    "ed25519_pub" => item.ed25519_pub_path = Some(path),
                    "ed25519_enc" => item.ed25519_enc_path = Some(path),
                    "x25519_pub" => item.x25519_pub_path = Some(path),
                    "x25519_enc" => item.x25519_enc_path = Some(path),
                    "instr" => item.instr_path = Some(path),
                    _ => {}
                }
            }
        }
    }

    Ok(map.into_values().collect())
}

/// 在本地密钥环中按完整 64 位指纹、本地别名（不区分大小写）或 `>= 16` 位十六进制指纹前缀查找唯一条目
pub fn find_keyring_entry(keystore_dir: &Path, selector: &str) -> Result<KeyringEntry, CryptError> {
    let trimmed = selector.trim();
    if trimmed.is_empty() {
        return Err(CryptError::Key("Empty key selector".into()));
    }

    // 若用户直接传入了 keystore 中某个密钥文件的路径，自动提取其 64 位指纹
    let as_path = Path::new(trimmed);
    let extracted_fp = as_path
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|fname| {
            fname
                .strip_prefix("x25519_public_")
                .and_then(|s| s.strip_suffix(".asc"))
                .or_else(|| fname.strip_prefix("public_").and_then(|s| s.strip_suffix(".asc")))
                .or_else(|| {
                    fname.strip_prefix("x25519_private_").and_then(|s| s.strip_suffix(".asc.enc"))
                })
                .or_else(|| fname.strip_prefix("private_").and_then(|s| s.strip_suffix(".asc.enc")))
        })
        .filter(|fp| fp.len() == 64 && fp.chars().all(|c| c.is_ascii_hexdigit()));

    let query = extracted_fp.unwrap_or(trimmed);
    let entries = scan_keystore(keystore_dir)?;

    let is_hex_prefix =
        query.len() >= 16 && query.len() <= 64 && query.chars().all(|c| c.is_ascii_hexdigit());
    let upper_query = query.to_uppercase();

    let matches: Vec<KeyringEntry> = entries
        .into_iter()
        .filter(|e| {
            let label_match =
                e.label.as_ref().map(|l| l.eq_ignore_ascii_case(query)).unwrap_or(false);
            let hex_match = is_hex_prefix && e.fingerprint.starts_with(&upper_query);
            label_match || hex_match
        })
        .collect();

    match matches.len() {
        0 => {
            if query.len() < 16 && query.chars().all(|c| c.is_ascii_hexdigit()) {
                Err(CryptError::Key(format!(
                    "Key selector '{}' not found as a label in {} (hex fingerprint prefixes must be >= 16 hex chars)",
                    selector,
                    keystore_dir.display()
                )))
            } else {
                Err(CryptError::Key(format!(
                    "No keypair matching '{}' found in {}",
                    selector,
                    keystore_dir.display()
                )))
            }
        }
        1 => Ok(matches.into_iter().next().unwrap()),
        n => Err(CryptError::Key(format!(
            "Ambiguous key selector '{}' matches {} keys in {}; use a longer fingerprint prefix",
            selector,
            n,
            keystore_dir.display()
        ))),
    }
}

/// 解析后的接收方 X25519 公钥来源：本地公钥文件或内联 Bech32m 公钥 (`ycxpub1...`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedRecipientKey {
    File(PathBuf),
    Inline([u8; 32]),
}

/// 解析 `--key` / `--public-key` 参数（支持内联 Bech32m `ycxpub1...`、显式 `.asc` 路径、密钥环别名或 `>= 16` 位指纹前缀）
pub fn resolve_recipient_key_target(
    keystore_dir: &Path,
    arg: &str,
) -> Result<ResolvedRecipientKey, CryptError> {
    let trimmed = arg.trim();
    if is_inline_bech32_pubkey(trimmed) {
        let bytes = decode_x25519_pubkey_str(trimmed)?;
        return Ok(ResolvedRecipientKey::Inline(bytes));
    }
    resolve_recipient_key_arg(keystore_dir, trimmed).map(ResolvedRecipientKey::File)
}

/// 解析 `--key` / `--public-key` 参数（显式路径语法按文件解析，裸选择器仅在密钥环中按别名或 `>= 16` 位指纹前缀匹配，防 CWD 同名文件劫持）
pub fn resolve_recipient_key_arg(keystore_dir: &Path, arg: &str) -> Result<PathBuf, CryptError> {
    let trimmed = arg.trim();
    if is_explicit_key_path_syntax(trimmed) {
        let p = Path::new(trimmed);
        if p.exists() {
            return Ok(p.to_path_buf());
        }
        return Err(CryptError::Key(format!("Public key file not found: {}", trimmed)));
    }
    let entry = find_keyring_entry(keystore_dir, trimmed)?;
    let disp = entry.display_name();
    entry.x25519_pub_path.ok_or_else(|| {
        CryptError::Key(format!(
            "Key {} is missing its X25519 encryption public key file in {}",
            disp,
            keystore_dir.display()
        ))
    })
}

/// 解析 `--private-key` 参数（显式路径语法按文件解析，裸选择器仅在密钥环中按别名或 `>= 16` 位指纹前缀匹配，防 CWD 同名文件劫持）
pub fn resolve_decrypt_key_arg(keystore_dir: &Path, arg: &str) -> Result<PathBuf, CryptError> {
    let trimmed = arg.trim();
    if is_explicit_key_path_syntax(trimmed) {
        let p = Path::new(trimmed);
        if p.exists() {
            return Ok(p.to_path_buf());
        }
        return Err(CryptError::Key(format!("Private key file not found: {}", trimmed)));
    }
    let entry = find_keyring_entry(keystore_dir, trimmed)?;
    let disp = entry.display_name();
    entry.x25519_enc_path.ok_or_else(|| {
        CryptError::Key(format!(
            "Key {} only has public key(s) in {}; encrypted X25519 private key backup is not present",
            disp,
            keystore_dir.display()
        ))
    })
}

/// 解析 `--sign-key` 参数（显式路径语法按文件解析，裸选择器仅在密钥环中按别名或 `>= 16` 位指纹前缀匹配，防 CWD 同名文件劫持）
pub fn resolve_signing_key_arg(keystore_dir: &Path, arg: &str) -> Result<PathBuf, CryptError> {
    let trimmed = arg.trim();
    if is_explicit_key_path_syntax(trimmed) {
        let p = Path::new(trimmed);
        if p.exists() {
            return Ok(p.to_path_buf());
        }
        return Err(CryptError::Key(format!("Signing key file not found: {}", trimmed)));
    }
    let entry = find_keyring_entry(keystore_dir, trimmed)?;
    let disp = entry.display_name();
    entry.ed25519_enc_path.ok_or_else(|| {
        CryptError::Key(format!(
            "Key {} only has public key(s) in {}; encrypted Ed25519 signing private key backup is not present",
            disp,
            keystore_dir.display()
        ))
    })
}

/// 轮换本地密钥对的备份加密口令（同时原子重加密 Ed25519 与 X25519 私钥，刷新随机 salt/nonce，公钥与指纹保持不变）
pub fn change_keypair_password(
    keystore_dir: &Path,
    selector: &str,
    old_password: &str,
    new_password: &str,
) -> Result<String, CryptError> {
    validate_password_length(new_password)?;

    let entry = find_keyring_entry(keystore_dir, selector)?;
    let ed_candidate = entry
        .ed25519_enc_path
        .clone()
        .unwrap_or_else(|| keystore_dir.join(format!("private_{}.asc.enc", entry.fingerprint)));
    let x_candidate = entry.x25519_enc_path.clone().unwrap_or_else(|| {
        keystore_dir.join(format!("x25519_private_{}.asc.enc", entry.fingerprint))
    });

    // 在执行 4 次 Argon2id 派生或写入任一文件前，前置拒绝符号链接与非普通私钥备份文件
    for (role, path, present_in_scan) in [
        ("Ed25519", &ed_candidate, entry.ed25519_enc_path.is_some()),
        ("X25519", &x_candidate, entry.x25519_enc_path.is_some()),
    ] {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "Refusing to rotate password on symlink {} key backup: {}",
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
                            "Refusing to rotate password on non-regular {} key backup: {}",
                            role,
                            path.display()
                        ),
                    )
                    .into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !present_in_scan => {
                return Err(CryptError::Key(format!(
                    "Missing {} encrypted private key backup for {}",
                    role,
                    entry.display_name()
                )));
            }
            Err(e) => return Err(e.into()),
        }
    }
    let ed_enc_path = &ed_candidate;
    let x_enc_path = &x_candidate;

    let ed_old_raw = read_regular_bytes_bounded(
        ed_enc_path,
        MAX_KEY_BACKUP_BYTES,
        "Ed25519 private key backup missing",
    )?;
    let x_old_raw = read_regular_bytes_bounded(
        x_enc_path,
        MAX_KEY_BACKUP_BYTES,
        "X25519 private key backup missing",
    )?;

    let ed_blob = unpack_encrypted_blob_ref(&ed_old_raw)
        .map_err(|e| CryptError::Format(format!("Invalid Ed25519 key backup format: {}", e)))?;
    let x_blob = unpack_encrypted_blob_ref(&x_old_raw)
        .map_err(|e| CryptError::Format(format!("Invalid X25519 key backup format: {}", e)))?;

    let ed_aad_map = parse_aad_map(ed_blob.aad)
        .map_err(|e| CryptError::Format(format!("Invalid Ed25519 key backup AAD: {}", e)))?;
    let x_aad_map = parse_aad_map(x_blob.aad)
        .map_err(|e| CryptError::Format(format!("Invalid X25519 key backup AAD: {}", e)))?;

    let ed_fp =
        validate_key_backup_aad(&ed_aad_map, "ed25519", ed_enc_path, "private_", |other| {
            CryptError::Key(format!(
                "Ed25519 key backup AAD type mismatch: got '{}'",
                sanitize_for_terminal(other)
            ))
        })?;
    let x_fp =
        validate_key_backup_aad(&x_aad_map, "x25519", x_enc_path, "x25519_private_", |other| {
            CryptError::Key(format!(
                "X25519 key backup AAD type mismatch: got '{}'",
                sanitize_for_terminal(other)
            ))
        })?;
    if ed_fp != entry.fingerprint || x_fp != entry.fingerprint {
        return Err(CryptError::Key("Key backup AAD fingerprint mismatch".into()));
    }

    let old_ed_key = derive_key_locked(
        old_password,
        ed_blob.salt,
        ed_blob.mem_kib,
        ed_blob.t_cost,
        ed_blob.p_cost,
    )?;
    let ed_plain = decrypt_with_aad(&old_ed_key, ed_blob.nonce, ed_blob.ciphertext, ed_blob.aad)
        .map_err(|_| {
            CryptError::PrivateKeyUnlockFailed(
                "Failed to unlock Ed25519 private key — wrong current password or corrupted backup"
                    .into(),
            )
        })?;
    drop(old_ed_key);
    let sk = SigningKey::from_pkcs8_der(&ed_plain)
        .map_err(|e| CryptError::Key(format!("Invalid Ed25519 PKCS#8 DER payload: {}", e)))?;
    if compute_fingerprint(&sk.verifying_key().to_bytes()) != entry.fingerprint {
        return Err(CryptError::Key("Decrypted Ed25519 key does not match fingerprint".into()));
    }

    let old_x_key =
        derive_key_locked(old_password, x_blob.salt, x_blob.mem_kib, x_blob.t_cost, x_blob.p_cost)?;
    let x_plain = decrypt_with_aad(&old_x_key, x_blob.nonce, x_blob.ciphertext, x_blob.aad)
        .map_err(|_| {
            CryptError::PrivateKeyUnlockFailed(
                "Failed to unlock X25519 private key — wrong current password or corrupted backup"
                    .into(),
            )
        })?;
    drop(old_x_key);
    if x_plain.len() != 32 {
        return Err(CryptError::Key("Invalid X25519 private key payload length".into()));
    }
    if let Some(ref x_pub_path) = entry.x25519_pub_path {
        let x_pub_text = read_regular_string_bounded(
            x_pub_path,
            MAX_KEY_TEXT_BYTES,
            "X25519 public key missing",
        )?;
        let x_pub_bytes = decode_x25519_pubkey_str(&x_pub_text)?;
        let mut x_sec_locked = LockedArray::<32>::new_zeroed()?;
        x_sec_locked.copy_from_slice(&x_plain);
        let derived_x_pub = X25519PublicKey::from(&StaticSecret::from(*x_sec_locked)).to_bytes();
        drop(x_sec_locked);
        if derived_x_pub.as_slice() != x_pub_bytes.as_slice() {
            return Err(CryptError::Key(
                "Decrypted X25519 private key does not match x25519_public_<FP>.asc".into(),
            ));
        }
    }

    let mem_kib = DEFAULT_ARGON_M_COST_KIB;
    let t_cost = DEFAULT_ARGON_T_COST;
    let p_cost = DEFAULT_ARGON_P_COST;
    let canonical_ed_aad = format!("fp={}|type=ed25519", entry.fingerprint);
    let canonical_x_aad = format!("fp={}|type=x25519", entry.fingerprint);

    let mut new_ed_salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut new_ed_salt);
    let mut new_ed_nonce = [0u8; XNONCE_LEN];
    OsRng.fill_bytes(&mut new_ed_nonce);
    let new_ed_key = derive_key_locked(new_password, &new_ed_salt, mem_kib, t_cost, p_cost)?;
    let new_ed_ct =
        encrypt_with_aad(&new_ed_key, &new_ed_nonce, &ed_plain, canonical_ed_aad.as_bytes())?;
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

    let mut new_x_salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut new_x_salt);
    let mut new_x_nonce = [0u8; XNONCE_LEN];
    OsRng.fill_bytes(&mut new_x_nonce);
    let new_x_key = derive_key_locked(new_password, &new_x_salt, mem_kib, t_cost, p_cost)?;
    let new_x_ct =
        encrypt_with_aad(&new_x_key, &new_x_nonce, &x_plain, canonical_x_aad.as_bytes())?;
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

    write_file_atomic_strict(ed_enc_path, &new_ed_packed)?;
    if let Err(e) = write_file_atomic_strict(x_enc_path, &new_x_packed) {
        let _ = write_file_atomic_strict(ed_enc_path, &ed_old_raw);
        return Err(e.into());
    }

    Ok(entry.fingerprint)
}
