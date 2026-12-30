//! 本地 `0600` 密钥别名（`labels.tsv`）校验与持久化（绝不写入密文或公钥包）

use super::{ensure_keystore_dir, scan_keystore};
use crate::constants::MAX_KEY_BACKUP_BYTES;
use crate::error::CryptError;
use crate::pubkey::is_inline_bech32_pubkey;
use crate::utils::{
    is_terminal_unsafe_char, read_regular_string_bounded_nofollow, write_file_atomic_strict,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

const LABELS_FILE_NAME: &str = "labels.tsv";

/// 校验本地别名合法性（仅存本地 `0600` 索引，严禁含控制字符/路径分隔符、`.`/`..`、前导 `-`、密钥后缀或 `>=16` 位 hex 前缀）
pub fn validate_key_label(label: &str) -> Result<String, CryptError> {
    let trimmed = label.trim();
    let char_count = trimmed.chars().count();
    if trimmed.is_empty() || char_count > 64 {
        return Err(CryptError::InvalidLabel(
            "Key label must be between 1 and 64 characters".into(),
        ));
    }
    if matches!(trimmed, "." | "..") || trimmed.starts_with('-') {
        return Err(CryptError::InvalidLabel(
            "Key label cannot be '.', '..', or start with '-'".into(),
        ));
    }
    if trimmed.chars().any(|c| is_terminal_unsafe_char(c) || matches!(c, '/' | '\\' | '|' | '=')) {
        return Err(CryptError::InvalidLabel(
            "Key label must not contain control, BiDi, zero-width, '/', '\\', '|', or '=' characters"
                .into(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.ends_with(".asc") || lower.ends_with(".enc") {
        return Err(CryptError::InvalidLabel(
            "Key label cannot end with '.asc' or '.enc' (reserved for key file paths)".into(),
        ));
    }
    if trimmed.len() >= 16 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(CryptError::InvalidLabel(
            "Key label cannot be a >=16-character hex string (reserved for fingerprint prefixes)"
                .into(),
        ));
    }
    if is_inline_bech32_pubkey(trimmed) {
        return Err(CryptError::InvalidLabel(
            "Key label cannot start with 'ycxpub1' or 'ycedpub1' (reserved for inline Bech32m public keys)"
                .into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// 读取 keystore 下的本地 `0600` 别名映射 (`FP -> label`)
pub fn load_key_labels(keystore_dir: &Path) -> BTreeMap<String, String> {
    let labels_path = keystore_dir.join(LABELS_FILE_NAME);
    let Ok(content) = read_regular_string_bounded_nofollow(
        &labels_path,
        MAX_KEY_BACKUP_BYTES,
        "Labels file not found",
    ) else {
        return BTreeMap::new();
    };
    let mut map = BTreeMap::new();
    for line in content.lines() {
        let Some((fp_raw, lbl_raw)) = line.split_once('\t') else {
            continue;
        };
        let fp = fp_raw.trim().to_uppercase();
        if fp.len() == 64 && fp.chars().all(|c| c.is_ascii_hexdigit()) {
            if let Ok(clean_lbl) = validate_key_label(lbl_raw) {
                map.insert(fp, clean_lbl);
            }
        }
    }
    map
}

/// 设置或移除指定 64 位指纹的本地 `0600` 密钥别名（自动清理已删除密钥的陈旧孤儿别名，绝不修改密文或公钥文件，严守 M-3）
pub fn set_key_label(
    keystore_dir: &Path,
    fingerprint: &str,
    label: Option<&str>,
) -> Result<(), CryptError> {
    let fp = fingerprint.trim().to_uppercase();
    if fp.len() != 64 || !fp.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(CryptError::Key("Invalid 64-character hex fingerprint for label".into()));
    }

    let active_fps: BTreeSet<String> = scan_keystore(keystore_dir)
        .unwrap_or_default()
        .into_iter()
        .map(|e| e.fingerprint)
        .collect();
    let mut map = load_key_labels(keystore_dir);
    map.retain(|existing_fp, _| existing_fp == &fp || active_fps.contains(existing_fp));

    match label.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let clean = validate_key_label(raw)?;
            if let Some((other_fp, _)) = map.iter().find(|(existing_fp, existing_lbl)| {
                *existing_fp != &fp && existing_lbl.eq_ignore_ascii_case(&clean)
            }) {
                return Err(CryptError::InvalidLabel(format!(
                    "Label '{}' is already assigned to key {}",
                    clean, other_fp
                )));
            }
            map.insert(fp, clean);
        }
        None => {
            map.remove(&fp);
        }
    }

    let labels_path = keystore_dir.join(LABELS_FILE_NAME);
    if map.is_empty() {
        match fs::remove_file(&labels_path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        }
    }

    ensure_keystore_dir(keystore_dir)?;
    let mut serialized = String::new();
    for (k, v) in &map {
        serialized.push_str(k);
        serialized.push('\t');
        serialized.push_str(v);
        serialized.push('\n');
    }
    write_file_atomic_strict(&labels_path, serialized.as_bytes())?;
    Ok(())
}
