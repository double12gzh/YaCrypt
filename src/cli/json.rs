//! 零外部依赖的 RFC 8259 JSON 序列化模块（仅用于 `inspect --json` 与 `key-list --json` 公开/索引元数据输出）

use std::fmt::Write as _;
use std::path::Path;
use yacrypt_core::{
    keystore::{read_keyring_entry_public_keys, KeyringEntry},
    utils::{is_bidi_control, is_zero_width_or_invisible},
    workflow::InspectedFile,
};

/// 按 RFC 8259 转义 JSON 字符串（含双引号封装），并对控制字符、BiDi 欺骗符及零宽不可见字符输出合法 `\uXXXX` 转义
pub(crate) fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || is_bidi_control(c) || is_zero_width_or_invisible(c) => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{:04x}", unit);
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt_string(opt: Option<&str>) -> String {
    match opt {
        Some(s) => json_string(s),
        None => "null".to_string(),
    }
}

/// 格式化 `yacrypt inspect <file> --json` 输出（仅包含公开密文头或本机密钥索引命中信息，绝不含任何私钥材料）
pub(crate) fn format_inspect_json(
    path: &Path,
    info: &InspectedFile,
    keyring: &[KeyringEntry],
) -> String {
    let file_str = path.display().to_string();
    match info {
        InspectedFile::Pubenc(p) => {
            let fmt = format!("SCFv{}", p.format_version);
            format!(
                "{{\n  \"file\": {},\n  \"container\": \"pubenc\",\n  \"format\": {},\n  \"format_version\": {},\n  \"algorithm_suite\": \"X25519 ECDH + HKDF-SHA256 + XChaCha20-Poly1305 STREAM + CTX (CMT-4)\",\n  \"padding_enabled\": {},\n  \"ephemeral_x25519_hex\": {},\n  \"ciphertext_size_bytes\": {},\n  \"embedded_signature\": \"concealed_in_aead\"\n}}",
                json_string(&file_str),
                json_string(&fmt),
                p.format_version,
                p.padding_enabled,
                json_string(&p.ephemeral_pub_hex),
                p.ciphertext_len,
            )
        }
        InspectedFile::Sgpg(s) => {
            let fmt = format!("SGPGv{}", s.format_version);
            let suite = if s.format_version >= 3 {
                "Argon2id + XChaCha20-Poly1305 STREAM + CTX (CMT-4)"
            } else {
                "Argon2id + XChaCha20-Poly1305"
            };
            let matched = s
                .fingerprint
                .as_deref()
                .and_then(|fp| keyring.iter().find(|k| k.fingerprint.eq_ignore_ascii_case(fp)));
            let in_local_keyring = matched.is_some();
            let local_label = matched.and_then(|m| m.label.as_deref());
            format!(
                "{{\n  \"file\": {},\n  \"container\": \"sgpg\",\n  \"format\": {},\n  \"format_version\": {},\n  \"payload_type\": {},\n  \"algorithm_suite\": {},\n  \"padding_enabled\": {},\n  \"argon2id\": {{\n    \"m_cost_kib\": {},\n    \"t_cost\": {},\n    \"p_cost\": {}\n  }},\n  \"ciphertext_size_bytes\": {},\n  \"bound_fingerprint\": {},\n  \"in_local_keyring\": {},\n  \"local_label\": {}\n}}",
                json_string(&file_str),
                json_string(&fmt),
                s.format_version,
                json_opt_string(s.blob_type.as_deref()),
                json_string(suite),
                s.padding_enabled,
                s.mem_kib,
                s.t_cost,
                s.p_cost,
                s.ciphertext_len,
                json_opt_string(s.fingerprint.as_deref()),
                in_local_keyring,
                json_opt_string(local_label),
            )
        }
    }
}

/// 格式化 `yacrypt key-list --json` 输出（仅包含公开指纹、公开 Bech32m 公钥与本地索引路径元数据，绝不含任何私钥内容）
pub(crate) fn format_key_list_json(keystore_dir: &Path, entries: &[KeyringEntry]) -> String {
    let ks_str = keystore_dir.display().to_string();
    if entries.is_empty() {
        return format!(
            "{{\n  \"keystore_dir\": {},\n  \"count\": 0,\n  \"keys\": []\n}}",
            json_string(&ks_str)
        );
    }

    let mut out = format!(
        "{{\n  \"keystore_dir\": {},\n  \"count\": {},\n  \"keys\": [\n",
        json_string(&ks_str),
        entries.len()
    );
    for (idx, entry) in entries.iter().enumerate() {
        let role = if entry.ed25519_enc_path.is_some() || entry.x25519_enc_path.is_some() {
            "own"
        } else {
            "peer"
        };
        let pub_disp = read_keyring_entry_public_keys(entry).ok();
        let ed_bech = pub_disp.as_ref().and_then(|d| d.ed25519_bech32.as_deref());
        let x_bech = pub_disp.as_ref().and_then(|d| d.x25519_bech32.as_deref());
        let dec_path = entry.x25519_enc_path.as_ref().map(|p| p.display().to_string());
        let comma = if idx + 1 < entries.len() { "," } else { "" };
        let _ = write!(
            out,
            "    {{\n      \"fingerprint\": {},\n      \"label\": {},\n      \"role\": {},\n      \"has_ed25519_public\": {},\n      \"has_ed25519_private\": {},\n      \"has_x25519_public\": {},\n      \"has_x25519_private\": {},\n      \"ed25519_public_bech32m\": {},\n      \"x25519_public_bech32m\": {},\n      \"decrypt_private_key_path\": {}\n    }}{}\n",
            json_string(&entry.fingerprint),
            json_opt_string(entry.label.as_deref()),
            json_string(role),
            entry.ed25519_pub_path.is_some(),
            entry.ed25519_enc_path.is_some(),
            entry.x25519_pub_path.is_some(),
            entry.x25519_enc_path.is_some(),
            json_opt_string(ed_bech),
            json_opt_string(x_bech),
            json_opt_string(dec_path.as_deref()),
            comma,
        );
    }
    out.push_str("  ]\n}");
    out
}
