//! Bech32m 自描述公钥编解码（`ycxpub1...` / `ycedpub1...`）与遗留 Base64 `.asc` 只读兼容层
//!
//! 设计目标（ADR-4）：
//! - 在编码层以 BIP-350 Bech32m 强校验和与独立 HRP 彻底区分 X25519 加密公钥 (`ycxpub`) 与 Ed25519 验签公钥 (`ycedpub`)；
//! - 跨机、重命名甚至内联粘贴公钥时，类型错用与单字符/多字符拼写错误在密码学解析第一刻即确定性拦截；
//! - 保留对历史纯 Base64 32 字节 `.asc` 公钥文件的只读兼容，避免存量本地 `keystore/` 升级失效。

use crate::error::CryptError;
use crate::keystore::is_contributory_x25519_pubkey;
use crate::utils::sanitize_for_terminal;
use base64::{engine::general_purpose, Engine as _};
use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, Hrp};
use ed25519_dalek::VerifyingKey;

/// X25519 加密公钥 Bech32m HRP（示例：`ycxpub1...`）
pub const X25519_PUBKEY_HRP: &str = "ycxpub";
/// Ed25519 签名验证公钥 Bech32m HRP（示例：`ycedpub1...`）
pub const ED25519_PUBKEY_HRP: &str = "ycedpub";

/// 32 字节原始公钥经 5-bit 转换后的规范 Bech32m 数据段字符长度（ceil(256 / 5) = 52）
const CANONICAL_32B_DATA_CHARS: usize = 52;

/// 判断输入字符串是否带有 X25519 内联公钥前缀 `ycxpub1`（不区分 ASCII 大小写）
pub fn is_inline_x25519_pubkey(s: &str) -> bool {
    let prefix = b"ycxpub1";
    s.trim().as_bytes().get(..prefix.len()).is_some_and(|p| p.eq_ignore_ascii_case(prefix))
}

/// 判断输入字符串是否带有 Ed25519 内联公钥前缀 `ycedpub1`（不区分 ASCII 大小写）
pub fn is_inline_ed25519_pubkey(s: &str) -> bool {
    let prefix = b"ycedpub1";
    s.trim().as_bytes().get(..prefix.len()).is_some_and(|p| p.eq_ignore_ascii_case(prefix))
}

/// 判断输入字符串是否带有任一 YaCrypt Bech32m 公钥前缀（`ycxpub1` 或 `ycedpub1`）
pub fn is_inline_bech32_pubkey(s: &str) -> bool {
    is_inline_x25519_pubkey(s) || is_inline_ed25519_pubkey(s)
}

/// 将 32 字节 X25519 公钥编码为规范小写 Bech32m 字符串（`ycxpub1...`）
pub fn encode_x25519_pubkey(pub_bytes: &[u8; 32]) -> String {
    let hrp = Hrp::parse_unchecked(X25519_PUBKEY_HRP);
    bech32::encode::<Bech32m>(hrp, pub_bytes).expect("fixed valid HRP and 32-byte payload")
}

/// 将 32 字节 Ed25519 公钥编码为规范小写 Bech32m 字符串（`ycedpub1...`）
pub fn encode_ed25519_pubkey(pub_bytes: &[u8; 32]) -> String {
    let hrp = Hrp::parse_unchecked(ED25519_PUBKEY_HRP);
    bech32::encode::<Bech32m>(hrp, pub_bytes).expect("fixed valid HRP and 32-byte payload")
}

/// 严格按 BIP-350 Bech32m（拒绝 Bech32 v0、混写大小写、校验和错误及非零尾部填充位）解码 32 字节公钥
fn decode_bech32m_32_bytes(trimmed: &str, expected_hrp: &str) -> Result<[u8; 32], CryptError> {
    let checked = CheckedHrpstring::new::<Bech32m>(trimmed).map_err(|e| {
        CryptError::Key(format!(
            "Invalid Bech32m public key (bad checksum, mixed case, or legacy Bech32): {}",
            e
        ))
    })?;
    let actual_hrp = checked.hrp();
    if !actual_hrp.as_str().eq_ignore_ascii_case(expected_hrp) {
        return Err(CryptError::Key(format!(
            "Unexpected Bech32m public key HRP '{}' (expected '{}')",
            sanitize_for_terminal(actual_hrp.as_str()),
            expected_hrp
        )));
    }
    if checked.data_part_ascii_no_checksum().len() != CANONICAL_32B_DATA_CHARS {
        return Err(CryptError::Key(
            "Invalid Bech32m public key payload length (expected 32 bytes)".into(),
        ));
    }
    checked.validate_segwit_padding().map_err(|_| {
        CryptError::Key("Invalid Bech32m public key: non-canonical trailing padding bits".into())
    })?;
    let raw: Vec<u8> = checked.byte_iter().collect();
    raw.try_into().map_err(|_| {
        CryptError::Key("Invalid Bech32m public key length (expected 32 bytes)".into())
    })
}

/// 解码 X25519 加密公钥字符串：
/// - 优先解析规范 Bech32m `ycxpub1...`；
/// - 遇到 `ycedpub1...` 立即给出跨算法错用拒绝错误；
/// - 兼容读取历史纯 Base64 32 字节 `.asc` 文件；
/// - 强制执行 L-1 低阶点 / 非贡献性点校验。
pub fn decode_x25519_pubkey_str(raw: &str) -> Result<[u8; 32], CryptError> {
    let trimmed = raw.trim();
    if trimmed.starts_with("-----BEGIN YACRYPT PUBLIC KEY BUNDLE") {
        return Err(CryptError::Key(
            "Input is a combined public key bundle; import it first via 'yacrypt key-import'"
                .into(),
        ));
    }
    if is_inline_ed25519_pubkey(trimmed) {
        return Err(CryptError::Key(
            "Refusing to encrypt with Ed25519 signing public key (Bech32m HRP 'ycedpub1...'); provide an X25519 encryption public key ('ycxpub1...' or x25519_public_<FP>.asc) instead"
                .into(),
        ));
    }

    let pub_bytes: [u8; 32] = if is_inline_x25519_pubkey(trimmed) {
        decode_bech32m_32_bytes(trimmed, X25519_PUBKEY_HRP)?
    } else {
        match general_purpose::STANDARD.decode(trimmed) {
            Ok(decoded) => decoded
                .try_into()
                .map_err(|_| CryptError::Key("Invalid X25519 public key length".into()))?,
            Err(b64_err) => {
                if let Ok(other) = CheckedHrpstring::new::<Bech32m>(trimmed) {
                    return Err(CryptError::Key(format!(
                        "Unsupported Bech32m public key HRP '{}' for X25519 encryption (expected 'ycxpub')",
                        sanitize_for_terminal(other.hrp().as_str())
                    )));
                }
                return Err(CryptError::Key(format!(
                    "Failed to decode X25519 public key (expected Bech32m 'ycxpub1...' or legacy 32-byte Base64): {}",
                    b64_err
                )));
            }
        }
    };

    if !is_contributory_x25519_pubkey(&pub_bytes) {
        return Err(CryptError::Key(
            "Invalid recipient X25519 public key (non-contributory / low-order point)".into(),
        ));
    }

    Ok(pub_bytes)
}

/// 解码 Ed25519 验签公钥字符串：
/// - 优先解析规范 Bech32m `ycedpub1...`；
/// - 遇到 `ycxpub1...` 立即给出跨算法错用拒绝错误；
/// - 兼容读取历史纯 Base64 32 字节 `.asc` 文件；
/// - 强制执行曲线点合法性与 `!vk.is_weak()` 弱公钥校验。
pub fn decode_ed25519_pubkey_str(raw: &str) -> Result<[u8; 32], CryptError> {
    let trimmed = raw.trim();
    if trimmed.starts_with("-----BEGIN YACRYPT PUBLIC KEY BUNDLE") {
        return Err(CryptError::Key(
            "Input is a combined public key bundle; import it first via 'yacrypt key-import' or pass its Ed25519 public_<FP>.asc / local label"
                .into(),
        ));
    }
    if is_inline_x25519_pubkey(trimmed) {
        return Err(CryptError::Key(
            "Refusing to use X25519 encryption public key (Bech32m HRP 'ycxpub1...') as --signer; provide an Ed25519 signing public key ('ycedpub1...' or public_<FP>.asc) instead"
                .into(),
        ));
    }

    let pub_bytes: [u8; 32] = if is_inline_ed25519_pubkey(trimmed) {
        decode_bech32m_32_bytes(trimmed, ED25519_PUBKEY_HRP)?
    } else {
        match general_purpose::STANDARD.decode(trimmed) {
            Ok(decoded) => decoded.try_into().map_err(|_| {
                CryptError::Key("Invalid Ed25519 public key length (expected 32 bytes)".into())
            })?,
            Err(b64_err) => {
                if let Ok(other) = CheckedHrpstring::new::<Bech32m>(trimmed) {
                    return Err(CryptError::Key(format!(
                        "Unsupported Bech32m public key HRP '{}' for Ed25519 signer (expected 'ycedpub')",
                        sanitize_for_terminal(other.hrp().as_str())
                    )));
                }
                return Err(CryptError::Key(format!(
                    "Failed to decode signer public key (expected Bech32m 'ycedpub1...' or legacy 32-byte Base64): {}",
                    b64_err
                )));
            }
        }
    };

    let vk = VerifyingKey::from_bytes(&pub_bytes)
        .map_err(|e| CryptError::Key(format!("Invalid Ed25519 public key: {}", e)))?;
    if vk.is_weak() {
        return Err(CryptError::Key(
            "Refusing weak / small-order Ed25519 verifying key as --signer".into(),
        ));
    }

    Ok(pub_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bech32::Bech32;
    use ed25519_dalek::SigningKey;
    use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

    #[test]
    fn bech32m_roundtrip_and_uppercase_acceptance() {
        let x_pub = X25519PublicKey::from(&StaticSecret::from([0x11u8; 32])).to_bytes();
        let x_encoded = encode_x25519_pubkey(&x_pub);
        assert!(x_encoded.starts_with("ycxpub1"));
        assert!(is_inline_x25519_pubkey(&x_encoded));
        assert!(!is_inline_ed25519_pubkey(&x_encoded));
        assert_eq!(decode_x25519_pubkey_str(&x_encoded).unwrap(), x_pub);
        assert_eq!(decode_x25519_pubkey_str(&x_encoded.to_ascii_uppercase()).unwrap(), x_pub);

        let ed_pub = SigningKey::from_bytes(&[0x22u8; 32]).verifying_key().to_bytes();
        let ed_encoded = encode_ed25519_pubkey(&ed_pub);
        assert!(ed_encoded.starts_with("ycedpub1"));
        assert!(is_inline_ed25519_pubkey(&ed_encoded));
        assert!(!is_inline_x25519_pubkey(&ed_encoded));
        assert_eq!(decode_ed25519_pubkey_str(&ed_encoded).unwrap(), ed_pub);
        assert_eq!(decode_ed25519_pubkey_str(&ed_encoded.to_ascii_uppercase()).unwrap(), ed_pub);
    }

    #[test]
    fn rejects_cross_algorithm_hrp_misuse() {
        let x_pub = X25519PublicKey::from(&StaticSecret::from([0x33u8; 32])).to_bytes();
        let ed_pub = SigningKey::from_bytes(&[0x44u8; 32]).verifying_key().to_bytes();

        let x_str = encode_x25519_pubkey(&x_pub);
        let ed_str = encode_ed25519_pubkey(&ed_pub);

        let err_ed_as_x = decode_x25519_pubkey_str(&ed_str).unwrap_err().to_string();
        assert!(err_ed_as_x.contains("Ed25519 signing public key"), "err: {}", err_ed_as_x);

        let err_x_as_ed = decode_ed25519_pubkey_str(&x_str).unwrap_err().to_string();
        assert!(err_x_as_ed.contains("X25519 encryption public key"), "err: {}", err_x_as_ed);
    }

    #[test]
    fn rejects_bech32_v0_mixed_case_and_single_char_typo() {
        let x_pub = X25519PublicKey::from(&StaticSecret::from([0x55u8; 32])).to_bytes();
        let hrp = Hrp::parse_unchecked(X25519_PUBKEY_HRP);
        let legacy_bech32 = bech32::encode::<Bech32>(hrp, &x_pub).unwrap();
        assert!(
            decode_x25519_pubkey_str(&legacy_bech32).is_err(),
            "Bech32 (v0) checksum must be rejected"
        );

        let valid = encode_x25519_pubkey(&x_pub);
        let mut mixed = valid.clone();
        mixed.replace_range(0..1, "Y");
        assert!(decode_x25519_pubkey_str(&mixed).is_err(), "Mixed case Bech32m must be rejected");

        let mut typo = valid.into_bytes();
        let last = typo.len() - 1;
        typo[last] = if typo[last] == b'q' { b'p' } else { b'q' };
        let typo_str = String::from_utf8(typo).unwrap();
        assert!(
            decode_x25519_pubkey_str(&typo_str).is_err(),
            "1-character typo must fail Bech32m checksum"
        );
    }

    #[test]
    fn rejects_low_order_x25519_and_weak_ed25519_and_accepts_legacy_base64() {
        let zero_x_bech = encode_x25519_pubkey(&[0u8; 32]);
        let err_l1 = decode_x25519_pubkey_str(&zero_x_bech).unwrap_err().to_string();
        assert!(err_l1.contains("non-contributory"), "err: {}", err_l1);

        // Identity point (small-order weak Ed25519 key: y = 1 => [1, 0, ..., 0])
        let mut weak_ed = [0u8; 32];
        weak_ed[0] = 1;
        let weak_ed_bech = encode_ed25519_pubkey(&weak_ed);
        let err_weak = decode_ed25519_pubkey_str(&weak_ed_bech).unwrap_err().to_string();
        assert!(err_weak.contains("weak / small-order"), "err: {}", err_weak);

        // Legacy Base64 read compatibility
        let x_pub = X25519PublicKey::from(&StaticSecret::from([0x77u8; 32])).to_bytes();
        let x_b64 = general_purpose::STANDARD.encode(x_pub);
        assert_eq!(decode_x25519_pubkey_str(&x_b64).unwrap(), x_pub);

        let ed_pub = SigningKey::from_bytes(&[0x88u8; 32]).verifying_key().to_bytes();
        let ed_b64 = general_purpose::STANDARD.encode(ed_pub);
        assert_eq!(decode_ed25519_pubkey_str(&ed_b64).unwrap(), ed_pub);
    }
}
