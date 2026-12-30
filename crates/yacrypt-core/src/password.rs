/// 密码生成模块
use crate::constants::{MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH};
use crate::error::CryptError;
use crate::secret::LockedArray;
use base64::{engine::general_purpose, Engine as _};
use chacha20poly1305::aead::OsRng;
use rand::RngCore;
use zeroize::{Zeroize, Zeroizing};

/// 可用于密码的字符集（字母、数字、特殊字符，排除容易混淆的字符）
const PASSWORD_CHARSET: &[u8] =
    b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+";

/// 生成指定字符长度的强密码（使用拒绝采样保证均匀分布，长度范围与系统口令上下限 `12..=1024` 严格一致，返回 Zeroizing<String>）
pub fn generate_strong_password(length: usize) -> Result<Zeroizing<String>, CryptError> {
    if !(MIN_PASSWORD_LENGTH..=MAX_PASSWORD_LENGTH).contains(&length) {
        return Err(CryptError::Key(format!(
            "password length must be between {} and {}",
            MIN_PASSWORD_LENGTH, MAX_PASSWORD_LENGTH
        )));
    }

    let charset_len = PASSWORD_CHARSET.len();
    let mut password = Zeroizing::new(Vec::with_capacity(length));

    // 使用拒绝采样保证均匀分布，采样缓冲与口令缓冲均从构造起由 Zeroizing 托管自动清零
    let mut byte = Zeroizing::new([0u8; 1]);
    for _ in 0..length {
        loop {
            OsRng.fill_bytes(&mut *byte);
            let idx = byte[0] as usize;
            // 拒绝 >= charset_len * (256 / charset_len) 的值，避免 modulo bias
            if idx < (256 / charset_len) * charset_len {
                password.push(PASSWORD_CHARSET[idx % charset_len]);
                break;
            }
        }
    }

    let raw = std::mem::take(&mut *password);
    match String::from_utf8(raw) {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(e) => {
            let mut bytes = e.into_bytes();
            bytes.zeroize();
            Err(CryptError::Crypto("Internal error: invalid password bytes".into()))
        }
    }
}

/// 生成 48 字节 OS CSPRNG 高熵随机口令（384-bit 熵，URL-safe Base64 无填充编码，固定 64 字符），
/// 供新建密钥备份口令与纯口令对称加密一键自动生成共享使用，原始随机字节存放于页隔离锁页内存中。
pub fn generate_auto_password() -> Result<Zeroizing<String>, CryptError> {
    let mut rnd = LockedArray::<48>::new_zeroed()?;
    OsRng.fill_bytes(&mut *rnd);
    let encoded = Zeroizing::new(general_purpose::URL_SAFE_NO_PAD.encode(*rnd));
    drop(rnd);
    Ok(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_length_matches_request() {
        assert!(!PASSWORD_CHARSET.is_empty());
        assert!(PASSWORD_CHARSET.len() <= 256);
        let pw = generate_strong_password(32).unwrap();
        assert_eq!(pw.len(), 32);
    }

    #[test]
    fn password_rejects_zero_length() {
        assert!(generate_strong_password(0).is_err());
        assert!(generate_strong_password(11).is_err());
        assert_eq!(generate_strong_password(12).unwrap().len(), 12);
    }

    #[test]
    fn password_rejects_excessive_length() {
        assert_eq!(generate_strong_password(1024).unwrap().len(), 1024);
        assert!(generate_strong_password(1025).is_err());
        assert!(generate_strong_password(4097).is_err());
    }
}
