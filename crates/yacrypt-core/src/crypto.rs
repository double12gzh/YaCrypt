/// 加密相关基础原语模块（Argon2id、XChaCha20-Poly1305、HKDF、Padmé 填充及 SGPGv1 私钥备份格式）
use crate::constants::{
    KEY_LEN, MAGIC, MAX_ARGON_M_COST_KIB, MAX_ARGON_P_COST, MAX_ARGON_T_COST, MIN_ARGON_M_COST_KIB,
    PADDING_MAX_JITTER_CAP_BYTES, PADDING_MIN_FLOOR_BYTES, PADDING_MIN_JITTER_BYTES, SALT_LEN,
    XNONCE_LEN,
};
use crate::error::CryptError;
use crate::secret::LockedArray;
use argon2::{Argon2, Params};
use chacha20poly1305::{
    aead::{Aead, AeadInPlace, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use rand::{rngs::OsRng, Rng};
use sha2::Sha256;
use std::io::{ErrorKind, Read};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub(crate) fn read_exact_or_format<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    eof_msg: &'static str,
) -> Result<(), CryptError> {
    match reader.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => Err(CryptError::Format(eof_msg.into())),
        Err(e) => Err(CryptError::Io(e)),
    }
}

/// 统一的 SGPGv1 私钥备份容器头解析结果（供内存零拷贝解包与流式 `inspect` 共用单一解析器）
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SgpgHeader {
    pub version: u8,
    pub mem_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; XNONCE_LEN],
    pub aad: Vec<u8>,
    pub salt_offset: usize,
    pub nonce_offset: usize,
    pub aad_offset: usize,
    pub header_len: usize,
    pub ciphertext_len: usize,
}

/// 从已读取 6 字节 magic 后的流中解析 SGPGv1 私钥备份容器头，并校验密文长度下界、溢出及文件总长一致性（不读取密文载荷）
pub(crate) fn read_sgpg_header_after_magic<R: Read>(
    reader: &mut R,
    total_len: u64,
    version: u8,
) -> Result<SgpgHeader, CryptError> {
    let mut header_len: u64 = MAGIC.len() as u64;

    let mut params_buf = [0u8; 12];
    read_exact_or_format(reader, &mut params_buf, "blob missing Argon2 params")?;
    header_len += 12;
    let mem_kib = u32::from_be_bytes([params_buf[0], params_buf[1], params_buf[2], params_buf[3]]);
    let t_cost = u32::from_be_bytes([params_buf[4], params_buf[5], params_buf[6], params_buf[7]]);
    let p_cost = u32::from_be_bytes([params_buf[8], params_buf[9], params_buf[10], params_buf[11]]);

    let mut salt_len_buf = [0u8; 1];
    read_exact_or_format(reader, &mut salt_len_buf, "missing salt length")?;
    header_len += 1;
    let salt_len = salt_len_buf[0] as usize;
    if salt_len != SALT_LEN {
        return Err(CryptError::Format(format!(
            "invalid salt length: expected {}, got {}",
            SALT_LEN, salt_len
        )));
    }
    let salt_offset = header_len as usize;
    let mut salt = [0u8; SALT_LEN];
    read_exact_or_format(reader, &mut salt, "missing salt bytes")?;
    header_len += SALT_LEN as u64;

    let mut nonce_len_buf = [0u8; 1];
    read_exact_or_format(reader, &mut nonce_len_buf, "missing nonce length")?;
    header_len += 1;
    let nonce_len = nonce_len_buf[0] as usize;
    if nonce_len != XNONCE_LEN {
        return Err(CryptError::Format(format!(
            "invalid nonce length: expected {}, got {}",
            XNONCE_LEN, nonce_len
        )));
    }
    let nonce_offset = header_len as usize;
    let mut nonce = [0u8; XNONCE_LEN];
    read_exact_or_format(reader, &mut nonce, "missing nonce bytes")?;
    header_len += XNONCE_LEN as u64;

    let mut aad_len_buf = [0u8; 2];
    read_exact_or_format(reader, &mut aad_len_buf, "missing AAD length")?;
    header_len += 2;
    let aad_len = u16::from_be_bytes(aad_len_buf) as usize;
    let aad_offset = header_len as usize;

    let mut aad = vec![0u8; aad_len];
    read_exact_or_format(reader, &mut aad, "missing AAD bytes")?;
    header_len += aad_len as u64;

    let mut ct_len_buf = [0u8; 8];
    read_exact_or_format(reader, &mut ct_len_buf, "missing ciphertext length")?;
    header_len += 8;
    let ct_len_u64 = u64::from_be_bytes(ct_len_buf);
    if ct_len_u64 < 16 {
        return Err(CryptError::Format("ciphertext shorter than 16-byte Poly1305 tag".into()));
    }
    let ciphertext_len = usize::try_from(ct_len_u64)
        .map_err(|_| CryptError::Format("ciphertext length overflow".into()))?;

    let expected_total = header_len
        .checked_add(ct_len_u64)
        .ok_or_else(|| CryptError::Format("ciphertext length overflow".into()))?;
    if total_len < expected_total {
        return Err(CryptError::Format("missing ciphertext bytes".into()));
    }
    if total_len > expected_total {
        return Err(CryptError::Format("unexpected trailing bytes in encrypted blob".into()));
    }

    Ok(SgpgHeader {
        version,
        mem_kib,
        t_cost,
        p_cost,
        salt,
        nonce,
        aad,
        salt_offset,
        nonce_offset,
        aad_offset,
        header_len: header_len as usize,
        ciphertext_len,
    })
}

/// 校验 Argon2id 成本参数边界（供密钥派生与免密 `inspect` 前置校验复用，拒绝恶意超大或过弱参数）
pub fn validate_argon2_params(mem_kib: u32, t_cost: u32, p_cost: u32) -> Result<Params, String> {
    if !(MIN_ARGON_M_COST_KIB..=MAX_ARGON_M_COST_KIB).contains(&mem_kib) {
        return Err(format!(
            "Argon2 mem_kib {} out of valid range [{}, {}]",
            mem_kib, MIN_ARGON_M_COST_KIB, MAX_ARGON_M_COST_KIB
        ));
    }
    if t_cost == 0 || t_cost > MAX_ARGON_T_COST {
        return Err(format!(
            "Argon2 t_cost {} out of valid range [1, {}]",
            t_cost, MAX_ARGON_T_COST
        ));
    }
    if p_cost == 0 || p_cost > MAX_ARGON_P_COST {
        return Err(format!(
            "Argon2 p_cost {} out of valid range [1, {}]",
            p_cost, MAX_ARGON_P_COST
        ));
    }
    Params::new(mem_kib, t_cost, p_cost, Some(KEY_LEN))
        .map_err(|e| format!("Invalid Argon2 params: {}", e))
}

/// 使用 Argon2id 从密码派生页隔离锁页对称密钥（同时托管并清零 Argon2 64~256 MiB `Block` 工作内存）
pub fn derive_key_locked(
    password: &str,
    salt: &[u8],
    mem_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<LockedArray<KEY_LEN>, CryptError> {
    if salt.len() != SALT_LEN {
        return Err(CryptError::Key(format!(
            "Argon2 salt length {} invalid (expected {})",
            salt.len(),
            SALT_LEN
        )));
    }
    let params = validate_argon2_params(mem_kib, t_cost, p_cost).map_err(CryptError::Key)?;
    let block_count = params.block_count();
    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut blocks = Zeroizing::new(vec![argon2::Block::default(); block_count]);
    let mut key = LockedArray::<KEY_LEN>::new_zeroed()?;
    argon2
        .hash_password_into_with_memory(password.as_bytes(), salt, &mut *key, &mut *blocks)
        .map_err(|e| CryptError::Key(format!("Argon2 key derivation failed: {}", e)))?;
    Ok(key)
}

/// 使用 Argon2id 从密码派生密钥（显式托管并自动清零 64~256 MiB `Block` 工作内存）
/// 对参数进行范围验证，防止恶意构造的参数导致 OOM 或 panic
pub fn derive_key(
    password: &str,
    salt: &[u8],
    mem_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptError> {
    let locked = derive_key_locked(password, salt, mem_kib, t_cost, p_cost)?;
    Ok(Zeroizing::new(*locked))
}

pub(crate) fn encode_encrypted_blob_header(
    magic: &[u8; 6],
    argon_mem_kib: u32,
    argon_t: u32,
    argon_p: u32,
    salt: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext_len: usize,
) -> Result<Vec<u8>, CryptError> {
    if salt.len() != SALT_LEN {
        return Err(CryptError::Format(format!(
            "invalid salt length: expected {}, got {}",
            SALT_LEN,
            salt.len()
        )));
    }
    if nonce.len() != XNONCE_LEN {
        return Err(CryptError::Format(format!(
            "invalid nonce length: expected {}, got {}",
            XNONCE_LEN,
            nonce.len()
        )));
    }
    let aad_len = u16::try_from(aad.len())
        .map_err(|_| CryptError::Format("AAD length exceeds maximum of 65535 bytes".into()))?;

    let header_len = 6 + 12 + 1 + salt.len() + 1 + nonce.len() + 2 + aad.len() + 8;
    let mut out = Vec::with_capacity(header_len);
    out.extend_from_slice(magic);
    out.extend_from_slice(&argon_mem_kib.to_be_bytes());
    out.extend_from_slice(&argon_t.to_be_bytes());
    out.extend_from_slice(&argon_p.to_be_bytes());
    out.push(salt.len() as u8);
    out.extend_from_slice(salt);
    out.push(nonce.len() as u8);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&aad_len.to_be_bytes());
    out.extend_from_slice(aad);
    out.extend_from_slice(&(ciphertext_len as u64).to_be_bytes());
    Ok(out)
}

/// File format (binary) — SGPGv1 local private key backup container:
/// MAGIC (6 bytes) "SGPGv1"
/// ARGON2 params: mem_kib (u32 BE), t_cost (u32 BE), p_cost (u32 BE)
/// salt_len (u8), salt (salt_len bytes)
/// nonce_len (u8), nonce (nonce_len bytes)
/// aad_len (u16 BE), aad (aad_len bytes)
/// ciphertext_len (u64 BE), ciphertext bytes
pub fn pack_encrypted_blob(
    argon_mem_kib: u32,
    argon_t: u32,
    argon_p: u32,
    salt: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptError> {
    let mut out = encode_encrypted_blob_header(
        MAGIC,
        argon_mem_kib,
        argon_t,
        argon_p,
        salt,
        nonce,
        aad,
        ciphertext.len(),
    )?;
    out.reserve_exact(ciphertext.len());
    out.extend_from_slice(ciphertext);
    Ok(out)
}

/// 解析后的 SGPGv1 加密私钥备份 blob 数据
pub struct EncryptedBlob {
    pub mem_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: Vec<u8>,
    pub nonce: Vec<u8>,
    pub aad: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// 零拷贝切片视图：直接借用输入缓冲中的 salt / nonce / aad / ciphertext
#[derive(Debug)]
pub struct EncryptedBlobRef<'a> {
    pub mem_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: &'a [u8],
    pub nonce: &'a [u8],
    pub aad: &'a [u8],
    pub ciphertext: &'a [u8],
}

/// 零拷贝解析 SGPGv1 加密的 blob 文件格式（私钥备份专用）
pub fn unpack_encrypted_blob_ref(data: &[u8]) -> Result<EncryptedBlobRef<'_>, CryptError> {
    let magic_slice =
        data.get(..MAGIC.len()).ok_or_else(|| CryptError::Format("blob too small".into()))?;
    if magic_slice != MAGIC {
        return Err(CryptError::Format("bad magic - invalid file format".into()));
    }

    let mut cursor = &data[MAGIC.len()..];
    let hdr = read_sgpg_header_after_magic(&mut cursor, data.len() as u64, 1)?;
    let salt = &data[hdr.salt_offset..hdr.salt_offset + SALT_LEN];
    let nonce = &data[hdr.nonce_offset..hdr.nonce_offset + XNONCE_LEN];
    let aad = &data[hdr.aad_offset..hdr.aad_offset + hdr.aad.len()];
    let ciphertext = &data[hdr.header_len..hdr.header_len + hdr.ciphertext_len];

    Ok(EncryptedBlobRef {
        mem_kib: hdr.mem_kib,
        t_cost: hdr.t_cost,
        p_cost: hdr.p_cost,
        salt,
        nonce,
        aad,
        ciphertext,
    })
}

/// 解析 SGPGv1 加密的 blob 文件格式（私钥备份专用）
pub fn unpack_encrypted_blob(data: &[u8]) -> Result<EncryptedBlob, CryptError> {
    let b = unpack_encrypted_blob_ref(data)?;
    Ok(EncryptedBlob {
        mem_kib: b.mem_kib,
        t_cost: b.t_cost,
        p_cost: b.p_cost,
        salt: b.salt.to_vec(),
        nonce: b.nonce.to_vec(),
        aad: b.aad.to_vec(),
        ciphertext: b.ciphertext.to_vec(),
    })
}

/// 使用 XChaCha20-Poly1305 加密数据
pub fn encrypt_with_aad(
    key: &[u8; KEY_LEN],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptError> {
    if nonce.len() != XNONCE_LEN {
        return Err(CryptError::Crypto(format!(
            "Invalid nonce length: expected {}, got {}",
            XNONCE_LEN,
            nonce.len()
        )));
    }
    let cipher = XChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(key));
    let xnonce = XNonce::from_slice(nonce);
    cipher
        .encrypt(xnonce, chacha20poly1305::aead::Payload { msg: plaintext, aad })
        .map_err(|e| CryptError::Crypto(format!("Encryption failed: {}", e)))
}

/// 使用 XChaCha20-Poly1305 解密数据（返回 `Zeroizing<Vec<u8>>` 确保明文离开作用域自动擦除）
pub fn decrypt_with_aad(
    key: &[u8; KEY_LEN],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptError> {
    if nonce.len() != XNONCE_LEN {
        return Err(CryptError::Crypto(format!(
            "Invalid nonce length: expected {}, got {}",
            XNONCE_LEN,
            nonce.len()
        )));
    }
    let cipher = XChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(key));
    let xnonce = XNonce::from_slice(nonce);
    cipher
        .decrypt(xnonce, chacha20poly1305::aead::Payload { msg: ciphertext, aad })
        .map(Zeroizing::new)
        .map_err(|_| {
            CryptError::AuthenticationFailed(
                "Decryption failed — wrong password or file tampered".into(),
            )
        })
}

/// 使用 XChaCha20-Poly1305 原地加密缓冲区并在尾部追加 16 字节 Poly1305 认证标签
pub fn encrypt_in_place_with_aad(
    key: &[u8; KEY_LEN],
    nonce: &[u8],
    aad: &[u8],
    buffer: &mut Vec<u8>,
) -> Result<(), CryptError> {
    if nonce.len() != XNONCE_LEN {
        return Err(CryptError::Crypto(format!(
            "Invalid nonce length: expected {}, got {}",
            XNONCE_LEN,
            nonce.len()
        )));
    }
    let cipher = XChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(key));
    let xnonce = XNonce::from_slice(nonce);
    let tag = cipher
        .encrypt_in_place_detached(xnonce, aad, buffer)
        .map_err(|e| CryptError::Crypto(format!("Encryption failed: {}", e)))?;
    buffer.extend_from_slice(&tag);
    Ok(())
}

/// 使用 XChaCha20-Poly1305 原地验证 Poly1305 标签并解密缓冲区（原地擦除并截断尾部 16 字节标签；认证失败时不写入明文）
pub fn decrypt_in_place_with_aad(
    key: &[u8; KEY_LEN],
    nonce: &[u8],
    aad: &[u8],
    buffer: &mut Vec<u8>,
) -> Result<(), CryptError> {
    if nonce.len() != XNONCE_LEN {
        return Err(CryptError::Crypto(format!(
            "Invalid nonce length: expected {}, got {}",
            XNONCE_LEN,
            nonce.len()
        )));
    }
    if buffer.len() < 16 {
        return Err(CryptError::AuthenticationFailed(
            "Decryption failed — wrong password or file tampered".into(),
        ));
    }
    let msg_len = buffer.len() - 16;
    let mut tag_bytes = [0u8; 16];
    tag_bytes.copy_from_slice(&buffer[msg_len..]);
    let cipher = XChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(key));
    let xnonce = XNonce::from_slice(nonce);
    cipher
        .decrypt_in_place_detached(
            xnonce,
            aad,
            &mut buffer[..msg_len],
            chacha20poly1305::Tag::from_slice(&tag_bytes),
        )
        .map_err(|_| {
            CryptError::AuthenticationFailed(
                "Decryption failed — wrong password or file tampered".into(),
            )
        })?;
    buffer[msg_len..].zeroize();
    buffer.truncate(msg_len);
    Ok(())
}

/// 使用 HKDF 从 X25519 共享密钥派生页隔离锁页对称密钥
pub fn derive_symmetric_key_from_shared_secret_locked(
    shared_secret: &[u8; 32],
    salt: &[u8],
    info: &[u8],
) -> Result<LockedArray<KEY_LEN>, CryptError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), shared_secret);
    let mut okm = LockedArray::<KEY_LEN>::new_zeroed()?;
    hk.expand(info, &mut *okm).expect("HKDF expansion should succeed");
    Ok(okm)
}

/// 使用 HKDF 从 X25519 共享密钥派生对称加密密钥
pub fn derive_symmetric_key_from_shared_secret(
    shared_secret: &[u8; 32],
    salt: &[u8],
    info: &[u8],
) -> Zeroizing<[u8; KEY_LEN]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), shared_secret);
    let mut okm = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(info, &mut *okm).expect("HKDF expansion should succeed");
    okm
}

/// `SCFv3` 末尾密文帧内嵌的 Ed25519 签名与公钥数据（机密身份元数据，析构自动清零）
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PubencSignature {
    pub verifying_key: [u8; 32],
    pub signature: [u8; 64],
}

// ── PURBs Padmé 长度混淆填充（支持 >4 GiB 流式 u64 长度） ────────────────────

/// PURBs Padmé 长度对齐函数（u64 版）：将长度向上舍入，仅保留 O(log log N) 位尺寸信息
pub fn padme_len_u64(len: u64) -> Result<u64, CryptError> {
    if len <= 1 {
        return Ok(len);
    }
    let e = (u64::BITS - 1) - len.leading_zeros();
    let s = if e == 0 { 0 } else { ((u32::BITS - 1) - e.leading_zeros()) + 1 };
    if e <= s {
        return Ok(len);
    }
    let last_bits = e - s;
    let bit_mask = (1u64 << last_bits) - 1;
    len.checked_add(bit_mask)
        .map(|v| v & !bit_mask)
        .ok_or_else(|| CryptError::Format("padded payload length overflow".into()))
}

/// PURBs Padmé 长度对齐函数（usize 便捷封装）
pub fn padme_len(len: usize) -> Result<usize, CryptError> {
    let out = padme_len_u64(len as u64)?;
    usize::try_from(out).map_err(|_| CryptError::Format("padded payload length overflow".into()))
}

/// 为流式载荷计算隐藏精确字节数后的目标长度（u64 版，支持任意大文件）：
/// `max(core_len, PADDING_MIN_FLOOR_BYTES) + random_jitter` 再按 Padmé 向上对齐
pub fn compute_padded_target_len_u64(core_len: u64) -> Result<u64, CryptError> {
    let floor = PADDING_MIN_FLOOR_BYTES as u64;
    let jitter_min = PADDING_MIN_JITTER_BYTES as u64;
    let jitter_cap = PADDING_MAX_JITTER_CAP_BYTES as u64;
    let base = core_len.max(floor);
    let jitter_max = (base / 8).clamp(floor, jitter_cap);
    let jitter = OsRng.gen_range(jitter_min..=jitter_max);
    let pre_padme = base
        .checked_add(jitter)
        .ok_or_else(|| CryptError::Format("padded payload length overflow".into()))?;
    padme_len_u64(pre_padme)
}

/// 为核心内层载荷计算隐藏精确字节数后的总封装长度（usize 便捷封装）
pub fn compute_padded_target_len(core_len: usize) -> Result<usize, CryptError> {
    let out = compute_padded_target_len_u64(core_len as u64)?;
    usize::try_from(out).map_err(|_| CryptError::Format("padded payload length overflow".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_key_roundtrip() {
        let salt = [0xABu8; 16];
        let k1 = derive_key("test-password-1234", &salt, 256, 1, 1).unwrap();
        let k2 = derive_key("test-password-1234", &salt, 256, 1, 1).unwrap();
        assert_eq!(k1, k2);
        assert_eq!(k1.len(), KEY_LEN);

        let k3 = derive_key("different-password-5678", &salt, 256, 1, 1).unwrap();
        assert_ne!(k1, k3);
    }

    #[test]
    fn derive_key_rejects_excessive_mem() {
        let r = derive_key("p", &[0u8; 16], MAX_ARGON_M_COST_KIB + 1, 1, 1);
        assert!(matches!(r, Err(CryptError::Key(_))));
    }

    #[test]
    fn derive_key_rejects_zero_t_cost() {
        assert!(derive_key("p", &[0u8; 16], 256, 0, 1).is_err());
    }

    #[test]
    fn derive_key_rejects_excessive_t_cost() {
        assert!(derive_key("p", &[0u8; 16], 256, MAX_ARGON_T_COST + 1, 1).is_err());
    }

    #[test]
    fn derive_key_rejects_zero_p_cost() {
        assert!(derive_key("p", &[0u8; 16], 256, 1, 0).is_err());
    }

    #[test]
    fn derive_key_rejects_excessive_p_cost() {
        assert!(derive_key("p", &[0u8; 16], 256, 1, MAX_ARGON_P_COST + 1).is_err());
    }

    #[test]
    fn derive_key_rejects_below_min_mem() {
        let r = derive_key("p", &[0u8; 16], MIN_ARGON_M_COST_KIB - 1, 1, 1);
        assert!(matches!(r, Err(CryptError::Key(_))));
    }

    #[test]
    fn derive_key_rejects_invalid_salt_len() {
        let r = derive_key("p", &[0u8; 15], 256, 1, 1);
        assert!(matches!(r, Err(CryptError::Key(_))));
    }

    #[test]
    fn encrypted_blob_roundtrip_and_bounds() {
        let salt = vec![1u8; 16];
        let nonce = vec![2u8; 24];
        let aad = b"fp=ABCD|type=ed25519";
        let ct = vec![3u8; 100];

        let blob = pack_encrypted_blob(65536, 3, 4, &salt, &nonce, aad, &ct).unwrap();
        let p = unpack_encrypted_blob(&blob).unwrap();
        assert_eq!(p.mem_kib, 65536);
        assert_eq!(p.t_cost, 3);
        assert_eq!(p.p_cost, 4);
        assert_eq!(p.salt, salt);
        assert_eq!(p.nonce, nonce);
        assert_eq!(p.aad, aad.to_vec());
        assert_eq!(p.ciphertext, ct);

        let view = unpack_encrypted_blob_ref(&blob).unwrap();
        let ct_offset = blob.len() - ct.len();
        assert!(std::ptr::eq(view.ciphertext.as_ptr(), blob[ct_offset..].as_ptr()));

        // Reject bad magic, empty, truncated, trailing bytes, short ct (<16B), oversized AAD
        assert!(matches!(
            unpack_encrypted_blob(b"BADMAGrest_of_data_padding"),
            Err(CryptError::Format(_))
        ));
        assert!(unpack_encrypted_blob(&[]).is_err());
        assert!(unpack_encrypted_blob(MAGIC).is_err());
        let mut trailed = blob.clone();
        trailed.push(0xFF);
        assert!(matches!(unpack_encrypted_blob(&trailed), Err(CryptError::Format(_))));
        let short_ct = pack_encrypted_blob(256, 1, 1, &salt, &nonce, aad, &[0xAAu8; 15]).unwrap();
        assert!(unpack_encrypted_blob(&short_ct).is_err());
        let big_aad = vec![b'A'; 65536];
        assert!(matches!(
            pack_encrypted_blob(256, 1, 1, &salt, &nonce, &big_aad, &ct),
            Err(CryptError::Format(_))
        ));
    }

    #[test]
    fn encrypted_blob_rejects_invalid_nonce_len_and_overflow_ct_len() {
        let mut bad_nonce = Vec::new();
        bad_nonce.extend_from_slice(MAGIC);
        bad_nonce.extend_from_slice(&256u32.to_be_bytes());
        bad_nonce.extend_from_slice(&1u32.to_be_bytes());
        bad_nonce.extend_from_slice(&1u32.to_be_bytes());
        bad_nonce.push(16);
        bad_nonce.extend_from_slice(&[0u8; 16]);
        bad_nonce.push(23);
        bad_nonce.extend_from_slice(&[0u8; 23]);
        bad_nonce.extend_from_slice(&0u16.to_be_bytes());
        bad_nonce.extend_from_slice(&40u64.to_be_bytes());
        bad_nonce.extend_from_slice(&[0u8; 40]);
        assert!(matches!(unpack_encrypted_blob(&bad_nonce), Err(CryptError::Format(_))));

        let mut overflow = Vec::new();
        overflow.extend_from_slice(MAGIC);
        overflow.extend_from_slice(&256u32.to_be_bytes());
        overflow.extend_from_slice(&1u32.to_be_bytes());
        overflow.extend_from_slice(&1u32.to_be_bytes());
        overflow.push(16);
        overflow.extend_from_slice(&[0u8; 16]);
        overflow.push(24);
        overflow.extend_from_slice(&[0u8; 24]);
        overflow.extend_from_slice(&0u16.to_be_bytes());
        overflow.extend_from_slice(&u64::MAX.to_be_bytes());
        overflow.extend_from_slice(b"JUNK");
        assert!(matches!(unpack_encrypted_blob(&overflow), Err(CryptError::Format(_))));
    }

    #[test]
    fn encrypt_decrypt_roundtrip_and_in_place() {
        let key = [42u8; KEY_LEN];
        let nonce = [7u8; XNONCE_LEN];
        let pt = b"Hello, secret message!";
        let aad = b"associated-data";

        let ct = encrypt_with_aad(&key, &nonce, pt, aad).unwrap();
        assert_ne!(ct, pt.to_vec());
        let dec = decrypt_with_aad(&key, &nonce, &ct, aad).unwrap();
        assert_eq!(dec.as_slice(), pt);

        assert!(matches!(decrypt_with_aad(&key, &[7u8; 23], &ct, aad), Err(CryptError::Crypto(_))));
        assert!(decrypt_with_aad(&[99u8; KEY_LEN], &nonce, &ct, aad).is_err());
        assert!(decrypt_with_aad(&key, &nonce, &ct, b"bad").is_err());
        let mut tampered = ct.clone();
        tampered[0] ^= 0xFF;
        assert!(decrypt_with_aad(&key, &nonce, &tampered, aad).is_err());

        let mut buf = Zeroizing::new(Vec::with_capacity(pt.len() + 16));
        buf.extend_from_slice(pt);
        let initial_ptr = buf.as_ptr();
        encrypt_in_place_with_aad(&key, &nonce, aad, &mut buf).unwrap();
        assert_eq!(&*buf, &ct);
        assert_eq!(buf.as_ptr(), initial_ptr);
        decrypt_in_place_with_aad(&key, &nonce, aad, &mut buf).unwrap();
        assert_eq!(buf.as_slice(), pt);
        assert_eq!(buf.as_ptr(), initial_ptr);
    }

    #[test]
    fn hkdf_and_sgpgv1_full_e2e_and_zeroize() {
        let s = [0xABu8; 32];
        let k1 = derive_symmetric_key_from_shared_secret(&s, &[0xCDu8; 32], b"info");
        let k2 = derive_symmetric_key_from_shared_secret(&s, &[0xCDu8; 32], b"info");
        let k3 = derive_symmetric_key_from_shared_secret(&s, &[0xCDu8; 32], b"other");
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);

        let pw = "test-password-1234";
        let salt = [0x11u8; SALT_LEN];
        let nonce = [0x22u8; XNONCE_LEN];
        let aad = b"fp=ABCD|type=ed25519";
        let pt = b"secret key data";
        let key = derive_key(pw, &salt, 256, 1, 1).unwrap();
        let ct = encrypt_with_aad(&key, &nonce, pt, aad).unwrap();
        let blob = pack_encrypted_blob(256, 1, 1, &salt, &nonce, aad, &ct).unwrap();
        let p = unpack_encrypted_blob(&blob).unwrap();
        let k_dec = derive_key(pw, &p.salt, p.mem_kib, p.t_cost, p.p_cost).unwrap();
        assert_eq!(
            decrypt_with_aad(&k_dec, &p.nonce, &p.ciphertext, &p.aad).unwrap().as_slice(),
            pt
        );

        let mut block = argon2::Block::default();
        block.as_mut()[0] = 0xDEAD_BEEF_CAFE_BABEu64;
        block.zeroize();
        assert!(block.as_ref().iter().all(|&w| w == 0));

        let mut sig = PubencSignature { verifying_key: [0x5Au8; 32], signature: [0xA5u8; 64] };
        sig.zeroize();
        assert_eq!(sig.verifying_key, [0u8; 32]);
        assert_eq!(sig.signature, [0u8; 64]);
    }

    #[test]
    fn padme_len_monotonic_and_bounded_and_argon2_validation() {
        assert_eq!(padme_len(0).unwrap(), 0);
        assert_eq!(padme_len(1).unwrap(), 1);
        assert_eq!(padme_len(8).unwrap(), 8);
        assert_eq!(padme_len(9).unwrap(), 10);
        assert_eq!(padme_len(1024).unwrap(), 1024);
        assert_eq!(padme_len(1088).unwrap(), 1088);
        assert_eq!(padme_len(1089).unwrap(), 1152);
        for n in [0u64, 1, 7, 9, 100, 1023, 1024, 1025, 65537, 1_048_577, 10_000_000_000] {
            let p = padme_len_u64(n).unwrap();
            assert!(p >= n, "padme_len_u64({}) = {} < {}", n, p, n);
            if n > 0 {
                assert!(p <= n + (n / 8).max(8));
            }
        }
        assert!(validate_argon2_params(256, 1, 1).is_ok());
        assert!(validate_argon2_params(MIN_ARGON_M_COST_KIB - 1, 1, 1).is_err());
        assert!(validate_argon2_params(MAX_ARGON_M_COST_KIB + 1, 1, 1).is_err());
        assert!(validate_argon2_params(256, 0, 1).is_err());
        assert!(validate_argon2_params(256, 1, MAX_ARGON_P_COST + 1).is_err());
    }
}
