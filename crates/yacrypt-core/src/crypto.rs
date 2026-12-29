/// 加密相关函数模块
use crate::constants::{
    KEY_LEN, LEGACY_SCFV1_MAGIC, MAGIC, MAGIC_V2, MAX_ARGON_M_COST_KIB, MAX_ARGON_P_COST,
    MAX_ARGON_T_COST, MIN_ARGON_M_COST_KIB, PADDING_MAX_JITTER_CAP_BYTES, PADDING_MIN_FLOOR_BYTES,
    PADDING_MIN_JITTER_BYTES, PUBENC_FLAG_HAS_SIGNATURE, PUBENC_V2_INNER_VERSION, PUBENC_V2_MAGIC,
    SALT_LEN, SGPG_V2_INNER_VERSION, XNONCE_LEN,
};
use crate::error::CryptError;
use crate::secret::LockedArray;
use argon2::{Argon2, Params};
use chacha20poly1305::{
    aead::{Aead, AeadInPlace, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use rand::{rngs::OsRng, Rng, RngCore};
use sha2::{Digest, Sha256};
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

/// 按已知密文长度精确分配单份 `Zeroizing<Vec<u8>>` 并读取全部密文载荷，随后以 1 字节栈缓冲探测尾随字节，
/// 彻底避免 `Take::read_to_end` 在 EOF 探测阶段触发 `Vec` 2× 容量重分配。
pub(crate) fn read_exact_ciphertext_and_check_eof<R: Read>(
    reader: &mut R,
    expected_len: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptError> {
    let mut buf = Zeroizing::new(vec![0u8; expected_len]);
    read_exact_or_format(reader, &mut buf, "missing ciphertext bytes")?;
    let mut trailing = [0u8; 1];
    match reader.read(&mut trailing) {
        Ok(0) => Ok(buf),
        Ok(_) => Err(CryptError::Format("unexpected trailing bytes in encrypted blob".into())),
        Err(e) => Err(CryptError::Io(e)),
    }
}

/// 统一的 SGPGv1/SGPGv2 二进制容器头解析结果（供内存零拷贝解包与流式 `inspect` 共用单一解析器）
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

/// 统一的 SCFv2 二进制容器头解析结果（供内存零拷贝解包与流式 `inspect` 共用单一解析器）
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PubencV2Header {
    pub ephemeral_pub: [u8; 32],
    pub nonce: [u8; 24],
    pub aad: Vec<u8>,
    pub aad_offset: usize,
    pub header_len: usize,
    pub ciphertext_len: usize,
}

/// 从已读取 6 字节 magic 后的流中解析 SGPGv1/SGPGv2 容器头，并校验密文长度下界、溢出及文件总长一致性（不读取密文载荷）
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

/// 从已读取 5 字节 `PUBENC_V2_MAGIC` 后的流中解析 SCFv2 容器头，并校验 flags、密文长度与文件总长一致性（不读取密文载荷）
pub(crate) fn read_pubenc_v2_header_after_magic<R: Read>(
    reader: &mut R,
    total_len: u64,
) -> Result<PubencV2Header, CryptError> {
    let mut header_len: u64 = PUBENC_V2_MAGIC.len() as u64;

    let mut flags_buf = [0u8; 1];
    read_exact_or_format(reader, &mut flags_buf, "missing flags byte")?;
    header_len += 1;
    let flags = flags_buf[0];
    if flags != 0x00 {
        return Err(CryptError::Format(format!("unsupported SCFv2 flags: 0x{:02x}", flags)));
    }

    let mut ephemeral_pub = [0u8; 32];
    read_exact_or_format(reader, &mut ephemeral_pub, "missing ephemeral public key")?;
    header_len += 32;

    let mut nonce = [0u8; 24];
    read_exact_or_format(reader, &mut nonce, "missing nonce")?;
    header_len += 24;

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
        return Err(CryptError::Format("unexpected trailing bytes in pubenc blob".into()));
    }

    Ok(PubencV2Header {
        ephemeral_pub,
        nonce,
        aad,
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

/// File format (binary) — updated to include AAD:
/// MAGIC (6 bytes) "SGPGv1" or "SGPGv2"
/// ARGON2 params: mem_kib (u32 BE), t_cost (u32 BE), p_cost (u32 BE)
/// salt_len (u8), salt (salt_len bytes)
/// nonce_len (u8), nonce (nonce_len bytes)
/// aad_len (u16 BE), aad (aad_len bytes)
/// ciphertext_len (u64 BE), ciphertext bytes
fn pack_encrypted_blob_with_magic(
    magic: &[u8; 6],
    argon_mem_kib: u32,
    argon_t: u32,
    argon_p: u32,
    salt: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptError> {
    let mut out = encode_encrypted_blob_header(
        magic,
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

pub fn pack_encrypted_blob(
    argon_mem_kib: u32,
    argon_t: u32,
    argon_p: u32,
    salt: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptError> {
    pack_encrypted_blob_with_magic(
        MAGIC,
        argon_mem_kib,
        argon_t,
        argon_p,
        salt,
        nonce,
        aad,
        ciphertext,
    )
}

/// 打包 SGPGv2 容器（用于带长度混淆填充的纯口令对称加密文件）
pub fn pack_encrypted_blob_v2(
    argon_mem_kib: u32,
    argon_t: u32,
    argon_p: u32,
    salt: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptError> {
    pack_encrypted_blob_with_magic(
        MAGIC_V2,
        argon_mem_kib,
        argon_t,
        argon_p,
        salt,
        nonce,
        aad,
        ciphertext,
    )
}

/// 解析后的加密 blob 数据
pub struct EncryptedBlob {
    pub mem_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: Vec<u8>,
    pub nonce: Vec<u8>,
    pub aad: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// 零拷贝切片视图：直接借用输入缓冲中的 salt / nonce / aad / ciphertext，避免解密时深拷贝整份密文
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

/// 带版本号的解析后 SGPG blob（v1 或 v2）
pub struct VersionedEncryptedBlob {
    pub version: u8,
    pub blob: EncryptedBlob,
}

/// 带版本号的零拷贝 SGPG blob 视图（v1 或 v2）
#[derive(Debug)]
pub struct VersionedEncryptedBlobRef<'a> {
    pub version: u8,
    pub blob: EncryptedBlobRef<'a>,
}

/// 零拷贝解析 SGPGv1 加密的 blob 文件格式（私钥备份专用）
pub fn unpack_encrypted_blob_ref(data: &[u8]) -> Result<EncryptedBlobRef<'_>, CryptError> {
    let parsed = unpack_encrypted_blob_any_ref(data)?;
    if parsed.version != 1 {
        return Err(CryptError::Format("bad magic - invalid file format".into()));
    }
    Ok(parsed.blob)
}

/// 解析 SGPGv1 加密的 blob 文件格式（私钥备份使用）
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

/// 解析 SGPGv1 或 SGPGv2 加密 blob 文件格式
pub fn unpack_encrypted_blob_any(data: &[u8]) -> Result<VersionedEncryptedBlob, CryptError> {
    let parsed = unpack_encrypted_blob_any_ref(data)?;
    let b = parsed.blob;
    Ok(VersionedEncryptedBlob {
        version: parsed.version,
        blob: EncryptedBlob {
            mem_kib: b.mem_kib,
            t_cost: b.t_cost,
            p_cost: b.p_cost,
            salt: b.salt.to_vec(),
            nonce: b.nonce.to_vec(),
            aad: b.aad.to_vec(),
            ciphertext: b.ciphertext.to_vec(),
        },
    })
}

/// 零拷贝解析 SGPGv1 或 SGPGv2 加密 blob 文件格式（密文与头部切片直接借用自 `data`）
pub fn unpack_encrypted_blob_any_ref(
    data: &[u8],
) -> Result<VersionedEncryptedBlobRef<'_>, CryptError> {
    let magic_slice =
        data.get(..MAGIC.len()).ok_or_else(|| CryptError::Format("blob too small".into()))?;
    let version = if magic_slice == MAGIC {
        1u8
    } else if magic_slice == MAGIC_V2 {
        2u8
    } else {
        return Err(CryptError::Format("bad magic - invalid file format".into()));
    };

    let mut cursor = &data[MAGIC.len()..];
    let hdr = read_sgpg_header_after_magic(&mut cursor, data.len() as u64, version)?;
    let salt = &data[hdr.salt_offset..hdr.salt_offset + SALT_LEN];
    let nonce = &data[hdr.nonce_offset..hdr.nonce_offset + XNONCE_LEN];
    let aad = &data[hdr.aad_offset..hdr.aad_offset + hdr.aad.len()];
    let ciphertext = &data[hdr.header_len..hdr.header_len + hdr.ciphertext_len];

    Ok(VersionedEncryptedBlobRef {
        version: hdr.version,
        blob: EncryptedBlobRef {
            mem_kib: hdr.mem_kib,
            t_cost: hdr.t_cost,
            p_cost: hdr.p_cost,
            salt,
            nonce,
            aad,
            ciphertext,
        },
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

/// 使用 XChaCha20-Poly1305 原地加密缓冲区并在尾部追加 16 字节 Poly1305 认证标签（消除整份密文二次堆分配）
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

/// SCFv2 内层嵌入的 Ed25519 签名与公钥数据（机密身份元数据，析构自动清零）
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PubencSignature {
    pub verifying_key: [u8; 32],
    pub signature: [u8; 64],
}

// ── 长度混淆填充与 SCFv2（加密内嵌签名 + 随机 Padmé 填充） ────────────────────────

/// PURBs Padmé 长度对齐函数：将长度向上舍入，仅保留 O(log log N) 位尺寸信息
pub fn padme_len(len: usize) -> Result<usize, CryptError> {
    if len <= 1 {
        return Ok(len);
    }
    let e = (usize::BITS - 1) - len.leading_zeros();
    let s = if e == 0 { 0 } else { ((u32::BITS - 1) - e.leading_zeros()) + 1 };
    if e <= s {
        return Ok(len);
    }
    let last_bits = e - s;
    let bit_mask = (1usize << last_bits) - 1;
    len.checked_add(bit_mask)
        .map(|v| v & !bit_mask)
        .ok_or_else(|| CryptError::Format("padded payload length overflow".into()))
}

/// 为核心内层载荷计算隐藏精确字节数后的总封装长度：
/// `max(core_len, PADDING_MIN_FLOOR_BYTES) + random_jitter` 再按 Padmé 向上对齐
pub fn compute_padded_target_len(core_len: usize) -> Result<usize, CryptError> {
    let base = core_len.max(PADDING_MIN_FLOOR_BYTES);
    let jitter_max = (base / 8).clamp(PADDING_MIN_FLOOR_BYTES, PADDING_MAX_JITTER_CAP_BYTES);
    let jitter = OsRng.gen_range(PADDING_MIN_JITTER_BYTES..=jitter_max);
    let pre_padme = base
        .checked_add(jitter)
        .ok_or_else(|| CryptError::Format("padded payload length overflow".into()))?;
    padme_len(pre_padme)
}

/// 打包 SGPGv2 内层明文封装（版本号 1B + 原始明文长度 u64 BE 8B + 明文 + 随机填充）
pub fn pad_sgpg_v2_plaintext(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptError> {
    let header_len = 1usize + 8usize;
    let core_len = header_len
        .checked_add(plaintext.len())
        .ok_or_else(|| CryptError::Format("plaintext length overflow".into()))?;
    let target_len = compute_padded_target_len(core_len)?;

    let mut out = Zeroizing::new(vec![0u8; target_len]);
    out[0] = SGPG_V2_INNER_VERSION;
    out[1..9].copy_from_slice(&(plaintext.len() as u64).to_be_bytes());
    out[9..9 + plaintext.len()].copy_from_slice(plaintext);
    OsRng.fill_bytes(&mut out[core_len..]);
    Ok(out)
}

/// 解包 SGPGv2 内层明文封装（须在 Poly1305 AEAD 认证解密后调用）
pub fn unpad_sgpg_v2_plaintext(inner: &[u8]) -> Result<&[u8], CryptError> {
    if inner.len() < 9 {
        return Err(CryptError::Format("Invalid SGPGv2 padded payload: truncated header".into()));
    }
    if inner[0] != SGPG_V2_INNER_VERSION {
        return Err(CryptError::Format(format!(
            "Unsupported SGPGv2 inner payload version: 0x{:02x}",
            inner[0]
        )));
    }
    let pt_len_u64 = u64::from_be_bytes([
        inner[1], inner[2], inner[3], inner[4], inner[5], inner[6], inner[7], inner[8],
    ]);
    let pt_len = usize::try_from(pt_len_u64)
        .map_err(|_| CryptError::Format("SGPGv2 plaintext length overflow".into()))?;
    let body_end = 9usize
        .checked_add(pt_len)
        .ok_or_else(|| CryptError::Format("SGPGv2 plaintext bounds overflow".into()))?;
    if body_end > inner.len() {
        return Err(CryptError::Format(
            "Invalid SGPGv2 padded payload: plaintext length exceeds container".into(),
        ));
    }
    Ok(&inner[9..body_end])
}

/// 解析后的 SCFv2 文件外层数据（不含明文签名/签名者公钥）
#[derive(Debug)]
pub struct UnpackedPubencV2 {
    pub ephemeral_pub: [u8; 32],
    pub nonce: [u8; 24],
    pub aad: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// 零拷贝切片视图：解析后的 SCFv2 文件外层数据（借用输入切片，避免解密时深拷贝整份密文）
#[derive(Debug)]
pub struct UnpackedPubencV2Ref<'a> {
    pub ephemeral_pub: [u8; 32],
    pub nonce: [u8; 24],
    pub aad: &'a [u8],
    pub ciphertext: &'a [u8],
}

/// 为 SCFv2 派生与临时公钥和接收者公钥绑定的页隔离锁页对称 AEAD 密钥
pub fn derive_pubenc_v2_symmetric_key_locked(
    shared_secret: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    recipient_pub: &[u8; 32],
) -> Result<LockedArray<KEY_LEN>, CryptError> {
    let mut info = Zeroizing::new(Vec::with_capacity(b"yacrypt-file-encryption-v2:".len() + 32));
    info.extend_from_slice(b"yacrypt-file-encryption-v2:");
    info.extend_from_slice(recipient_pub);
    derive_symmetric_key_from_shared_secret_locked(shared_secret, ephemeral_pub, &info)
}

/// 为 SCFv2 派生与临时公钥和接收者公钥绑定的对称 AEAD 密钥
pub fn derive_pubenc_v2_symmetric_key(
    shared_secret: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    recipient_pub: &[u8; 32],
) -> Zeroizing<[u8; KEY_LEN]> {
    let mut info = Zeroizing::new(Vec::with_capacity(b"yacrypt-file-encryption-v2:".len() + 32));
    info.extend_from_slice(b"yacrypt-file-encryption-v2:");
    info.extend_from_slice(recipient_pub);
    derive_symmetric_key_from_shared_secret(shared_secret, ephemeral_pub, &info)
}

/// 构建 SCFv2 内层 Ed25519 签名转录本：
/// `b"yacrypt-scfv2-sig:" (18B) || ephemeral_pub (32B) || recipient_pub (32B) || SHA256(plaintext) (32B)`
/// 绑定临时公钥与目标接收者公钥，防止接收者或攻击者跨文件/跨接收者移植签名，且避免对大明文做双份拷贝。
pub fn build_pubenc_v2_sig_transcript(
    ephemeral_pub: &[u8; 32],
    recipient_pub: &[u8; 32],
    plaintext: &[u8],
) -> Zeroizing<[u8; 114]> {
    let mut digest = Sha256::digest(plaintext);
    let mut out = Zeroizing::new([0u8; 114]);
    out[..18].copy_from_slice(b"yacrypt-scfv2-sig:");
    out[18..50].copy_from_slice(ephemeral_pub);
    out[50..82].copy_from_slice(recipient_pub);
    out[82..114].copy_from_slice(digest.as_slice());
    digest.as_mut_slice().zeroize();
    out
}

/// 打包 SCFv2 内层密文载荷：
/// `inner_version(1B=0x02) + sig_flag(1B) + [vk(32B)+sig(64B) if sig_flag==1] + plaintext_len(8B) + plaintext + random_padding`
pub fn pack_pubenc_v2_inner_payload(
    plaintext: &[u8],
    signature: Option<&PubencSignature>,
) -> Result<Zeroizing<Vec<u8>>, CryptError> {
    let sig_bytes_len = if signature.is_some() { 32 + 64 } else { 0 };
    let header_len = 1usize + 1usize + sig_bytes_len + 8usize;
    let core_len = header_len
        .checked_add(plaintext.len())
        .ok_or_else(|| CryptError::Format("plaintext length overflow".into()))?;
    let target_len = compute_padded_target_len(core_len)?;

    let mut out = Zeroizing::new(vec![0u8; target_len]);
    let mut idx = 0usize;
    out[idx] = PUBENC_V2_INNER_VERSION;
    idx += 1;

    if let Some(sig) = signature {
        out[idx] = PUBENC_FLAG_HAS_SIGNATURE;
        idx += 1;
        out[idx..idx + 32].copy_from_slice(&sig.verifying_key);
        idx += 32;
        out[idx..idx + 64].copy_from_slice(&sig.signature);
        idx += 64;
    } else {
        out[idx] = 0x00;
        idx += 1;
    }

    out[idx..idx + 8].copy_from_slice(&(plaintext.len() as u64).to_be_bytes());
    idx += 8;
    out[idx..idx + plaintext.len()].copy_from_slice(plaintext);
    idx += plaintext.len();
    OsRng.fill_bytes(&mut out[idx..]);
    Ok(out)
}

/// 解包 SCFv2 内层载荷（须在 XChaCha20-Poly1305 认证解密后调用）
pub fn unpack_pubenc_v2_inner_payload(
    inner: &[u8],
) -> Result<(&[u8], Option<PubencSignature>), CryptError> {
    if inner.len() < 2 {
        return Err(CryptError::Format("Invalid SCFv2 inner payload: truncated header".into()));
    }
    if inner[0] != PUBENC_V2_INNER_VERSION {
        return Err(CryptError::Format(format!(
            "Unsupported SCFv2 inner payload version: 0x{:02x}",
            inner[0]
        )));
    }
    let sig_flag = inner[1];
    let mut idx = 2usize;
    let signature = match sig_flag {
        0x00 => None,
        PUBENC_FLAG_HAS_SIGNATURE => {
            let sig_end = idx + 32 + 64;
            if inner.len() < sig_end {
                return Err(CryptError::Format(
                    "Invalid SCFv2 inner payload: missing signature block".into(),
                ));
            }
            let mut vk = [0u8; 32];
            vk.copy_from_slice(&inner[idx..idx + 32]);
            let mut sig = [0u8; 64];
            sig.copy_from_slice(&inner[idx + 32..sig_end]);
            idx = sig_end;
            Some(PubencSignature { verifying_key: vk, signature: sig })
        }
        other => {
            return Err(CryptError::Format(format!(
                "Invalid SCFv2 inner signature flag: 0x{:02x}",
                other
            )));
        }
    };

    if inner.len() < idx + 8 {
        return Err(CryptError::Format(
            "Invalid SCFv2 inner payload: missing plaintext length".into(),
        ));
    }
    let pt_len_u64 = u64::from_be_bytes([
        inner[idx],
        inner[idx + 1],
        inner[idx + 2],
        inner[idx + 3],
        inner[idx + 4],
        inner[idx + 5],
        inner[idx + 6],
        inner[idx + 7],
    ]);
    idx += 8;
    let pt_len = usize::try_from(pt_len_u64)
        .map_err(|_| CryptError::Format("SCFv2 plaintext length overflow".into()))?;
    let pt_end = idx
        .checked_add(pt_len)
        .ok_or_else(|| CryptError::Format("SCFv2 plaintext bounds overflow".into()))?;
    if pt_end > inner.len() {
        return Err(CryptError::Format(
            "Invalid SCFv2 inner payload: plaintext length exceeds container".into(),
        ));
    }
    Ok((&inner[idx..pt_end], signature))
}

pub(crate) fn encode_pubenc_v2_header(
    ephemeral_pub: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext_len: usize,
) -> Result<Vec<u8>, CryptError> {
    let aad_len = u16::try_from(aad.len())
        .map_err(|_| CryptError::Format("AAD length exceeds maximum of 65535 bytes".into()))?;

    let header_len = 5 + 1 + 32 + 24 + 2 + aad.len() + 8;
    let mut out = Vec::with_capacity(header_len);
    out.extend_from_slice(PUBENC_V2_MAGIC);
    out.push(0x00);
    out.extend_from_slice(ephemeral_pub);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&aad_len.to_be_bytes());
    out.extend_from_slice(aad);
    out.extend_from_slice(&(ciphertext_len as u64).to_be_bytes());
    Ok(out)
}

/// 打包 SCFv2 外层容器（flags 恒为 0x00，绝不在外层暴露签名存在性、签名者公钥或未填充大小）
/// 格式: MAGIC("SCFv2",5) + flags(1, 0x00) + ephemeral_pub(32) + nonce(24) + aad_len(2) + aad + ct_len(8) + ct
pub fn pack_pubenc_v2_blob(
    ephemeral_pub: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptError> {
    let mut out = encode_pubenc_v2_header(ephemeral_pub, nonce, aad, ciphertext.len())?;
    out.reserve_exact(ciphertext.len());
    out.extend_from_slice(ciphertext);
    Ok(out)
}

/// 解析 SCFv2 外层容器
pub fn unpack_pubenc_v2_blob(data: &[u8]) -> Result<UnpackedPubencV2, CryptError> {
    let v = unpack_pubenc_v2_blob_ref(data)?;
    Ok(UnpackedPubencV2 {
        ephemeral_pub: v.ephemeral_pub,
        nonce: v.nonce,
        aad: v.aad.to_vec(),
        ciphertext: v.ciphertext.to_vec(),
    })
}

/// 零拷贝解析 SCFv2 外层容器（aad 与 ciphertext 直接借用自 `data`）
pub fn unpack_pubenc_v2_blob_ref(data: &[u8]) -> Result<UnpackedPubencV2Ref<'_>, CryptError> {
    let magic_slice = data
        .get(..PUBENC_V2_MAGIC.len())
        .ok_or_else(|| CryptError::Format("pubenc blob too small".into()))?;
    if magic_slice == LEGACY_SCFV1_MAGIC {
        return Err(CryptError::Format(
            "Legacy SCFv1 (.pubenc) container format has been retired; re-encrypt with SCFv2"
                .into(),
        ));
    }
    if magic_slice != PUBENC_V2_MAGIC {
        return Err(CryptError::Format("bad magic — not a valid SCFv2 pubenc file".into()));
    }

    let mut cursor = &data[PUBENC_V2_MAGIC.len()..];
    let hdr = read_pubenc_v2_header_after_magic(&mut cursor, data.len() as u64)?;
    let aad = &data[hdr.aad_offset..hdr.aad_offset + hdr.aad.len()];
    let ciphertext = &data[hdr.header_len..hdr.header_len + hdr.ciphertext_len];

    Ok(UnpackedPubencV2Ref { ephemeral_pub: hdr.ephemeral_pub, nonce: hdr.nonce, aad, ciphertext })
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── derive_key ─────────────────────────────────────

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

    // ── encrypted blob ─────────────────────────────────

    #[test]
    fn encrypted_blob_roundtrip() {
        let salt = vec![1u8; 16];
        let nonce = vec![2u8; 24];
        let aad = b"fp=ABCD|type=ed25519";
        let ct = vec![3u8; 100];

        let blob = pack_encrypted_blob(65536, 2, 1, &salt, &nonce, aad, &ct).unwrap();
        let p = unpack_encrypted_blob(&blob).unwrap();

        assert_eq!(p.mem_kib, 65536);
        assert_eq!(p.t_cost, 2);
        assert_eq!(p.p_cost, 1);
        assert_eq!(p.salt, salt);
        assert_eq!(p.nonce, nonce);
        assert_eq!(p.aad, aad.to_vec());
        assert_eq!(p.ciphertext, ct);
    }

    #[test]
    fn encrypted_blob_rejects_bad_magic() {
        let r = unpack_encrypted_blob(b"BADMAGrest_of_data_padding_aaaa");
        assert!(matches!(r, Err(CryptError::Format(_))));
    }

    #[test]
    fn encrypted_blob_rejects_empty() {
        assert!(unpack_encrypted_blob(&[]).is_err());
    }

    #[test]
    fn encrypted_blob_rejects_truncated() {
        assert!(unpack_encrypted_blob(MAGIC).is_err());
    }

    #[test]
    fn encrypted_blob_rejects_invalid_nonce_len() {
        let mut raw = Vec::new();
        raw.extend_from_slice(MAGIC);
        raw.extend_from_slice(&256u32.to_be_bytes());
        raw.extend_from_slice(&1u32.to_be_bytes());
        raw.extend_from_slice(&1u32.to_be_bytes());
        raw.push(16);
        raw.extend_from_slice(&[0u8; 16]);
        raw.push(23);
        raw.extend_from_slice(&[0u8; 23]);
        raw.extend_from_slice(&0u16.to_be_bytes());
        raw.extend_from_slice(&40u64.to_be_bytes());
        raw.extend_from_slice(&[0u8; 40]);

        assert!(matches!(unpack_encrypted_blob(&raw), Err(CryptError::Format(_))));
    }

    #[test]
    fn encrypted_blob_rejects_overflow_ct_len() {
        let mut raw = Vec::new();
        raw.extend_from_slice(MAGIC);
        raw.extend_from_slice(&256u32.to_be_bytes());
        raw.extend_from_slice(&1u32.to_be_bytes());
        raw.extend_from_slice(&1u32.to_be_bytes());
        raw.push(16);
        raw.extend_from_slice(&[0u8; 16]);
        raw.push(24);
        raw.extend_from_slice(&[0u8; 24]);
        raw.extend_from_slice(&0u16.to_be_bytes());
        raw.extend_from_slice(&u64::MAX.to_be_bytes());
        raw.extend_from_slice(b"JUNK");

        assert!(matches!(unpack_encrypted_blob(&raw), Err(CryptError::Format(_))));
    }

    #[test]
    fn encrypted_blob_rejects_trailing_bytes() {
        let mut blob =
            pack_encrypted_blob(256, 1, 1, &[1u8; 16], &[2u8; 24], b"aad", &[3u8; 32]).unwrap();
        blob.push(0xFF);
        assert!(matches!(unpack_encrypted_blob(&blob), Err(CryptError::Format(_))));
    }

    #[test]
    fn pack_encrypted_blob_rejects_oversized_aad() {
        let big_aad = vec![b'A'; 65536];
        let r = pack_encrypted_blob(256, 1, 1, &[1u8; 16], &[2u8; 24], &big_aad, &[3u8; 32]);
        assert!(matches!(r, Err(CryptError::Format(_))));
    }

    // ── SCFv2 outer blob bounds & retired SCFv1 rejection ──

    #[test]
    fn pubenc_v2_rejects_retired_scfv1_and_bad_magic() {
        let err_v1 = unpack_pubenc_v2_blob(b"SCFv1\x00rest_of_legacy_payload").unwrap_err();
        assert!(err_v1.to_string().contains("retired"));
        assert!(matches!(unpack_pubenc_v2_blob(b"WRONG"), Err(CryptError::Format(_))));
    }

    #[test]
    fn pubenc_v2_rejects_overflow_ct_len_and_trailing_bytes_and_oversized_aad() {
        let mut raw = Vec::new();
        raw.extend_from_slice(PUBENC_V2_MAGIC);
        raw.push(0x00);
        raw.extend_from_slice(&[0u8; 32]);
        raw.extend_from_slice(&[0u8; 24]);
        raw.extend_from_slice(&0u16.to_be_bytes());
        raw.extend_from_slice(&u64::MAX.to_be_bytes());
        raw.extend_from_slice(b"JUNK");
        assert!(matches!(unpack_pubenc_v2_blob(&raw), Err(CryptError::Format(_))));

        let mut blob =
            pack_pubenc_v2_blob(&[0xAAu8; 32], &[0xBBu8; 24], b"v=2", &[1u8; 20]).unwrap();
        blob.push(0x00);
        assert!(matches!(unpack_pubenc_v2_blob(&blob), Err(CryptError::Format(_))));

        let big_aad = vec![b'B'; 65536];
        let r = pack_pubenc_v2_blob(&[0xAAu8; 32], &[0xBBu8; 24], &big_aad, &[1u8; 20]);
        assert!(matches!(r, Err(CryptError::Format(_))));
    }

    // ── encrypt / decrypt ──────────────────────────────

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let key = [42u8; KEY_LEN];
        let nonce = [7u8; XNONCE_LEN];
        let pt = b"Hello, secret message!";
        let aad = b"associated-data";

        let ct = encrypt_with_aad(&key, &nonce, pt, aad).unwrap();
        assert_ne!(ct, pt.to_vec());

        let dec = decrypt_with_aad(&key, &nonce, &ct, aad).unwrap();
        assert_eq!(dec.as_slice(), pt);
    }

    #[test]
    fn decrypt_with_aad_rejects_invalid_nonce_len() {
        let r = decrypt_with_aad(&[42u8; KEY_LEN], &[7u8; 23], &[0u8; 32], b"a");
        assert!(matches!(r, Err(CryptError::Crypto(_))));
    }

    #[test]
    fn decrypt_fails_wrong_key() {
        let ct = encrypt_with_aad(&[42u8; KEY_LEN], &[7u8; XNONCE_LEN], b"x", b"a").unwrap();
        assert!(decrypt_with_aad(&[99u8; KEY_LEN], &[7u8; XNONCE_LEN], &ct, b"a").is_err());
    }

    #[test]
    fn decrypt_fails_wrong_aad() {
        let key = [42u8; KEY_LEN];
        let nonce = [7u8; XNONCE_LEN];
        let ct = encrypt_with_aad(&key, &nonce, b"x", b"good").unwrap();
        assert!(decrypt_with_aad(&key, &nonce, &ct, b"bad").is_err());
    }

    #[test]
    fn decrypt_fails_tampered_ciphertext() {
        let key = [42u8; KEY_LEN];
        let nonce = [7u8; XNONCE_LEN];
        let mut ct = encrypt_with_aad(&key, &nonce, b"x", b"a").unwrap();
        ct[0] ^= 0xFF;
        assert!(decrypt_with_aad(&key, &nonce, &ct, b"a").is_err());
    }

    // ── HKDF ───────────────────────────────────────────

    #[test]
    fn hkdf_deterministic() {
        let s = [0xABu8; 32];
        let k1 = derive_symmetric_key_from_shared_secret(&s, &[0xCDu8; 32], b"info");
        let k2 = derive_symmetric_key_from_shared_secret(&s, &[0xCDu8; 32], b"info");
        assert_eq!(k1, k2);
    }

    #[test]
    fn hkdf_different_info() {
        let s = [0xABu8; 32];
        let k1 = derive_symmetric_key_from_shared_secret(&s, &[0xCDu8; 32], b"A");
        let k2 = derive_symmetric_key_from_shared_secret(&s, &[0xCDu8; 32], b"B");
        assert_ne!(k1, k2);
    }

    // ── Full E2E ───────────────────────────────────────

    #[test]
    fn full_blob_e2e() {
        let pw = "test-password-1234";
        let salt = [0x11u8; SALT_LEN];
        let nonce = [0x22u8; XNONCE_LEN];
        let aad = b"fp=ABCD|type=ed25519";
        let pt = b"secret key data";

        let key = derive_key(pw, &salt, 256, 1, 1).unwrap();
        let ct = encrypt_with_aad(&key, &nonce, pt, aad).unwrap();
        let blob = pack_encrypted_blob(256, 1, 1, &salt, &nonce, aad, &ct).unwrap();

        let p = unpack_encrypted_blob(&blob).unwrap();
        let k2 = derive_key(pw, &p.salt, p.mem_kib, p.t_cost, p.p_cost).unwrap();
        let dec = decrypt_with_aad(&k2, &p.nonce, &p.ciphertext, &p.aad).unwrap();
        assert_eq!(dec.as_slice(), pt);
    }

    #[test]
    fn full_scfv2_e2e() {
        use chacha20poly1305::aead::OsRng;
        use rand::RngCore;
        use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret};

        let pt = b"Sensitive document";
        let recipient = StaticSecret::random_from_rng(OsRng);
        let recipient_pub = X25519PublicKey::from(&recipient);
        let recipient_bytes = recipient_pub.to_bytes();

        let eph = EphemeralSecret::random_from_rng(OsRng);
        let eph_pub = X25519PublicKey::from(&eph);
        let eph_bytes = eph_pub.to_bytes();
        let shared = eph.diffie_hellman(&recipient_pub);
        let sym = derive_pubenc_v2_symmetric_key(shared.as_bytes(), &eph_bytes, &recipient_bytes);
        let mut nonce = [0u8; XNONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let inner = pack_pubenc_v2_inner_payload(pt, None).unwrap();
        let aad = format!("v=2|ephemeral_pub={}", hex::encode(eph_bytes));
        let ct = encrypt_with_aad(&sym, &nonce, &inner, aad.as_bytes()).unwrap();

        let blob = pack_pubenc_v2_blob(&eph_bytes, &nonce, aad.as_bytes(), &ct).unwrap();
        let p = unpack_pubenc_v2_blob(&blob).unwrap();

        let shared2 = recipient.diffie_hellman(&X25519PublicKey::from(p.ephemeral_pub));
        let sym2 =
            derive_pubenc_v2_symmetric_key(shared2.as_bytes(), &p.ephemeral_pub, &recipient_bytes);
        let dec = decrypt_with_aad(&sym2, &p.nonce, &p.ciphertext, &p.aad).unwrap();
        let (recovered_pt, sig_opt) = unpack_pubenc_v2_inner_payload(&dec).unwrap();
        assert_eq!(recovered_pt, pt);
        assert!(sig_opt.is_none());
    }

    #[test]
    fn padme_len_monotonic_and_bounded() {
        assert_eq!(padme_len(0).unwrap(), 0);
        assert_eq!(padme_len(1).unwrap(), 1);
        assert_eq!(padme_len(8).unwrap(), 8);
        assert_eq!(padme_len(9).unwrap(), 10);
        assert_eq!(padme_len(1024).unwrap(), 1024);
        assert_eq!(padme_len(1088).unwrap(), 1088);
        assert_eq!(padme_len(1089).unwrap(), 1152);
        for n in [0usize, 1, 7, 9, 100, 1023, 1024, 1025, 65537, 1_048_577] {
            let p = padme_len(n).unwrap();
            assert!(p >= n, "padme_len({}) = {} < {}", n, p, n);
            if n > 0 {
                // Overhead bounded (< 12.5% for Padmé)
                assert!(p <= n + (n / 8).max(8));
            }
        }
    }

    #[test]
    fn sgpg_v2_padding_roundtrip_and_bounds() {
        for pt in [b"".as_slice(), b"a", b"hello secret payload", &vec![0x5Au8; 5000]] {
            let padded = pad_sgpg_v2_plaintext(pt).unwrap();
            assert!(padded.len() >= PADDING_MIN_FLOOR_BYTES + PADDING_MIN_JITTER_BYTES);
            assert!(padded.len() >= 9 + pt.len() + PADDING_MIN_JITTER_BYTES);
            let recovered = unpad_sgpg_v2_plaintext(&padded).unwrap();
            assert_eq!(recovered, pt);
        }

        // Exact lengths vary randomly across repeated calls for the same plaintext
        let same = b"exact length test";
        let lens: std::collections::HashSet<usize> =
            (0..24).map(|_| pad_sgpg_v2_plaintext(same).unwrap().len()).collect();
        assert!(lens.len() > 1, "expected randomized padded lengths, got {:?}", lens);

        // Reject truncated / bad version / out-of-bounds plaintext_len
        assert!(unpad_sgpg_v2_plaintext(&[]).is_err());
        assert!(unpad_sgpg_v2_plaintext(&[0x01; 16]).is_err());
        let mut oob = vec![SGPG_V2_INNER_VERSION, 0, 0, 0, 0, 0, 0, 0, 100];
        oob.extend_from_slice(&[0u8; 10]);
        assert!(unpad_sgpg_v2_plaintext(&oob).is_err());
    }

    #[test]
    fn sgpg_v2_pack_and_unpack_version_dispatch() {
        let salt = [0x11u8; SALT_LEN];
        let nonce = [0x22u8; XNONCE_LEN];
        let aad = b"type=file|v=2";
        let pt = pad_sgpg_v2_plaintext(b"symmetric v2 content").unwrap();
        let key = derive_key("test-password-1234", &salt, 256, 1, 1).unwrap();
        let ct = encrypt_with_aad(&key, &nonce, &pt, aad).unwrap();
        let blob = pack_encrypted_blob_v2(256, 1, 1, &salt, &nonce, aad, &ct).unwrap();

        // Keystore v1-only parser MUST reject SGPGv2
        assert!(unpack_encrypted_blob(&blob).is_err());

        // Version-aware parser accepts SGPGv2 and preserves roundtrip
        let parsed = unpack_encrypted_blob_any(&blob).unwrap();
        assert_eq!(parsed.version, 2);
        let dec =
            decrypt_with_aad(&key, &parsed.blob.nonce, &parsed.blob.ciphertext, &parsed.blob.aad)
                .unwrap();
        assert_eq!(unpad_sgpg_v2_plaintext(&dec).unwrap(), b"symmetric v2 content");
    }

    #[test]
    fn scfv2_inner_payload_and_outer_blob_roundtrip() {
        let sig = PubencSignature { verifying_key: [0x33u8; 32], signature: [0x44u8; 64] };
        let inner_signed = pack_pubenc_v2_inner_payload(b"signed doc", Some(&sig)).unwrap();
        assert!(inner_signed.len() >= PADDING_MIN_FLOOR_BYTES + PADDING_MIN_JITTER_BYTES);
        let (pt, got_sig) = unpack_pubenc_v2_inner_payload(&inner_signed).unwrap();
        assert_eq!(pt, b"signed doc");
        let got_sig = got_sig.unwrap();
        assert_eq!(got_sig.verifying_key, sig.verifying_key);
        assert_eq!(got_sig.signature, sig.signature);

        let inner_unsigned = pack_pubenc_v2_inner_payload(b"", None).unwrap();
        let (pt2, got_sig2) = unpack_pubenc_v2_inner_payload(&inner_unsigned).unwrap();
        assert_eq!(pt2, b"");
        assert!(got_sig2.is_none());

        // Outer SCFv2 rejects non-zero flags and <16B ciphertext
        let eph = [0xAAu8; 32];
        let nonce = [0xBBu8; 24];
        let ct = vec![0xCCu8; 32];
        let mut outer = pack_pubenc_v2_blob(&eph, &nonce, b"v=2|ephemeral_pub=00", &ct).unwrap();
        assert_eq!(&outer[..5], PUBENC_V2_MAGIC);
        assert_eq!(outer[5], 0x00);
        let parsed = unpack_pubenc_v2_blob(&outer).unwrap();
        assert_eq!(parsed.ephemeral_pub, eph);
        assert_eq!(parsed.ciphertext, ct);

        outer[5] = 0x01;
        assert!(unpack_pubenc_v2_blob(&outer).is_err());

        // Transcript separates different ephemeral_pub, recipient_pub, and plaintext
        let t1 = build_pubenc_v2_sig_transcript(&[1u8; 32], &[2u8; 32], b"abc");
        let t2 = build_pubenc_v2_sig_transcript(&[1u8; 32], &[3u8; 32], b"abc");
        let t3 = build_pubenc_v2_sig_transcript(&[4u8; 32], &[2u8; 32], b"abc");
        let t4 = build_pubenc_v2_sig_transcript(&[1u8; 32], &[2u8; 32], b"abd");
        assert_ne!(t1.as_slice(), t2.as_slice());
        assert_ne!(t1.as_slice(), t3.as_slice());
        assert_ne!(t1.as_slice(), t4.as_slice());
    }

    #[test]
    fn argon2_blocks_and_pubenc_signature_implement_zeroize() {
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
    fn unpack_zero_copy_views_short_ciphertext_and_argon2_validation() {
        let salt = [0x11u8; SALT_LEN];
        let nonce = [0x22u8; XNONCE_LEN];
        let ct = [0x33u8; 32];
        let packed =
            pack_encrypted_blob_v2(256, 1, 1, &salt, &nonce, b"type=file|v=2", &ct).unwrap();
        let view = unpack_encrypted_blob_any_ref(&packed).unwrap();
        let ct_offset = packed.len() - ct.len();
        assert!(
            std::ptr::eq(view.blob.ciphertext.as_ptr(), packed[ct_offset..].as_ptr()),
            "SGPG slice unpack must borrow ciphertext directly without allocating"
        );

        let eph = [0x44u8; 32];
        let pub_packed = pack_pubenc_v2_blob(&eph, &nonce, b"v=2|ephemeral_pub=00", &ct).unwrap();
        let pub_view = unpack_pubenc_v2_blob_ref(&pub_packed).unwrap();
        let pub_ct_offset = pub_packed.len() - ct.len();
        assert!(
            std::ptr::eq(pub_view.ciphertext.as_ptr(), pub_packed[pub_ct_offset..].as_ptr()),
            "SCFv2 slice unpack must borrow ciphertext directly without allocating"
        );

        // SGPG unpack must also reject ciphertexts shorter than 16-byte Poly1305 tag
        let too_short =
            pack_encrypted_blob_v2(256, 1, 1, &salt, &nonce, b"type=file|v=2", &[0xAAu8; 15])
                .unwrap();
        assert!(unpack_encrypted_blob_any(&too_short).is_err());

        assert!(validate_argon2_params(256, 1, 1).is_ok());
        assert!(validate_argon2_params(MIN_ARGON_M_COST_KIB - 1, 1, 1).is_err());
        assert!(validate_argon2_params(MAX_ARGON_M_COST_KIB + 1, 1, 1).is_err());
        assert!(validate_argon2_params(256, 0, 1).is_err());
        assert!(validate_argon2_params(256, 1, MAX_ARGON_P_COST + 1).is_err());
    }

    #[test]
    fn unified_streaming_header_readers_match_zero_copy_unpack() {
        let salt = [0x51u8; SALT_LEN];
        let nonce = [0x62u8; XNONCE_LEN];
        let ct = [0x73u8; 40];
        let sgpg = pack_encrypted_blob_v2(256, 2, 1, &salt, &nonce, b"type=file|v=2", &ct).unwrap();
        let mut sgpg_cur = std::io::Cursor::new(&sgpg[MAGIC_V2.len()..]);
        let sgpg_hdr = read_sgpg_header_after_magic(&mut sgpg_cur, sgpg.len() as u64, 2).unwrap();
        let sgpg_view = unpack_encrypted_blob_any_ref(&sgpg).unwrap();
        assert_eq!(sgpg_hdr.version, sgpg_view.version);
        assert_eq!(sgpg_hdr.mem_kib, sgpg_view.blob.mem_kib);
        assert_eq!(sgpg_hdr.t_cost, sgpg_view.blob.t_cost);
        assert_eq!(sgpg_hdr.p_cost, sgpg_view.blob.p_cost);
        assert_eq!(sgpg_hdr.aad.as_slice(), sgpg_view.blob.aad);
        assert_eq!(sgpg_hdr.ciphertext_len, sgpg_view.blob.ciphertext.len());
        // Reader stopped right before ciphertext payload
        assert_eq!(sgpg_cur.position() as usize + MAGIC_V2.len(), sgpg_hdr.header_len);

        let eph = [0x84u8; 32];
        let scf = pack_pubenc_v2_blob(&eph, &nonce, b"v=2|ephemeral_pub=00", &ct).unwrap();
        let mut scf_cur = std::io::Cursor::new(&scf[PUBENC_V2_MAGIC.len()..]);
        let scf_hdr = read_pubenc_v2_header_after_magic(&mut scf_cur, scf.len() as u64).unwrap();
        let scf_view = unpack_pubenc_v2_blob_ref(&scf).unwrap();
        assert_eq!(scf_hdr.ephemeral_pub, scf_view.ephemeral_pub);
        assert_eq!(scf_hdr.nonce, scf_view.nonce);
        assert_eq!(scf_hdr.aad.as_slice(), scf_view.aad);
        assert_eq!(scf_hdr.ciphertext_len, scf_view.ciphertext.len());
        assert_eq!(scf_cur.position() as usize + PUBENC_V2_MAGIC.len(), scf_hdr.header_len);
    }

    #[test]
    fn aead_in_place_matches_allocating_aead_and_avoids_reallocation() {
        let key = [0x42u8; KEY_LEN];
        let nonce = [0x24u8; XNONCE_LEN];
        let aad = b"v=2|ephemeral_pub=00";
        let pt = b"in-place XChaCha20-Poly1305 payload verification";

        let expected_ct = encrypt_with_aad(&key, &nonce, pt, aad).unwrap();

        let mut buf = Zeroizing::new(Vec::with_capacity(pt.len() + 16));
        buf.extend_from_slice(pt);
        let initial_ptr = buf.as_ptr();
        let initial_cap = buf.capacity();

        encrypt_in_place_with_aad(&key, &nonce, aad, &mut buf).unwrap();
        assert_eq!(&*buf, &expected_ct);
        assert_eq!(buf.as_ptr(), initial_ptr, "encrypt_in_place must not reallocate");
        assert_eq!(buf.capacity(), initial_cap);

        // Wrong key, wrong AAD, tampered tag, bad nonce, and short buffer all fail closed
        let mut wrong_key = key;
        wrong_key[0] ^= 0x01;
        let mut copy = buf.clone();
        assert!(decrypt_in_place_with_aad(&wrong_key, &nonce, aad, &mut copy).is_err());
        assert!(decrypt_in_place_with_aad(&key, &nonce, b"wrong-aad", &mut copy).is_err());
        assert!(decrypt_in_place_with_aad(&key, &[0u8; 12], aad, &mut copy).is_err());
        let mut short_buf = vec![0u8; 15];
        assert!(decrypt_in_place_with_aad(&key, &nonce, aad, &mut short_buf).is_err());
        copy[0] ^= 0xFF;
        assert!(decrypt_in_place_with_aad(&key, &nonce, aad, &mut copy).is_err());

        // Valid in-place decryption restores exact plaintext without reallocating
        decrypt_in_place_with_aad(&key, &nonce, aad, &mut buf).unwrap();
        assert_eq!(buf.as_slice(), pt);
        assert_eq!(buf.as_ptr(), initial_ptr, "decrypt_in_place must not reallocate");
    }

    #[test]
    fn read_exact_ciphertext_and_check_eof_avoids_over_allocation_and_detects_bounds() {
        let data = vec![0x5Au8; 4096];
        let mut cursor = std::io::Cursor::new(data.as_slice());
        let buf = read_exact_ciphertext_and_check_eof(&mut cursor, data.len()).unwrap();
        assert_eq!(buf.as_slice(), data.as_slice());
        assert_eq!(
            buf.capacity(),
            data.len(),
            "exact ciphertext reader must not trigger 2x Vec reallocation on EOF probe"
        );

        let mut short_cur = std::io::Cursor::new(&data[..data.len() - 1]);
        let short_err =
            read_exact_ciphertext_and_check_eof(&mut short_cur, data.len()).unwrap_err();
        assert!(short_err.to_string().contains("missing ciphertext bytes"));

        let mut trailing_data = data.clone();
        trailing_data.push(0xFF);
        let mut trail_cur = std::io::Cursor::new(trailing_data.as_slice());
        let trail_err =
            read_exact_ciphertext_and_check_eof(&mut trail_cur, data.len()).unwrap_err();
        assert!(trail_err.to_string().contains("trailing bytes"));
    }
}
