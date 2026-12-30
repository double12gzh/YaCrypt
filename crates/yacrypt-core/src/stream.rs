//! `SCFv3` / `SGPGv3` STREAM 分块认证加密、CTX 32B 密钥承诺与双模（RAM / 隐藏暂存文件）先验后显引擎
//!
//! 协议安全不变量（ADR-1 / ADR-2 / YC-010）：
//! - **O(1) 流式加密内存**：按 64 KiB 分块流式读取明文并加密落盘，彻底解除 512 MiB 内存体积上限；
//! - **CMT-4 密钥与头部承诺（CTX）**：在末尾 `0x03` 帧额外计算 32B `SHA256("yacrypt-ctx-v3:" || K_cmt || final_nonce || header_hash || poly1305_tag)`，
//!   同时把完整外层头部摘要 `header_hash` 作为每个分块的 AEAD AAD，阻断多密钥碰撞（Invisible Salamanders）与外层头字段篡改；
//! - **防重排/防截断/防尾随**：每块 24B XNonce 严格编码 `nonce_prefix(15B) || chunk_index(u64 BE) || is_final(0x00/0x01)`，
//!   末尾密文帧内验证 `total_plaintext_len`、`total_data_chunks` 与 1 字节 EOF 探测；
//! - **长度混淆填充（Padmé + 随机抖动）**：以 `0x02` 随机填充块 + 末尾 `0x03` 帧尾填充隐藏真实明文长度；
//! - **Verify-Before-Visible 双模解密**：`<= 128 MiB` 纯内存缓冲零落盘，`> 128 MiB` 写入同目录隐藏 `0600` `.yacrypt_dec_<16hex>` 并绑定 RAII 清理守卫，
//!   仅在 CTX + 长度 + EOF + Ed25519 `verify_strict()` + 信任锚全部通过后才原子发布到目标路径。

use crate::archive::{extract_verified_tar_archive, ExtractOutcome, VerifiedTarSource};
use crate::constants::{
    KEY_LEN, MAGIC_V3, PUBENC_FLAG_HAS_SIGNATURE, PUBENC_V3_MAGIC, SALT_LEN,
    STREAM_CHUNK_PLAINTEXT_BYTES, STREAM_CTX_TAG_LEN, STREAM_FRAME_TYPE_DATA,
    STREAM_FRAME_TYPE_PADDING, STREAM_FRAME_TYPE_TRAILER, STREAM_NONCE_PREFIX_LEN, XNONCE_LEN,
};
use crate::crypto::{
    compute_padded_target_len_u64, read_exact_or_format, validate_argon2_params, PubencSignature,
};
use crate::error::CryptError;
use crate::progress::{OperationControl, ProgressStage};
use crate::secret::LockedArray;
use crate::utils::{parse_aad_map, write_file_strict_with_options, StagedTempFile};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit, OsRng},
    Tag, XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{BufWriter, ErrorKind, Read, Write},
    path::Path,
};
use zeroize::{Zeroize, Zeroizing};

const FRAME_FLAG_NON_FINAL: u8 = 0x00;
const FRAME_FLAG_FINAL: u8 = 0x01;
const POLY1305_TAG_LEN: usize = 16;
const NON_FINAL_MIN_WIRE_PAYLOAD: usize = 1 + 1 + POLY1305_TAG_LEN; // type(1) + >=1B data/pad + tag(16)
const NON_FINAL_MAX_WIRE_PAYLOAD: usize = 1 + STREAM_CHUNK_PLAINTEXT_BYTES + POLY1305_TAG_LEN;
const SGPGV3_TRAILER_BASE_LEN: usize = 1 + 8 + 8; // type(1) + pt_len(8) + data_chunks(8)
const SCFV3_UNSIGNED_TRAILER_BASE_LEN: usize = 1 + 8 + 8 + 1; // + sig_flag(1)
const SCFV3_SIGNED_TRAILER_BASE_LEN: usize = 1 + 8 + 8 + 1 + 32 + 64; // + vk(32) + sig(64)
const MAX_TRAILER_PLAINTEXT_LEN: usize =
    SCFV3_SIGNED_TRAILER_BASE_LEN + STREAM_CHUNK_PLAINTEXT_BYTES;
const MIN_SGPGV3_FINAL_WIRE_FRAME: u64 =
    1 + 4 + (SGPGV3_TRAILER_BASE_LEN + POLY1305_TAG_LEN + STREAM_CTX_TAG_LEN) as u64;
const MIN_SCFV3_FINAL_WIRE_FRAME: u64 =
    1 + 4 + (SCFV3_UNSIGNED_TRAILER_BASE_LEN + POLY1305_TAG_LEN + STREAM_CTX_TAG_LEN) as u64;

/// 页隔离锁页 STREAM 密钥对：`enc_key` 用于分块 XChaCha20-Poly1305，`cmt_key` 用于末尾 CTX 32B 密钥承诺
pub struct StreamKeys {
    pub enc_key: LockedArray<KEY_LEN>,
    pub cmt_key: LockedArray<KEY_LEN>,
}

/// 解析后的 `SCFv3` 外层容器头
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scfv3Header {
    pub ephemeral_pub: [u8; 32],
    pub nonce_prefix: [u8; STREAM_NONCE_PREFIX_LEN],
    pub aad: Vec<u8>,
    pub header_hash: [u8; 32],
    pub header_len: u64,
    pub payload_len: u64,
}

/// 解析后的 `SGPGv3` 外层容器头
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sgpgv3Header {
    pub mem_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: [u8; SALT_LEN],
    pub nonce_prefix: [u8; STREAM_NONCE_PREFIX_LEN],
    pub aad: Vec<u8>,
    pub header_hash: [u8; 32],
    pub header_len: u64,
    pub payload_len: u64,
}

/// 流式解密末尾帧校验后的元信息摘要（供 `SCFv3` 在发布明文前验证 Ed25519 签名与信任锚）
pub(crate) struct DecryptedStreamTrailer {
    pub total_plaintext_len: u64,
    pub plaintext_sha256: [u8; 32],
    pub signature: Option<PubencSignature>,
}

/// 常量时间比较 32 字节摘要/承诺标签
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}

/// 构造单分块 24 字节 XNonce：`nonce_prefix(15B) || chunk_index(8B BE) || is_final(1B)`
pub fn make_stream_nonce(
    nonce_prefix: &[u8; STREAM_NONCE_PREFIX_LEN],
    chunk_index: u64,
    is_final: bool,
) -> [u8; XNONCE_LEN] {
    let mut nonce = [0u8; XNONCE_LEN];
    nonce[..STREAM_NONCE_PREFIX_LEN].copy_from_slice(nonce_prefix);
    nonce[STREAM_NONCE_PREFIX_LEN..STREAM_NONCE_PREFIX_LEN + 8]
        .copy_from_slice(&chunk_index.to_be_bytes());
    nonce[XNONCE_LEN - 1] = if is_final { FRAME_FLAG_FINAL } else { FRAME_FLAG_NON_FINAL };
    nonce
}

/// 计算末尾帧 CTX (Bellare-Hoang CMT-4) 32 字节密钥与头部承诺标签：
/// `SHA256("yacrypt-ctx-v3:" || cmt_key(32) || final_nonce(24) || header_hash(32) || poly1305_tag(16))`
pub fn compute_ctx_tag(
    cmt_key: &[u8; KEY_LEN],
    final_nonce: &[u8; XNONCE_LEN],
    header_hash: &[u8; 32],
    poly1305_tag: &[u8; POLY1305_TAG_LEN],
) -> [u8; STREAM_CTX_TAG_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(b"yacrypt-ctx-v3:");
    hasher.update(cmt_key);
    hasher.update(final_nonce);
    hasher.update(header_hash);
    hasher.update(poly1305_tag);
    let digest = hasher.finalize();
    let mut out = [0u8; STREAM_CTX_TAG_LEN];
    out.copy_from_slice(digest.as_slice());
    out
}

fn expand_stream_keys(ikm: &[u8; 32], salt: &[u8], info: &[u8]) -> Result<StreamKeys, CryptError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = LockedArray::<64>::new_zeroed()?;
    hk.expand(info, &mut *okm).expect("HKDF-SHA256 64-byte expand must succeed");
    let mut enc_key = LockedArray::<KEY_LEN>::new_zeroed()?;
    enc_key.copy_from_slice(&okm[..KEY_LEN]);
    let mut cmt_key = LockedArray::<KEY_LEN>::new_zeroed()?;
    cmt_key.copy_from_slice(&okm[KEY_LEN..]);
    drop(okm);
    Ok(StreamKeys { enc_key, cmt_key })
}

/// 为 `SCFv3` 派生与临时公钥、接收者公钥共同绑定的 64B 页隔离流密钥 (`K_enc || K_cmt`)
pub fn derive_scfv3_stream_keys(
    shared_secret: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    recipient_pub: &[u8; 32],
) -> Result<StreamKeys, CryptError> {
    let mut info = Zeroizing::new(Vec::with_capacity(b"yacrypt-scfv3-keys:".len() + 32));
    info.extend_from_slice(b"yacrypt-scfv3-keys:");
    info.extend_from_slice(recipient_pub);
    expand_stream_keys(shared_secret, ephemeral_pub, &info)
}

/// 为 `SGPGv3` 从 Argon2id 派生密钥扩展出 64B 页隔离流密钥 (`K_enc || K_cmt`)
pub fn derive_sgpgv3_stream_keys(
    argon2_key: &[u8; KEY_LEN],
    salt: &[u8; SALT_LEN],
) -> Result<StreamKeys, CryptError> {
    expand_stream_keys(argon2_key, salt, b"yacrypt-sgpgv3-keys:")
}

/// 构造 `SCFv3` 末尾帧 Ed25519 签名转录本（154 字节定长，流式增量计算 `SHA256(plaintext)` 零额外大内存）：
/// `b"yacrypt-scfv3-sig:" (18B) || ephemeral_pub(32) || recipient_pub(32) || header_hash(32) || total_pt_len(8 BE) || SHA256(plaintext)(32)`
pub fn build_scfv3_sig_transcript(
    ephemeral_pub: &[u8; 32],
    recipient_pub: &[u8; 32],
    header_hash: &[u8; 32],
    total_plaintext_len: u64,
    plaintext_sha256: &[u8; 32],
) -> Zeroizing<[u8; 154]> {
    let mut out = Zeroizing::new([0u8; 154]);
    out[..18].copy_from_slice(b"yacrypt-scfv3-sig:");
    out[18..50].copy_from_slice(ephemeral_pub);
    out[50..82].copy_from_slice(recipient_pub);
    out[82..114].copy_from_slice(header_hash);
    out[114..122].copy_from_slice(&total_plaintext_len.to_be_bytes());
    out[122..154].copy_from_slice(plaintext_sha256);
    out
}

/// 编码 `SCFv3` 外层容器头并返回 `(原始头字节, SHA256(原始头字节))`
/// 格式：`MAGIC("SCFv3",5) || flags(1=0x00) || ephemeral_pub(32) || nonce_prefix(15) || aad_len(2 BE) || aad`
pub fn encode_scfv3_header(
    ephemeral_pub: &[u8; 32],
    nonce_prefix: &[u8; STREAM_NONCE_PREFIX_LEN],
    aad: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), CryptError> {
    let aad_len = u16::try_from(aad.len())
        .map_err(|_| CryptError::Format("AAD length exceeds maximum of 65535 bytes".into()))?;
    let mut out = Vec::with_capacity(5 + 1 + 32 + STREAM_NONCE_PREFIX_LEN + 2 + aad.len());
    out.extend_from_slice(PUBENC_V3_MAGIC);
    out.push(0x00);
    out.extend_from_slice(ephemeral_pub);
    out.extend_from_slice(nonce_prefix);
    out.extend_from_slice(&aad_len.to_be_bytes());
    out.extend_from_slice(aad);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(Sha256::digest(&out).as_slice());
    Ok((out, hash))
}

/// 编码 `SGPGv3` 外层容器头并返回 `(原始头字节, SHA256(原始头字节))`
/// 格式：`MAGIC("SGPGv3",6) || mem_kib(4) || t_cost(4) || p_cost(4) || salt_len(1=16) || salt(16) || nonce_prefix_len(1=15) || nonce_prefix(15) || aad_len(2) || aad`
pub fn encode_sgpgv3_header(
    mem_kib: u32,
    t_cost: u32,
    p_cost: u32,
    salt: &[u8; SALT_LEN],
    nonce_prefix: &[u8; STREAM_NONCE_PREFIX_LEN],
    aad: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), CryptError> {
    let aad_len = u16::try_from(aad.len())
        .map_err(|_| CryptError::Format("AAD length exceeds maximum of 65535 bytes".into()))?;
    let mut out =
        Vec::with_capacity(6 + 12 + 1 + SALT_LEN + 1 + STREAM_NONCE_PREFIX_LEN + 2 + aad.len());
    out.extend_from_slice(MAGIC_V3);
    out.extend_from_slice(&mem_kib.to_be_bytes());
    out.extend_from_slice(&t_cost.to_be_bytes());
    out.extend_from_slice(&p_cost.to_be_bytes());
    out.push(SALT_LEN as u8);
    out.extend_from_slice(salt);
    out.push(STREAM_NONCE_PREFIX_LEN as u8);
    out.extend_from_slice(nonce_prefix);
    out.extend_from_slice(&aad_len.to_be_bytes());
    out.extend_from_slice(aad);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(Sha256::digest(&out).as_slice());
    Ok((out, hash))
}

/// 从已读取 5 字节 `PUBENC_V3_MAGIC` 后的流中解析并校验 `SCFv3` 容器头与封闭 AAD
pub fn read_scfv3_header_after_magic<R: Read>(
    reader: &mut R,
    total_len: u64,
) -> Result<Scfv3Header, CryptError> {
    let mut hasher = Sha256::new();
    hasher.update(PUBENC_V3_MAGIC);

    let mut flags_buf = [0u8; 1];
    read_exact_or_format(reader, &mut flags_buf, "missing SCFv3 flags byte")?;
    if flags_buf[0] != 0x00 {
        return Err(CryptError::Format(format!("unsupported SCFv3 flags: 0x{:02x}", flags_buf[0])));
    }
    hasher.update(flags_buf);

    let mut ephemeral_pub = [0u8; 32];
    read_exact_or_format(reader, &mut ephemeral_pub, "missing ephemeral public key")?;
    hasher.update(ephemeral_pub);

    let mut nonce_prefix = [0u8; STREAM_NONCE_PREFIX_LEN];
    read_exact_or_format(reader, &mut nonce_prefix, "missing SCFv3 nonce prefix")?;
    hasher.update(nonce_prefix);

    let mut aad_len_buf = [0u8; 2];
    read_exact_or_format(reader, &mut aad_len_buf, "missing AAD length")?;
    hasher.update(aad_len_buf);
    let aad_len = u16::from_be_bytes(aad_len_buf) as usize;

    let mut aad = vec![0u8; aad_len];
    read_exact_or_format(reader, &mut aad, "missing AAD bytes")?;
    hasher.update(&aad);

    let aad_map = parse_aad_map(&aad)
        .map_err(|e| CryptError::Format(format!("Invalid SCFv3 AAD format: {}", e)))?;
    if aad_map.get("v").map(String::as_str) != Some("3") {
        return Err(CryptError::Format(
            "❌ Header integrity check FAILED — missing or invalid SCFv3 AAD version".into(),
        ));
    }
    let expected_eph_hex = hex::encode(ephemeral_pub);
    match aad_map.get("ephemeral_pub") {
        Some(eph) if eph.eq_ignore_ascii_case(&expected_eph_hex) => {}
        _ => {
            return Err(CryptError::Format(
                "❌ Header integrity check FAILED — AAD ephemeral_pub mismatch".into(),
            ));
        }
    }
    if aad_map.contains_key("sig_vk") || aad_map.contains_key("flags") || aad_map.len() != 2 {
        return Err(CryptError::Format(
            "❌ Header integrity check FAILED — unexpected fields in SCFv3 AAD".into(),
        ));
    }

    let header_len = (5 + 1 + 32 + STREAM_NONCE_PREFIX_LEN + 2 + aad_len) as u64;
    if total_len < header_len + MIN_SCFV3_FINAL_WIRE_FRAME {
        return Err(CryptError::Format("truncated SCFv3 STREAM ciphertext".into()));
    }

    let mut header_hash = [0u8; 32];
    header_hash.copy_from_slice(hasher.finalize().as_slice());

    Ok(Scfv3Header {
        ephemeral_pub,
        nonce_prefix,
        aad,
        header_hash,
        header_len,
        payload_len: total_len - header_len,
    })
}

/// 从已读取 6 字节 `MAGIC_V3` 后的流中解析并校验 `SGPGv3` 容器头、Argon2 边界与封闭 AAD
pub fn read_sgpgv3_header_after_magic<R: Read>(
    reader: &mut R,
    total_len: u64,
) -> Result<Sgpgv3Header, CryptError> {
    let mut hasher = Sha256::new();
    hasher.update(MAGIC_V3);

    let mut params_buf = [0u8; 12];
    read_exact_or_format(reader, &mut params_buf, "SGPGv3 missing Argon2 params")?;
    hasher.update(params_buf);
    let mem_kib = u32::from_be_bytes([params_buf[0], params_buf[1], params_buf[2], params_buf[3]]);
    let t_cost = u32::from_be_bytes([params_buf[4], params_buf[5], params_buf[6], params_buf[7]]);
    let p_cost = u32::from_be_bytes([params_buf[8], params_buf[9], params_buf[10], params_buf[11]]);
    validate_argon2_params(mem_kib, t_cost, p_cost).map_err(CryptError::Format)?;

    let mut salt_len_buf = [0u8; 1];
    read_exact_or_format(reader, &mut salt_len_buf, "SGPGv3 missing salt length")?;
    if salt_len_buf[0] as usize != SALT_LEN {
        return Err(CryptError::Format(format!(
            "invalid salt length: expected {}, got {}",
            SALT_LEN, salt_len_buf[0]
        )));
    }
    hasher.update(salt_len_buf);
    let mut salt = [0u8; SALT_LEN];
    read_exact_or_format(reader, &mut salt, "SGPGv3 missing salt bytes")?;
    hasher.update(salt);

    let mut np_len_buf = [0u8; 1];
    read_exact_or_format(reader, &mut np_len_buf, "SGPGv3 missing nonce prefix length")?;
    if np_len_buf[0] as usize != STREAM_NONCE_PREFIX_LEN {
        return Err(CryptError::Format(format!(
            "invalid nonce prefix length: expected {}, got {}",
            STREAM_NONCE_PREFIX_LEN, np_len_buf[0]
        )));
    }
    hasher.update(np_len_buf);
    let mut nonce_prefix = [0u8; STREAM_NONCE_PREFIX_LEN];
    read_exact_or_format(reader, &mut nonce_prefix, "SGPGv3 missing nonce prefix bytes")?;
    hasher.update(nonce_prefix);

    let mut aad_len_buf = [0u8; 2];
    read_exact_or_format(reader, &mut aad_len_buf, "SGPGv3 missing AAD length")?;
    hasher.update(aad_len_buf);
    let aad_len = u16::from_be_bytes(aad_len_buf) as usize;

    let mut aad = vec![0u8; aad_len];
    read_exact_or_format(reader, &mut aad, "SGPGv3 missing AAD bytes")?;
    hasher.update(&aad);

    let aad_map = parse_aad_map(&aad)
        .map_err(|e| CryptError::Format(format!("Invalid SGPGv3 AAD: {}", e)))?;
    if aad_map.get("type").map(String::as_str) != Some("file")
        || aad_map.get("v").map(String::as_str) != Some("3")
        || aad_map.len() != 2
    {
        return Err(CryptError::Format(
            "Invalid SGPGv3 AAD: expected exact closed keyset 'type=file|v=3'".into(),
        ));
    }

    let header_len = (6 + 12 + 1 + SALT_LEN + 1 + STREAM_NONCE_PREFIX_LEN + 2 + aad_len) as u64;
    if total_len < header_len + MIN_SGPGV3_FINAL_WIRE_FRAME {
        return Err(CryptError::Format("truncated SGPGv3 STREAM ciphertext".into()));
    }

    let mut header_hash = [0u8; 32];
    header_hash.copy_from_slice(hasher.finalize().as_slice());

    Ok(Sgpgv3Header {
        mem_kib,
        t_cost,
        p_cost,
        salt,
        nonce_prefix,
        aad,
        header_hash,
        header_len,
        payload_len: total_len - header_len,
    })
}

/// 精确读取 `dst.len()` 字节（在 `EINTR` 时立即检查协作取消，遇 EOF 返回 `CryptError::Format`）
fn read_exact_or_format_with_cancel<R: Read>(
    reader: &mut R,
    dst: &mut [u8],
    eof_msg: &str,
    ctrl: &OperationControl<'_>,
) -> Result<(), CryptError> {
    let mut filled = 0usize;
    while filled < dst.len() {
        ctrl.check_cancelled()?;
        match reader.read(&mut dst[filled..]) {
            Ok(0) => return Err(CryptError::Format(eof_msg.into())),
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {
                ctrl.check_cancelled()?;
                continue;
            }
            Err(e) => return Err(CryptError::Io(e)),
        }
    }
    Ok(())
}

/// 读取一个完整分块（最多 `dst.len()` 字节，自动合并底层短读直至填满或 EOF，支持在 `EINTR` 时响应协作取消）
fn read_full_chunk_with_cancel<R: Read>(
    reader: &mut R,
    dst: &mut [u8],
    ctrl: &OperationControl<'_>,
) -> Result<usize, CryptError> {
    let mut filled = 0usize;
    while filled < dst.len() {
        ctrl.check_cancelled()?;
        match reader.read(&mut dst[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {
                ctrl.check_cancelled()?;
                continue;
            }
            Err(e) => return Err(CryptError::Io(e)),
        }
    }
    Ok(filled)
}

fn write_non_final_frame<W: Write>(
    writer: &mut W,
    cipher: &XChaCha20Poly1305,
    nonce_prefix: &[u8; STREAM_NONCE_PREFIX_LEN],
    chunk_index: u64,
    header_hash: &[u8; 32],
    plain_frame: &mut [u8],
) -> Result<(), CryptError> {
    let nonce = make_stream_nonce(nonce_prefix, chunk_index, false);
    let tag = cipher
        .encrypt_in_place_detached(XNonce::from_slice(&nonce), header_hash, plain_frame)
        .map_err(|e| CryptError::Crypto(format!("STREAM chunk encryption failed: {}", e)))?;
    let wire_len = u32::try_from(plain_frame.len() + POLY1305_TAG_LEN)
        .map_err(|_| CryptError::Format("STREAM chunk length overflow".into()))?;
    writer.write_all(&[FRAME_FLAG_NON_FINAL])?;
    writer.write_all(&wire_len.to_be_bytes())?;
    writer.write_all(plain_frame)?;
    writer.write_all(&tag)?;
    Ok(())
}

/// O(1) 内存流式加密引擎（支持每 64 KiB 分块协作取消与字节进度上报）：
/// 按 64 KiB 分块读取明文、增量计算 `SHA256(plaintext)`、按 Padmé + 随机抖动追加 `0x02` 填充块，
/// 最后写出带 32B CTX 密钥承诺标签的 `0x03` 加密末尾帧。
#[allow(clippy::too_many_arguments)]
pub(crate) fn encrypt_stream_chunks_with_control<R, W, F>(
    reader: &mut R,
    writer: &mut W,
    keys: &StreamKeys,
    nonce_prefix: &[u8; STREAM_NONCE_PREFIX_LEN],
    header_hash: &[u8; 32],
    trailer_base_len: usize,
    total_input_bytes: u64,
    ctrl: &mut OperationControl<'_>,
    build_trailer: F,
) -> Result<u64, CryptError>
where
    R: Read,
    W: Write,
    F: FnOnce(u64, u64, &[u8; 32], usize) -> Result<Zeroizing<Vec<u8>>, CryptError>,
{
    ctrl.check_cancelled()?;
    ctrl.report(ProgressStage::Encrypting, 0, total_input_bytes);

    let cipher = XChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(&*keys.enc_key));
    let mut chunk_buf = Zeroizing::new(vec![0u8; 1 + STREAM_CHUNK_PLAINTEXT_BYTES]);
    let mut hasher = Sha256::new();
    let mut total_pt_len = 0u64;
    let mut data_chunks = 0u64;
    let mut chunk_index = 0u64;

    loop {
        ctrl.check_cancelled()?;
        let n = read_full_chunk_with_cancel(reader, &mut chunk_buf[1..], ctrl)?;
        if n == 0 {
            break;
        }
        hasher.update(&chunk_buf[1..1 + n]);
        total_pt_len = total_pt_len
            .checked_add(n as u64)
            .ok_or_else(|| CryptError::Format("plaintext length overflow".into()))?;
        data_chunks = data_chunks
            .checked_add(1)
            .ok_or_else(|| CryptError::Format("STREAM chunk index overflow".into()))?;

        chunk_buf[0] = STREAM_FRAME_TYPE_DATA;
        write_non_final_frame(
            writer,
            &cipher,
            nonce_prefix,
            chunk_index,
            header_hash,
            &mut chunk_buf[..1 + n],
        )?;
        chunk_index = chunk_index
            .checked_add(1)
            .ok_or_else(|| CryptError::Format("STREAM chunk index overflow".into()))?;
        ctrl.report(ProgressStage::Encrypting, total_pt_len, total_input_bytes.max(total_pt_len));
    }

    ctrl.check_cancelled()?;
    let mut pt_sha256 = Zeroizing::new([0u8; 32]);
    pt_sha256.copy_from_slice(hasher.finalize().as_slice());

    // 计算 Padmé + 随机抖动目标长度，拆分为若干 64 KiB 0x02 填充块 + 末尾帧尾填充
    let core_len = total_pt_len
        .checked_add(trailer_base_len as u64)
        .ok_or_else(|| CryptError::Format("padded payload length overflow".into()))?;
    let target_len = compute_padded_target_len_u64(core_len)?;
    let mut pad_remaining = target_len.saturating_sub(core_len);

    if pad_remaining > STREAM_CHUNK_PLAINTEXT_BYTES as u64 {
        ctrl.report(ProgressStage::Padding, total_pt_len, total_input_bytes.max(total_pt_len));
    }
    while pad_remaining > STREAM_CHUNK_PLAINTEXT_BYTES as u64 {
        ctrl.check_cancelled()?;
        chunk_buf[0] = STREAM_FRAME_TYPE_PADDING;
        OsRng.fill_bytes(&mut chunk_buf[1..]);
        write_non_final_frame(
            writer,
            &cipher,
            nonce_prefix,
            chunk_index,
            header_hash,
            &mut chunk_buf[..],
        )?;
        chunk_index = chunk_index
            .checked_add(1)
            .ok_or_else(|| CryptError::Format("STREAM chunk index overflow".into()))?;
        pad_remaining -= STREAM_CHUNK_PLAINTEXT_BYTES as u64;
    }
    chunk_buf.zeroize();

    ctrl.check_cancelled()?;
    let mut trailer = build_trailer(total_pt_len, data_chunks, &pt_sha256, pad_remaining as usize)?;
    let final_nonce = make_stream_nonce(nonce_prefix, chunk_index, true);
    let poly_tag = cipher
        .encrypt_in_place_detached(XNonce::from_slice(&final_nonce), header_hash, &mut trailer)
        .map_err(|e| CryptError::Crypto(format!("STREAM trailer encryption failed: {}", e)))?;
    let mut poly_tag_bytes = [0u8; POLY1305_TAG_LEN];
    poly_tag_bytes.copy_from_slice(poly_tag.as_slice());
    let ctx_tag = compute_ctx_tag(&keys.cmt_key, &final_nonce, header_hash, &poly_tag_bytes);

    let wire_len = u32::try_from(trailer.len() + POLY1305_TAG_LEN + STREAM_CTX_TAG_LEN)
        .map_err(|_| CryptError::Format("STREAM trailer length overflow".into()))?;
    writer.write_all(&[FRAME_FLAG_FINAL])?;
    writer.write_all(&wire_len.to_be_bytes())?;
    writer.write_all(&trailer)?;
    writer.write_all(&poly_tag_bytes)?;
    writer.write_all(&ctx_tag)?;
    Ok(total_pt_len)
}

#[cfg(test)]
pub(crate) fn encrypt_stream_chunks<R, W, F>(
    reader: &mut R,
    writer: &mut W,
    keys: &StreamKeys,
    nonce_prefix: &[u8; STREAM_NONCE_PREFIX_LEN],
    header_hash: &[u8; 32],
    trailer_base_len: usize,
    build_trailer: F,
) -> Result<u64, CryptError>
where
    R: Read,
    W: Write,
    F: FnOnce(u64, u64, &[u8; 32], usize) -> Result<Zeroizing<Vec<u8>>, CryptError>,
{
    let mut ctrl = OperationControl::none();
    encrypt_stream_chunks_with_control(
        reader,
        writer,
        keys,
        nonce_prefix,
        header_hash,
        trailer_base_len,
        0,
        &mut ctrl,
        build_trailer,
    )
}

/// 打包 `SGPGv3` 末尾帧明文：`0x03 || total_pt_len(8) || data_chunks(8) || random_tail_pad`
pub(crate) fn pack_sgpgv3_trailer(
    total_pt_len: u64,
    data_chunks: u64,
    tail_pad_len: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptError> {
    let mut out = Zeroizing::new(vec![0u8; SGPGV3_TRAILER_BASE_LEN + tail_pad_len]);
    out[0] = STREAM_FRAME_TYPE_TRAILER;
    out[1..9].copy_from_slice(&total_pt_len.to_be_bytes());
    out[9..17].copy_from_slice(&data_chunks.to_be_bytes());
    OsRng.fill_bytes(&mut out[SGPGV3_TRAILER_BASE_LEN..]);
    Ok(out)
}

/// 打包 `SCFv3` 末尾帧明文：`0x03 || total_pt_len(8) || data_chunks(8) || sig_flag(1) || [vk(32)+sig(64)] || random_tail_pad`
pub(crate) fn pack_scfv3_trailer(
    total_pt_len: u64,
    data_chunks: u64,
    signature: Option<&PubencSignature>,
    tail_pad_len: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptError> {
    let base_len = if signature.is_some() {
        SCFV3_SIGNED_TRAILER_BASE_LEN
    } else {
        SCFV3_UNSIGNED_TRAILER_BASE_LEN
    };
    let mut out = Zeroizing::new(vec![0u8; base_len + tail_pad_len]);
    out[0] = STREAM_FRAME_TYPE_TRAILER;
    out[1..9].copy_from_slice(&total_pt_len.to_be_bytes());
    out[9..17].copy_from_slice(&data_chunks.to_be_bytes());
    if let Some(sig) = signature {
        out[17] = PUBENC_FLAG_HAS_SIGNATURE;
        out[18..50].copy_from_slice(&sig.verifying_key);
        out[50..114].copy_from_slice(&sig.signature);
    } else {
        out[17] = 0x00;
    }
    OsRng.fill_bytes(&mut out[base_len..]);
    Ok(out)
}

/// 双模解密输出槽（ADR-2）：
/// - `Memory`（`<= 128 MiB`）：零未验证字节触盘，验签与 CTX 全部通过后一次性落盘；
/// - `TempFile`（`> 128 MiB`）：O(1) 内存流式写入同目录隐藏 `0600` 暂存文件，绑定 RAII 清理守卫，
///   仅在全部验证通过后原子发布到最终路径。
pub(crate) enum DecryptSink {
    Memory { buf: Zeroizing<Vec<u8>>, limit: u64 },
    TempFile { staged: StagedTempFile, writer: BufWriter<File> },
}

impl DecryptSink {
    pub(crate) fn open_for_size(
        encrypted_file_len: u64,
        in_memory_threshold: u64,
        out_path: &Path,
    ) -> Result<Self, CryptError> {
        if encrypted_file_len <= in_memory_threshold {
            let reserve = (encrypted_file_len as usize).min(1024 * 1024);
            Ok(Self::Memory {
                buf: Zeroizing::new(Vec::with_capacity(reserve)),
                limit: in_memory_threshold,
            })
        } else {
            let (staged, file) = StagedTempFile::create(out_path, "yacrypt_dec")?;
            Ok(Self::TempFile { staged, writer: BufWriter::with_capacity(128 * 1024, file) })
        }
    }

    fn write_chunk(&mut self, data: &[u8]) -> Result<(), CryptError> {
        match self {
            Self::Memory { buf, limit } => {
                let next_len =
                    (buf.len() as u64).checked_add(data.len() as u64).ok_or_else(|| {
                        CryptError::Format("decrypted plaintext length overflow".into())
                    })?;
                if next_len > *limit {
                    return Err(CryptError::Format(
                        "decrypted plaintext exceeded expected in-memory bound".into(),
                    ));
                }
                if next_len as usize > buf.capacity() {
                    let doubled = buf.capacity().saturating_mul(2).min(*limit as usize);
                    let new_cap = (next_len as usize).max(doubled);
                    let mut next = Zeroizing::new(Vec::with_capacity(new_cap));
                    next.extend_from_slice(buf.as_slice());
                    let old = std::mem::replace(buf, next);
                    drop(old);
                }
                buf.extend_from_slice(data);
                Ok(())
            }
            Self::TempFile { writer, .. } => {
                writer.write_all(data)?;
                Ok(())
            }
        }
    }

    /// 仅在全部 STREAM 分块认证、CTX 密钥承诺、EOF 及 Ed25519 签名/信任锚验证通过后调用，将结果发布到 `out_path`
    pub(crate) fn commit(self, out_path: &Path, force: bool) -> Result<(), CryptError> {
        match self {
            Self::Memory { buf, .. } => {
                write_file_strict_with_options(out_path, &buf, force)?;
                drop(buf);
                Ok(())
            }
            Self::TempFile { staged, mut writer } => {
                writer.flush()?;
                let file = writer.into_inner().map_err(|e| e.into_error())?;
                file.sync_all()?;
                drop(file);
                staged.publish(out_path, force)?;
                Ok(())
            }
        }
    }

    /// 仅在全部 STREAM 分块认证、CTX 密钥承诺、EOF 及（`.pubenc`）Ed25519 签名/信任锚验证通过后调用，
    /// 直接从内存 `Zeroizing<Vec<u8>>` 或已加密隔离的 `0600` 暂存句柄执行两阶段安全解包（无任何中间 `.tar` 文件暴露）
    pub(crate) fn extract_tar(
        self,
        extract_dir: &Path,
        protected_paths: &[&Path],
        force: bool,
        ctrl: &mut OperationControl<'_>,
    ) -> Result<ExtractOutcome, CryptError> {
        match self {
            Self::Memory { buf, .. } => {
                let res = extract_verified_tar_archive(
                    VerifiedTarSource::Memory(&buf),
                    extract_dir,
                    protected_paths,
                    force,
                    ctrl,
                );
                drop(buf);
                res
            }
            Self::TempFile { staged, mut writer } => {
                writer.flush()?;
                let file = writer.into_inner().map_err(|e| e.into_error())?;
                let len = file.metadata()?.len();
                let res = extract_verified_tar_archive(
                    VerifiedTarSource::File { file, len },
                    extract_dir,
                    protected_paths,
                    force,
                    ctrl,
                );
                // 无论解包成功或失败，`staged` 离开作用域自动删除隐藏 `0600` 暂存文件
                drop(staged);
                res
            }
        }
    }
}

fn parse_decrypted_trailer(
    trailer: &[u8],
    actual_pt_len: u64,
    actual_data_chunks: u64,
    expect_scfv3: bool,
) -> Result<Option<PubencSignature>, CryptError> {
    let min_len =
        if expect_scfv3 { SCFV3_UNSIGNED_TRAILER_BASE_LEN } else { SGPGV3_TRAILER_BASE_LEN };
    if trailer.len() < min_len || trailer[0] != STREAM_FRAME_TYPE_TRAILER {
        return Err(CryptError::Format("Invalid STREAM final trailer frame".into()));
    }
    let claimed_pt_len = u64::from_be_bytes([
        trailer[1], trailer[2], trailer[3], trailer[4], trailer[5], trailer[6], trailer[7],
        trailer[8],
    ]);
    let claimed_data_chunks = u64::from_be_bytes([
        trailer[9],
        trailer[10],
        trailer[11],
        trailer[12],
        trailer[13],
        trailer[14],
        trailer[15],
        trailer[16],
    ]);
    if claimed_pt_len != actual_pt_len || claimed_data_chunks != actual_data_chunks {
        return Err(CryptError::AuthenticationFailed(
            "STREAM trailer length/chunk count mismatch — ciphertext tampered or truncated".into(),
        ));
    }
    if !expect_scfv3 {
        return Ok(None);
    }
    match trailer[17] {
        0x00 => Ok(None),
        PUBENC_FLAG_HAS_SIGNATURE => {
            if trailer.len() < SCFV3_SIGNED_TRAILER_BASE_LEN {
                return Err(CryptError::Format(
                    "Invalid SCFv3 trailer: truncated signature block".into(),
                ));
            }
            let mut vk = [0u8; 32];
            vk.copy_from_slice(&trailer[18..50]);
            let mut sig = [0u8; 64];
            sig.copy_from_slice(&trailer[50..114]);
            Ok(Some(PubencSignature { verifying_key: vk, signature: sig }))
        }
        other => {
            Err(CryptError::Format(format!("Invalid SCFv3 trailer sig_flag: 0x{:02x}", other)))
        }
    }
}

/// 流式解密并验证所有 STREAM 分块、32B CTX 密钥承诺、长度/块数与 EOF，将明文写入 `DecryptSink`
/// （支持每 64 KiB 分块协作取消与字节进度上报；调用方须在签名与信任锚验证通过后再调用 `sink.commit(...)`）
#[allow(clippy::too_many_arguments, clippy::cognitive_complexity)]
pub(crate) fn decrypt_stream_to_sink_with_control<R: Read>(
    reader: &mut R,
    keys: &StreamKeys,
    nonce_prefix: &[u8; STREAM_NONCE_PREFIX_LEN],
    header_hash: &[u8; 32],
    expect_scfv3: bool,
    total_payload_bytes: u64,
    sink: &mut DecryptSink,
    ctrl: &mut OperationControl<'_>,
) -> Result<DecryptedStreamTrailer, CryptError> {
    ctrl.check_cancelled()?;
    ctrl.report(ProgressStage::Decrypting, 0, total_payload_bytes);

    let cipher = XChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(&*keys.enc_key));
    let mut frame_buf = Zeroizing::new(Vec::with_capacity(NON_FINAL_MAX_WIRE_PAYLOAD));
    let mut hasher = Sha256::new();
    let mut chunk_index = 0u64;
    let mut actual_pt_len = 0u64;
    let mut actual_data_chunks = 0u64;
    let mut consumed_wire_bytes = 0u64;
    let mut seen_padding = false;

    let min_trailer_wire =
        (if expect_scfv3 { SCFV3_UNSIGNED_TRAILER_BASE_LEN } else { SGPGV3_TRAILER_BASE_LEN })
            + POLY1305_TAG_LEN
            + STREAM_CTX_TAG_LEN;
    let max_trailer_wire = MAX_TRAILER_PLAINTEXT_LEN + POLY1305_TAG_LEN + STREAM_CTX_TAG_LEN;

    loop {
        ctrl.check_cancelled()?;
        let mut flag_buf = [0u8; 1];
        read_exact_or_format_with_cancel(
            reader,
            &mut flag_buf,
            "Truncated STREAM ciphertext: missing final trailer chunk",
            ctrl,
        )?;
        let mut len_buf = [0u8; 4];
        read_exact_or_format_with_cancel(
            reader,
            &mut len_buf,
            "Truncated STREAM frame length",
            ctrl,
        )?;
        let frame_len = u32::from_be_bytes(len_buf) as usize;

        match flag_buf[0] {
            FRAME_FLAG_NON_FINAL => {
                if !(NON_FINAL_MIN_WIRE_PAYLOAD..=NON_FINAL_MAX_WIRE_PAYLOAD).contains(&frame_len) {
                    return Err(CryptError::Format(format!(
                        "Invalid STREAM non-final frame length: {}",
                        frame_len
                    )));
                }
                frame_buf.resize(frame_len, 0u8);
                read_exact_or_format_with_cancel(
                    reader,
                    &mut frame_buf,
                    "Truncated STREAM chunk payload",
                    ctrl,
                )?;

                let body_len = frame_len - POLY1305_TAG_LEN;
                let mut tag_bytes = [0u8; POLY1305_TAG_LEN];
                tag_bytes.copy_from_slice(&frame_buf[body_len..]);
                let nonce = make_stream_nonce(nonce_prefix, chunk_index, false);
                cipher
                    .decrypt_in_place_detached(
                        XNonce::from_slice(&nonce),
                        header_hash,
                        &mut frame_buf[..body_len],
                        Tag::from_slice(&tag_bytes),
                    )
                    .map_err(|_| {
                        CryptError::AuthenticationFailed(
                            "Decryption failed — wrong password/key or STREAM chunk tampered"
                                .into(),
                        )
                    })?;

                match frame_buf[0] {
                    STREAM_FRAME_TYPE_DATA => {
                        if seen_padding {
                            return Err(CryptError::Format(
                                "Invalid STREAM sequence: data chunk after padding chunk".into(),
                            ));
                        }
                        let data = &frame_buf[1..body_len];
                        if data.is_empty() {
                            return Err(CryptError::Format(
                                "Invalid empty STREAM data chunk".into(),
                            ));
                        }
                        hasher.update(data);
                        sink.write_chunk(data)?;
                        actual_pt_len =
                            actual_pt_len.checked_add(data.len() as u64).ok_or_else(|| {
                                CryptError::Format("plaintext length overflow".into())
                            })?;
                        actual_data_chunks =
                            actual_data_chunks.checked_add(1).ok_or_else(|| {
                                CryptError::Format("STREAM data chunk count overflow".into())
                            })?;
                    }
                    STREAM_FRAME_TYPE_PADDING => {
                        if body_len <= 1 {
                            return Err(CryptError::Format(
                                "Invalid empty STREAM padding chunk".into(),
                            ));
                        }
                        seen_padding = true;
                    }
                    other => {
                        return Err(CryptError::Format(format!(
                            "Unexpected STREAM frame type 0x{:02x} in non-final chunk",
                            other
                        )));
                    }
                }
                frame_buf.zeroize();
                chunk_index = chunk_index
                    .checked_add(1)
                    .ok_or_else(|| CryptError::Format("STREAM chunk index overflow".into()))?;
                consumed_wire_bytes = consumed_wire_bytes.saturating_add(5 + frame_len as u64);
                ctrl.report(
                    ProgressStage::Decrypting,
                    consumed_wire_bytes.min(total_payload_bytes),
                    total_payload_bytes,
                );
            }
            FRAME_FLAG_FINAL => {
                ctrl.check_cancelled()?;
                ctrl.report(ProgressStage::Verifying, total_payload_bytes, total_payload_bytes);
                if !(min_trailer_wire..=max_trailer_wire).contains(&frame_len) {
                    return Err(CryptError::Format(format!(
                        "Invalid STREAM final trailer length: {}",
                        frame_len
                    )));
                }
                frame_buf.resize(frame_len, 0u8);
                read_exact_or_format_with_cancel(
                    reader,
                    &mut frame_buf,
                    "Truncated STREAM final trailer",
                    ctrl,
                )?;

                // 强制验证末尾帧后严禁存在任何尾随字节
                let mut trailing = [0u8; 1];
                match reader.read(&mut trailing) {
                    Ok(0) => {}
                    Ok(_) => {
                        return Err(CryptError::Format(
                            "Unexpected trailing bytes after STREAM final trailer".into(),
                        ));
                    }
                    Err(e) => return Err(CryptError::Io(e)),
                }

                let body_len = frame_len - POLY1305_TAG_LEN - STREAM_CTX_TAG_LEN;
                let mut poly_tag = [0u8; POLY1305_TAG_LEN];
                poly_tag.copy_from_slice(&frame_buf[body_len..body_len + POLY1305_TAG_LEN]);
                let mut claimed_ctx = [0u8; STREAM_CTX_TAG_LEN];
                claimed_ctx.copy_from_slice(&frame_buf[body_len + POLY1305_TAG_LEN..]);

                let final_nonce = make_stream_nonce(nonce_prefix, chunk_index, true);
                let expected_ctx =
                    compute_ctx_tag(&keys.cmt_key, &final_nonce, header_hash, &poly_tag);
                if !ct_eq_32(&expected_ctx, &claimed_ctx) {
                    return Err(CryptError::AuthenticationFailed(
                        "Decryption failed — CTX key-commitment mismatch (wrong password/key or tampered file)"
                            .into(),
                    ));
                }

                cipher
                    .decrypt_in_place_detached(
                        XNonce::from_slice(&final_nonce),
                        header_hash,
                        &mut frame_buf[..body_len],
                        Tag::from_slice(&poly_tag),
                    )
                    .map_err(|_| {
                        CryptError::AuthenticationFailed(
                            "Decryption failed — wrong password/key or final trailer tampered"
                                .into(),
                        )
                    })?;

                let signature = parse_decrypted_trailer(
                    &frame_buf[..body_len],
                    actual_pt_len,
                    actual_data_chunks,
                    expect_scfv3,
                )?;
                frame_buf.zeroize();

                let mut plaintext_sha256 = [0u8; 32];
                plaintext_sha256.copy_from_slice(hasher.finalize().as_slice());
                return Ok(DecryptedStreamTrailer {
                    total_plaintext_len: actual_pt_len,
                    plaintext_sha256,
                    signature,
                });
            }
            other => {
                return Err(CryptError::Format(format!(
                    "Invalid STREAM frame flags: 0x{:02x}",
                    other
                )));
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn decrypt_stream_to_sink<R: Read>(
    reader: &mut R,
    keys: &StreamKeys,
    nonce_prefix: &[u8; STREAM_NONCE_PREFIX_LEN],
    header_hash: &[u8; 32],
    expect_scfv3: bool,
    sink: &mut DecryptSink,
) -> Result<DecryptedStreamTrailer, CryptError> {
    let mut ctrl = OperationControl::none();
    decrypt_stream_to_sink_with_control(
        reader,
        keys,
        nonce_prefix,
        header_hash,
        expect_scfv3,
        0,
        sink,
        &mut ctrl,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn test_keys() -> StreamKeys {
        derive_sgpgv3_stream_keys(&[0x42u8; 32], &[0x11u8; SALT_LEN]).unwrap()
    }

    fn encrypt_sgpgv3_in_mem(pt: &[u8]) -> Vec<u8> {
        let keys = test_keys();
        let salt = [0x11u8; SALT_LEN];
        let nonce_prefix = [0x22u8; STREAM_NONCE_PREFIX_LEN];
        let (hdr, hdr_hash) =
            encode_sgpgv3_header(256, 1, 1, &salt, &nonce_prefix, b"type=file|v=3").unwrap();
        let mut out = hdr;
        let mut src = Cursor::new(pt);
        encrypt_stream_chunks(
            &mut src,
            &mut out,
            &keys,
            &nonce_prefix,
            &hdr_hash,
            SGPGV3_TRAILER_BASE_LEN,
            |total_len, chunks, _sha, tail_pad| pack_sgpgv3_trailer(total_len, chunks, tail_pad),
        )
        .unwrap();
        out
    }

    fn decrypt_sgpgv3_in_mem(blob: &[u8]) -> Result<Vec<u8>, CryptError> {
        let keys = test_keys();
        let mut cur = Cursor::new(blob);
        let mut magic = [0u8; 6];
        cur.read_exact(&mut magic)?;
        assert_eq!(&magic, MAGIC_V3);
        let hdr = read_sgpgv3_header_after_magic(&mut cur, blob.len() as u64)?;
        let mut sink =
            DecryptSink::Memory { buf: Zeroizing::new(Vec::new()), limit: 16 * 1024 * 1024 };
        let trailer = decrypt_stream_to_sink(
            &mut cur,
            &keys,
            &hdr.nonce_prefix,
            &hdr.header_hash,
            false,
            &mut sink,
        )?;
        match sink {
            DecryptSink::Memory { buf, .. } => {
                assert_eq!(buf.len() as u64, trailer.total_plaintext_len);
                Ok(buf.to_vec())
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn stream_roundtrip_across_empty_small_exact_boundary_and_multichunk() {
        let boundary = vec![0xABu8; STREAM_CHUNK_PLAINTEXT_BYTES];
        let boundary_plus_one = vec![0xCDu8; STREAM_CHUNK_PLAINTEXT_BYTES + 1];
        let multi: Vec<u8> =
            (0..(STREAM_CHUNK_PLAINTEXT_BYTES * 3 + 777)).map(|i| ((i * 31) % 251) as u8).collect();

        for pt in [
            b"".as_slice(),
            b"short secret",
            boundary.as_slice(),
            boundary_plus_one.as_slice(),
            multi.as_slice(),
        ] {
            let ct = encrypt_sgpgv3_in_mem(pt);
            assert!(ct.len() >= 1024, "small payloads must be padded above floor");
            let dec = decrypt_sgpgv3_in_mem(&ct).unwrap();
            assert_eq!(dec.as_slice(), pt);
        }
    }

    #[test]
    fn stream_rejects_ctx_tamper_header_tamper_trailing_bytes_truncation_and_reorder() {
        let multi: Vec<u8> =
            (0..(STREAM_CHUNK_PLAINTEXT_BYTES * 2 + 123)).map(|i| (i % 251) as u8).collect();
        let ct = encrypt_sgpgv3_in_mem(&multi);

        // 1. Flip 1 bit in the final 32B CTX tag (Poly1305 tag & ciphertext untouched) -> MUST fail
        let mut bad_ctx = ct.clone();
        let last = bad_ctx.len() - 1;
        bad_ctx[last] ^= 0x01;
        let err_ctx = decrypt_sgpgv3_in_mem(&bad_ctx).unwrap_err();
        assert!(matches!(err_ctx, CryptError::AuthenticationFailed(_)));
        assert!(err_ctx.to_string().contains("CTX"));

        // 2. Flip outer header byte (Argon2 t_cost) -> header_hash changes -> MUST fail
        let mut bad_hdr = ct.clone();
        bad_hdr[13] ^= 0x01;
        assert!(decrypt_sgpgv3_in_mem(&bad_hdr).is_err());

        // 3. Append 1 trailing byte after final trailer -> MUST fail
        let mut trailing = ct.clone();
        trailing.push(0x00);
        assert!(decrypt_sgpgv3_in_mem(&trailing).unwrap_err().to_string().contains("trailing"));

        // 4. Truncate final trailer completely (stop after first chunk) -> MUST fail
        let mut cur = Cursor::new(&ct[6..]);
        let hdr = read_sgpgv3_header_after_magic(&mut cur, ct.len() as u64).unwrap();
        let hlen = hdr.header_len as usize;
        let f0_len =
            u32::from_be_bytes([ct[hlen + 1], ct[hlen + 2], ct[hlen + 3], ct[hlen + 4]]) as usize;
        let f0_end = hlen + 5 + f0_len;
        assert!(decrypt_sgpgv3_in_mem(&ct[..f0_end]).is_err());

        // 5. Flip chunk 0 flag from 0x00 to 0x01 and truncate -> nonce[23] mismatch -> MUST fail
        let mut forged_final = ct[..f0_end].to_vec();
        forged_final[hlen] = FRAME_FLAG_FINAL;
        assert!(decrypt_sgpgv3_in_mem(&forged_final).is_err());

        // 6. Swap chunk 0 and chunk 1 -> chunk_index mismatch in XNonce -> MUST fail
        let f1_len =
            u32::from_be_bytes([ct[f0_end + 1], ct[f0_end + 2], ct[f0_end + 3], ct[f0_end + 4]])
                as usize;
        let f1_end = f0_end + 5 + f1_len;
        let mut swapped = Vec::with_capacity(ct.len());
        swapped.extend_from_slice(&ct[..hlen]);
        swapped.extend_from_slice(&ct[f0_end..f1_end]);
        swapped.extend_from_slice(&ct[hlen..f0_end]);
        swapped.extend_from_slice(&ct[f1_end..]);
        assert!(matches!(
            decrypt_sgpgv3_in_mem(&swapped),
            Err(CryptError::AuthenticationFailed(_))
        ));
    }

    #[test]
    fn dual_mode_sink_temp_file_cleans_up_on_drop_and_publishes_atomically_on_commit() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("yacrypt_sink_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let out_path = dir.join("verified.bin");
        std::fs::write(&out_path, b"ORIGINAL_DO_NOT_CLOBBER").unwrap();

        // 1. Trigger TempFile mode (file_len > threshold) and drop without commit -> temp file removed, out_path untouched!
        {
            let mut sink = DecryptSink::open_for_size(2048, 512, &out_path).unwrap();
            assert!(matches!(sink, DecryptSink::TempFile { .. }));
            sink.write_chunk(b"unverified streamed bytes").unwrap();
            // Drop without calling commit()
        }
        let entries: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect();
        assert_eq!(entries, vec![out_path.clone()], "uncommitted temp file must be auto-cleaned");
        assert_eq!(std::fs::read(&out_path).unwrap(), b"ORIGINAL_DO_NOT_CLOBBER");

        // 2. Commit with force=true publishes atomically with 0600 mode and leaves zero temp files
        let mut sink2 = DecryptSink::open_for_size(2048, 512, &out_path).unwrap();
        sink2.write_chunk(b"VERIFIED_STREAMED_CONTENT").unwrap();
        sink2.commit(&out_path, true).unwrap();
        assert_eq!(std::fs::read(&out_path).unwrap(), b"VERIFIED_STREAMED_CONTENT");
        assert_eq!(std::fs::metadata(&out_path).unwrap().permissions().mode() & 0o777, 0o600);
        let entries_after: Vec<_> =
            std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect();
        assert_eq!(entries_after, vec![out_path]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::cognitive_complexity)] // 多步骤流式进度、取消清理与重试回归复用单套 Argon2id 密钥夹具
    fn stream_progress_reporting_cancellation_cleanup_and_prepared_retries() {
        use crate::file_ops::{
            encrypt_file_symmetric_with_control, encrypt_file_with_key_in_dir_with_control,
            PreparedSymmetricDecrypt,
        };
        use crate::keystore::{generate_and_store_keys_in_dir, scan_keystore};
        use crate::progress::{OperationControl, ProgressStage, ProgressUpdate};
        use crate::workflow::{
            encrypt_workflow_with_new_keys_opts_with_control, DecryptOptions, PreparedPubencDecrypt,
        };
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir =
            std::env::temp_dir().join(format!("yacrypt_stream_cancel_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ks = dir.join("ks");
        let pw = "stream-cancel-pass-1234";
        let keys = generate_and_store_keys_in_dir(&ks, Some(pw)).unwrap();

        let src = dir.join("multi_chunk.bin");
        let payload: Vec<u8> =
            (0..(STREAM_CHUNK_PLAINTEXT_BYTES * 4 + 321)).map(|i| ((i * 19) % 251) as u8).collect();
        std::fs::write(&src, &payload).unwrap();

        // 1. Successful SCFv3 encrypt emits monotonic Encrypting progress + Committing
        let pubenc = dir.join("ok.pubenc");
        let mut enc_events = Vec::new();
        {
            let mut on_prog = |ev: ProgressUpdate| enc_events.push(ev);
            let mut ctrl = OperationControl::new(None, Some(&mut on_prog));
            encrypt_file_with_key_in_dir_with_control(
                &src,
                &keys.x25519_pub_path,
                Some(&pubenc),
                Some(&keys.signing_key),
                false,
                Some(&ks),
                &mut ctrl,
            )
            .unwrap();
        }
        assert!(enc_events.iter().any(|e| e.stage == ProgressStage::Encrypting));
        assert!(enc_events.iter().any(|e| e.stage == ProgressStage::Committing));
        let enc_bytes: Vec<u64> = enc_events
            .iter()
            .filter(|e| e.stage == ProgressStage::Encrypting)
            .map(|e| e.processed_bytes)
            .collect();
        assert!(enc_bytes.windows(2).all(|w| w[0] <= w[1]), "progress must be monotonic");
        assert_eq!(enc_bytes.last().copied(), Some(payload.len() as u64));

        // 2. Mid-stream cancel during encrypt (force=false removes partial file; force=true preserves pre-existing target!)
        let partial_out = dir.join("partial_should_vanish.pubenc");
        let cancel = AtomicBool::new(false);
        let mut seen_chunks = 0usize;
        {
            let mut on_prog = |ev: ProgressUpdate| {
                if ev.stage == ProgressStage::Encrypting && ev.processed_bytes > 0 {
                    seen_chunks += 1;
                    if seen_chunks >= 2 {
                        cancel.store(true, Ordering::SeqCst);
                    }
                }
            };
            let mut ctrl = OperationControl::new(Some(&cancel), Some(&mut on_prog));
            let err = encrypt_file_with_key_in_dir_with_control(
                &src,
                &keys.x25519_pub_path,
                Some(&partial_out),
                None,
                false,
                Some(&ks),
                &mut ctrl,
            )
            .unwrap_err();
            assert!(matches!(err, CryptError::Cancelled(_)), "expected Cancelled, got {:?}", err);
        }
        assert!(!partial_out.exists(), "cancelled new encrypt output must be deleted");

        let precious = dir.join("precious_force_target.pubenc");
        std::fs::write(&precious, b"DO_NOT_TRUNCATE_ON_CANCEL").unwrap();
        cancel.store(false, Ordering::SeqCst);
        seen_chunks = 0;
        {
            let mut on_prog = |ev: ProgressUpdate| {
                if ev.stage == ProgressStage::Encrypting && ev.processed_bytes > 0 {
                    seen_chunks += 1;
                    if seen_chunks >= 2 {
                        cancel.store(true, Ordering::SeqCst);
                    }
                }
            };
            let mut ctrl = OperationControl::new(Some(&cancel), Some(&mut on_prog));
            let err = encrypt_file_with_key_in_dir_with_control(
                &src,
                &keys.x25519_pub_path,
                Some(&precious),
                None,
                true,
                Some(&ks),
                &mut ctrl,
            )
            .unwrap_err();
            assert!(matches!(err, CryptError::Cancelled(_)));
        }
        assert_eq!(
            std::fs::read(&precious).unwrap(),
            b"DO_NOT_TRUNCATE_ON_CANCEL",
            "cancelled --force encrypt must preserve existing target atomically"
        );
        assert!(
            std::fs::read_dir(&dir).unwrap().all(|e| !e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".yacrypt_")),
            "no leftover temp files allowed after encrypt cancel"
        );

        // 3. Mid-stream cancel during TempFile-mode SCFv3 decrypt cleans up .yacrypt_dec_* & preserves --force target
        let dec_target = dir.join("dec_precious.bin");
        std::fs::write(&dec_target, b"ORIGINAL_DEC_TARGET").unwrap();
        let mut prepared_pub = PreparedPubencDecrypt::prepare(
            &ks,
            &pubenc,
            &keys.x25519_enc_path,
            DecryptOptions::default().with_output(Some(dec_target.clone())).with_force(true),
        )
        .unwrap();

        // Retry test: wrong password fails PrivateKeyUnlockFailed, then mid-stream cancel cleans up temp file,
        // then right password without cancel succeeds on the SAME PreparedPubencDecrypt handle!
        {
            let mut none_ctrl = OperationControl::none();
            let bad_pw_err = prepared_pub
                .execute_attempt_with_control("wrong-pw-1234", &mut none_ctrl)
                .unwrap_err();
            assert!(matches!(bad_pw_err, CryptError::PrivateKeyUnlockFailed(_)));
        }
        cancel.store(false, Ordering::SeqCst);
        let mut dec_chunks = 0usize;
        {
            let mut on_prog = |ev: ProgressUpdate| {
                if ev.stage == ProgressStage::Decrypting && ev.processed_bytes > 0 {
                    dec_chunks += 1;
                    if dec_chunks >= 2 {
                        cancel.store(true, Ordering::SeqCst);
                    }
                }
            };
            let mut ctrl = OperationControl::new(Some(&cancel), Some(&mut on_prog));
            let err = prepared_pub
                .execute_attempt_with_threshold_and_control(pw, 512, &mut ctrl)
                .unwrap_err();
            assert!(matches!(err, CryptError::Cancelled(_)));
        }
        assert_eq!(std::fs::read(&dec_target).unwrap(), b"ORIGINAL_DEC_TARGET");
        assert!(
            std::fs::read_dir(&dir).unwrap().all(|e| !e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".yacrypt_dec_")),
            "cancelled TempFile decrypt must remove .yacrypt_dec_* temp file"
        );

        let mut dec_stages = Vec::new();
        {
            let mut on_prog = |ev: ProgressUpdate| dec_stages.push(ev.stage);
            let mut ctrl = OperationControl::new(None, Some(&mut on_prog));
            let outcome = prepared_pub
                .execute_attempt_with_threshold_and_control(pw, 512, &mut ctrl)
                .unwrap();
            assert_eq!(
                outcome.verified_signer_fingerprint.as_deref(),
                Some(keys.fingerprint.as_str())
            );
        }
        assert_eq!(std::fs::read(&dec_target).unwrap(), payload);
        assert!(dec_stages.contains(&ProgressStage::DerivingKey));
        assert!(dec_stages.contains(&ProgressStage::Decrypting));
        assert!(dec_stages.contains(&ProgressStage::Verifying));
        assert!(dec_stages.contains(&ProgressStage::Committing));

        // 4. SGPGv3 symmetric encrypt + retryable PreparedSymmetricDecrypt + TempFile cancel cleanup
        let sym_enc = dir.join("ok.enc");
        {
            let mut none_ctrl = OperationControl::none();
            encrypt_file_symmetric_with_control(&src, pw, Some(&sym_enc), false, &mut none_ctrl)
                .unwrap();
        }
        let sym_dec_target = dir.join("sym_dec.bin");
        std::fs::write(&sym_dec_target, b"KEEP_ME_SYM").unwrap();
        let mut prepared_sym =
            PreparedSymmetricDecrypt::prepare(&sym_enc, Some(&sym_dec_target), true).unwrap();
        {
            let mut none_ctrl = OperationControl::none();
            let err = prepared_sym
                .execute_attempt_with_control("wrong-sym-pass", &mut none_ctrl)
                .unwrap_err();
            assert!(matches!(err, CryptError::AuthenticationFailed(_)));
        }
        cancel.store(false, Ordering::SeqCst);
        let mut sym_chunks = 0usize;
        {
            let mut on_prog = |ev: ProgressUpdate| {
                if ev.stage == ProgressStage::Decrypting && ev.processed_bytes > 0 {
                    sym_chunks += 1;
                    if sym_chunks >= 2 {
                        cancel.store(true, Ordering::SeqCst);
                    }
                }
            };
            let mut ctrl = OperationControl::new(Some(&cancel), Some(&mut on_prog));
            let err = prepared_sym
                .execute_attempt_with_threshold_and_control(pw, 512, &mut ctrl)
                .unwrap_err();
            assert!(matches!(err, CryptError::Cancelled(_)));
        }
        assert_eq!(std::fs::read(&sym_dec_target).unwrap(), b"KEEP_ME_SYM");
        {
            let mut none_ctrl = OperationControl::none();
            prepared_sym
                .execute_attempt_with_threshold_and_control(pw, 512, &mut none_ctrl)
                .unwrap();
        }
        assert_eq!(std::fs::read(&sym_dec_target).unwrap(), payload);

        // 5. Mid-stream cancel during new-keypair encrypt rolls back all 5 fresh key files & label
        let before_ks_count = scan_keystore(&ks).unwrap().len();
        let rollback_out = dir.join("rollback_cancel.pubenc");
        cancel.store(false, Ordering::SeqCst);
        let mut nk_chunks = 0usize;
        {
            let mut on_prog = |ev: ProgressUpdate| {
                if ev.stage == ProgressStage::Encrypting && ev.processed_bytes > 0 {
                    nk_chunks += 1;
                    if nk_chunks >= 2 {
                        cancel.store(true, Ordering::SeqCst);
                    }
                }
            };
            let mut ctrl = OperationControl::new(Some(&cancel), Some(&mut on_prog));
            let err = match encrypt_workflow_with_new_keys_opts_with_control(
                &ks,
                &src,
                Some(pw),
                Some(&rollback_out),
                Some("rolled-back-on-cancel"),
                false,
                false,
                &mut ctrl,
            ) {
                Ok(_) => panic!("expected new-keypair encrypt to cancel"),
                Err(e) => e,
            };
            assert!(matches!(err, CryptError::Cancelled(_)));
        }
        assert!(!rollback_out.exists());
        assert_eq!(scan_keystore(&ks).unwrap().len(), before_ks_count);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
