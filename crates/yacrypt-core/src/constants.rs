/// 常量定义
pub const MAGIC: &[u8; 6] = b"SGPGv1"; // magic + version 1 marker (dedicated exclusively to local keystore private key backups)
pub(crate) const LEGACY_SGPGV2_MAGIC: &[u8; 6] = b"SGPGv2"; // retired symmetric v2 magic (recognized only to emit explicit v3.0 migration error)
pub const MAGIC_V3: &[u8; 6] = b"SGPGv3"; // magic + version 3 marker (STREAM chunked + CTX key-committing symmetric container)
pub const DEFAULT_ARGON_M_COST_KIB: u32 = 1 << 16; // 65536 KiB = 64 MiB (RFC 9106 uniform default)
/// SECURITY / PRIVACY INVARIANT (ADR-3): Uniform RFC 9106 Argon2id defaults (m=64 MiB, t=3, p=4)
/// across all key backups and symmetric files; never expose a sensitivity-tier KDF profile flag.
pub const DEFAULT_ARGON_T_COST: u32 = 3;
pub const DEFAULT_ARGON_P_COST: u32 = 4;
pub const SALT_LEN: usize = 16;
pub const XNONCE_LEN: usize = 24;
pub const KEY_LEN: usize = 32;
pub const MIN_PASSWORD_LENGTH: usize = 12;
pub const MAX_PASSWORD_LENGTH: usize = 1024;
pub(crate) const LEGACY_SCFV1_MAGIC: &[u8; 5] = b"SCFv1"; // retired pubenc v1 magic (recognized only to emit explicit rejection)
pub(crate) const LEGACY_SCFV2_MAGIC: &[u8; 5] = b"SCFv2"; // retired pubenc v2 magic (recognized only to emit explicit v3.0 migration error)
pub const PUBENC_V3_MAGIC: &[u8; 5] = b"SCFv3"; // pubenc v3 file magic (STREAM chunked + CTX key commitment + encrypted inner trailer signature)
pub const PUBENC_FLAG_HAS_SIGNATURE: u8 = 0x01;
pub const STREAM_NONCE_PREFIX_LEN: usize = 15; // 15B random prefix + 8B BE chunk_index + 1B is_final = 24B XNonce
pub const STREAM_CHUNK_PLAINTEXT_BYTES: usize = 64 * 1024; // 64 KiB STREAM chunk size
pub const STREAM_CTX_TAG_LEN: usize = 32; // 32B SHA-256 CTX (CMT-4) key-commitment tag
pub const STREAM_FRAME_TYPE_DATA: u8 = 0x01;
pub const STREAM_FRAME_TYPE_PADDING: u8 = 0x02;
pub const STREAM_FRAME_TYPE_TRAILER: u8 = 0x03;
/// Decryption dual-mode threshold (ADR-2):
/// - `<= 128 MiB`: pure RAM buffer (`Zeroizing<Vec<u8>>`), zero unverified bytes touch disk
/// - `> 128 MiB`: O(1) RAM streaming to same-dir hidden `0600` temp file with RAII cleanup, published atomically only after full CTX + signature verification
pub const DECRYPT_IN_MEMORY_THRESHOLD_BYTES: u64 = 128 * 1024 * 1024;
// SECURITY INVARIANT (YC-010): Do NOT shrink padding bounds or revert default encryption to SCFv1/SCFv2/SGPGv1/SGPGv2.
pub const PADDING_MIN_FLOOR_BYTES: usize = 1024;
pub const PADDING_MIN_JITTER_BYTES: usize = 64;
pub const PADDING_MAX_JITTER_CAP_BYTES: usize = 4 * 1024 * 1024;
pub const MIN_ARGON_M_COST_KIB: u32 = 256; // 256 KiB minimum allowed
pub const MAX_ARGON_M_COST_KIB: u32 = 1 << 18; // 256 MiB max, prevents OOM/DoS from malicious blobs
pub const MAX_ARGON_T_COST: u32 = 16;
pub const MAX_ARGON_P_COST: u32 = 16;
pub const MAX_KEY_TEXT_BYTES: u64 = 64 * 1024; // 64 KiB cap for .asc public keys and bundles
pub const MAX_KEY_BACKUP_BYTES: u64 = 256 * 1024; // 256 KiB cap for .asc.enc private key backups & labels.tsv
