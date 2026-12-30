/// 常量定义
pub const MAGIC: &[u8; 6] = b"SGPGv1"; // magic + version 1 marker
pub const MAGIC_V2: &[u8; 6] = b"SGPGv2"; // magic + version 2 marker (length-hiding padded symmetric container)
pub const DEFAULT_ARGON_M_COST_KIB: u32 = 1 << 16; // 65536 KiB = 64 MiB (RFC 9106 uniform default)
                                                   // SECURITY / PRIVACY INVARIANT (ADR-3): Uniform RFC 9106 Argon2id defaults (m=64 MiB, t=3, p=4)
                                                   // across all key backups and symmetric files; never expose a sensitivity-tier KDF profile flag.
pub const DEFAULT_ARGON_T_COST: u32 = 3;
pub const DEFAULT_ARGON_P_COST: u32 = 4;
pub const SALT_LEN: usize = 16;
pub const XNONCE_LEN: usize = 24;
pub const KEY_LEN: usize = 32;
pub const MIN_PASSWORD_LENGTH: usize = 12;
pub const MAX_PASSWORD_LENGTH: usize = 1024;
pub(crate) const LEGACY_SCFV1_MAGIC: &[u8; 5] = b"SCFv1"; // retired pubenc v1 magic (recognized only to emit explicit rejection)
pub const PUBENC_V2_MAGIC: &[u8; 5] = b"SCFv2"; // pubenc v2 file magic (encrypted inner signature + length-hiding padding)
pub const PUBENC_FLAG_HAS_SIGNATURE: u8 = 0x01;
pub const PUBENC_V2_INNER_VERSION: u8 = 0x02;
pub const SGPG_V2_INNER_VERSION: u8 = 0x02;
// SECURITY INVARIANT (YC-010): Do NOT shrink padding bounds or revert default encryption to SCFv1/SGPGv1.
pub const PADDING_MIN_FLOOR_BYTES: usize = 1024;
pub const PADDING_MIN_JITTER_BYTES: usize = 64;
pub const PADDING_MAX_JITTER_CAP_BYTES: usize = 4 * 1024 * 1024;
pub const MIN_ARGON_M_COST_KIB: u32 = 256; // 256 KiB minimum allowed
pub const MAX_ARGON_M_COST_KIB: u32 = 1 << 18; // 256 MiB max, prevents OOM/DoS from malicious blobs
pub const MAX_ARGON_T_COST: u32 = 16;
pub const MAX_ARGON_P_COST: u32 = 16;
pub const MAX_KEY_TEXT_BYTES: u64 = 64 * 1024; // 64 KiB cap for .asc public keys and bundles
pub const MAX_KEY_BACKUP_BYTES: u64 = 256 * 1024; // 256 KiB cap for .asc.enc private key backups & labels.tsv
pub const MAX_IN_MEMORY_FILE_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB cap for single-shot in-memory plaintext encryption
pub const MAX_IN_MEMORY_CONTAINER_BYTES: u64 = MAX_IN_MEMORY_FILE_BYTES + 64 * 1024 * 1024; // 576 MiB cap for padded single-shot encrypted containers
