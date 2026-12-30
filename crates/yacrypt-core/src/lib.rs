//! YaCrypt Core — UI-agnostic cryptographic primitives, keystore management, and encryption workflows.

#[cfg(not(unix))]
compile_error!(
    "YaCrypt requires a Unix platform (Linux or macOS) for strict 0600/0700 file permissions, O_NOFOLLOW/O_NONBLOCK, and RLIMIT_CORE security invariants."
);

pub mod archive;
pub mod constants;
pub mod crypto;
pub mod error;
pub mod file_ops;
pub mod keystore;
pub mod password;
pub mod progress;
pub mod pubkey;
pub mod secret;
pub mod stream;
pub mod utils;
pub mod workflow;

// 重导出公开 API 签名涉及的外部密码学类型，避免下游库调用方手动对齐传递依赖版本
pub use argon2::Params as Argon2Params;
pub use ed25519_dalek::SigningKey;
