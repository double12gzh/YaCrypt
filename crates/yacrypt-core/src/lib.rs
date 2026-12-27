//! YaCrypt Core — UI-agnostic cryptographic primitives, keystore management, and encryption workflows.

#[cfg(not(unix))]
compile_error!(
    "YaCrypt requires a Unix platform (Linux or macOS) for strict 0600/0700 file permissions, O_NOFOLLOW/O_NONBLOCK, and RLIMIT_CORE security invariants."
);

pub mod constants;
pub mod crypto;
pub mod error;
pub mod file_ops;
pub mod keystore;
pub mod password;
pub mod utils;
pub mod workflow;
