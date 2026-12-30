/// 统一错误类型模块
use std::fmt;
use std::io;

/// 应用级结构化错误类型，替代 `Box<dyn Error>`、裸 `String` 与调用方对错误文案的脆弱子串匹配
#[derive(Debug)]
pub enum CryptError {
    /// IO 操作错误（文件读写、权限等）
    Io(io::Error),
    /// 目标输入文件或密钥文件不存在
    NotFound(String),
    /// AEAD 认证解密失败（口令错误或密文/AAD 被篡改）
    AuthenticationFailed(String),
    /// 私钥备份解锁失败（私钥口令错误或密钥备份损坏）
    PrivateKeyUnlockFailed(String),
    /// Ed25519 签名验证、信任锚校验或强制签名检查失败
    SignatureFailed(String),
    /// 本地密钥别名格式非法或与既有活跃密钥冲突
    InvalidLabel(String),
    /// 操作被用户协作取消（如 SIGINT / TUI Esc，已安全退栈清理暂存文件与敏感内存）
    Cancelled(String),
    /// 其他密码学操作错误
    Crypto(String),
    /// 文件格式解析错误（blob、pubenc、bundle 格式或上限不合规）
    Format(String),
    /// 密钥相关错误（长度、编码、曲线点、类型不匹配、缺失密钥等）
    Key(String),
}

impl fmt::Display for CryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptError::Io(e) => write!(f, "IO error: {}", e),
            CryptError::NotFound(s) => write!(f, "Not found: {}", s),
            CryptError::AuthenticationFailed(s) => write!(f, "Crypto error: {}", s),
            CryptError::PrivateKeyUnlockFailed(s) => write!(f, "Key error: {}", s),
            CryptError::SignatureFailed(s) => write!(f, "Crypto error: {}", s),
            CryptError::InvalidLabel(s) => write!(f, "Key error: {}", s),
            CryptError::Cancelled(s) => write!(f, "Operation cancelled: {}", s),
            CryptError::Crypto(s) => write!(f, "Crypto error: {}", s),
            CryptError::Format(s) => write!(f, "Format error: {}", s),
            CryptError::Key(s) => write!(f, "Key error: {}", s),
        }
    }
}

impl std::error::Error for CryptError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            CryptError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for CryptError {
    fn from(e: io::Error) -> Self {
        CryptError::Io(e)
    }
}

impl From<String> for CryptError {
    fn from(s: String) -> Self {
        CryptError::Crypto(s)
    }
}

impl From<&str> for CryptError {
    fn from(s: &str) -> Self {
        CryptError::Crypto(s.to_string())
    }
}
