//! 流式密码学操作进度回调与协作取消令牌（零外部依赖、零终端 I/O）

use crate::error::CryptError;
use std::sync::atomic::{AtomicBool, Ordering};

/// 密码学与流式 I/O 操作所处的当前阶段（供 CLI 进度条与 TUI 进度弹窗展示）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ProgressStage {
    /// 正在执行 Argon2id 密钥派生或私钥备份解锁
    DerivingKey = 0,
    /// 正在按 64 KiB 分块流式加密数据
    Encrypting = 1,
    /// 正在追加 Padmé + 随机抖动长度混淆填充块
    Padding = 2,
    /// 正在按 64 KiB 分块流式解密数据
    Decrypting = 3,
    /// 正在校验 32B CTX 密钥承诺、EOF 与 Ed25519 签名/信任锚
    Verifying = 4,
    /// 正在同步落盘并原子发布最终目标文件
    Committing = 5,
    /// 正在校验并安全解包 PAX/USTAR 归档到目标目录
    Extracting = 6,
}

impl ProgressStage {
    /// 从原子整型还原阶段枚举（供无锁进度快照读取）
    pub fn from_u8(val: u8) -> Self {
        match val {
            0 => Self::DerivingKey,
            1 => Self::Encrypting,
            2 => Self::Padding,
            3 => Self::Decrypting,
            4 => Self::Verifying,
            5 => Self::Committing,
            6 => Self::Extracting,
            _ => Self::DerivingKey,
        }
    }
}

/// 单次进度事件快照（阶段 + 已处理字节 / 总字节）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgressUpdate {
    pub stage: ProgressStage,
    pub processed_bytes: u64,
    pub total_bytes: u64,
}

/// 协作取消与进度反馈控制柄：
/// - `cancel` 置为 `true` 时，流式循环在下一 64 KiB 分块边界或阶段切分点正常退栈并返回 `CryptError::Cancelled`，
///   触发全部 `Drop` 守卫自动清理暂存文件并 `zeroize` 锁页密钥；
/// - `on_progress` 按阶段及已处理字节数推送事件给 CLI/TUI 渲染层。
pub struct OperationControl<'a> {
    pub cancel: Option<&'a AtomicBool>,
    pub on_progress: Option<&'a mut dyn FnMut(ProgressUpdate)>,
}

impl<'a> OperationControl<'a> {
    /// 构造无进度回调且无取消令牌的空控制柄
    pub fn none() -> Self {
        Self { cancel: None, on_progress: None }
    }

    /// 构造同时带可选取消令牌与进度回调的控制柄
    pub fn new(
        cancel: Option<&'a AtomicBool>,
        on_progress: Option<&'a mut dyn FnMut(ProgressUpdate)>,
    ) -> Self {
        Self { cancel, on_progress }
    }

    /// 构造仅含取消令牌的控制柄
    pub fn with_cancel(cancel: &'a AtomicBool) -> Self {
        Self { cancel: Some(cancel), on_progress: None }
    }

    /// 检查取消令牌是否已置位
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
    }

    /// 若取消令牌已置位则返回 `CryptError::Cancelled`
    pub fn check_cancelled(&self) -> Result<(), CryptError> {
        if self.is_cancelled() {
            return Err(CryptError::Cancelled(
                "Cancelled by user — temporary files cleaned and sensitive buffers zeroized".into(),
            ));
        }
        Ok(())
    }

    /// 向可选进度回调上报当前阶段与字节计数
    pub fn report(&mut self, stage: ProgressStage, processed_bytes: u64, total_bytes: u64) {
        if let Some(cb) = self.on_progress.as_deref_mut() {
            cb(ProgressUpdate { stage, processed_bytes, total_bytes });
        }
    }
}
