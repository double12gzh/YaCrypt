//! CLI TTY 轻量进度条（输出至 stderr）与 SIGINT 协作取消守卫（正常退栈触发 Drop 清理暂存文件与密钥）

use std::{
    io::{self, IsTerminal, Write},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use yacrypt_core::{
    error::CryptError,
    progress::{OperationControl, ProgressStage, ProgressUpdate},
};

static SIGINT_CANCELLED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sigint(_sig: libc::c_int) {
    SIGINT_CANCELLED.store(true, Ordering::SeqCst);
}

/// RAII `SIGINT` 协作取消守卫：
/// - 仅在耗时加解密阶段安装，避免干扰 `dialoguer` 口令交互的终端回显恢复；
/// - 首次 `Ctrl+C` 置位 `SIGINT_CANCELLED` 并借由 `SA_RESETHAND` 自动复位默认信号处理（若二次急停可立即终止）；
/// - 离开作用域时自动恢复原信号处理器并清零标志位。
pub struct SigintGuard {
    old_sa: libc::sigaction,
    installed: bool,
}

impl SigintGuard {
    pub fn install() -> Self {
        SIGINT_CANCELLED.store(false, Ordering::SeqCst);
        let mut old_sa: libc::sigaction = unsafe { std::mem::zeroed() };
        let mut new_sa: libc::sigaction = unsafe { std::mem::zeroed() };
        new_sa.sa_sigaction = handle_sigint as *const () as usize;
        new_sa.sa_flags = libc::SA_RESETHAND;
        unsafe {
            libc::sigemptyset(&mut new_sa.sa_mask);
        }
        let rc = unsafe { libc::sigaction(libc::SIGINT, &new_sa, &mut old_sa) };
        Self { old_sa, installed: rc == 0 }
    }

    pub fn cancel_token(&self) -> &'static AtomicBool {
        &SIGINT_CANCELLED
    }
}

impl Drop for SigintGuard {
    fn drop(&mut self) {
        if self.installed {
            unsafe {
                libc::sigaction(libc::SIGINT, &self.old_sa, std::ptr::null_mut());
            }
            self.installed = false;
        }
        SIGINT_CANCELLED.store(false, Ordering::SeqCst);
    }
}

pub(crate) fn format_human_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{} B", bytes)
    } else if b < MIB {
        format!("{:.1} KiB", b / KIB)
    } else if b < GIB {
        format!("{:.1} MiB", b / MIB)
    } else {
        format!("{:.2} GiB", b / GIB)
    }
}

/// 将单次进度快照格式化为无换行的单行状态文案（供 CLI `stderr` 与单测共享）
pub(crate) fn format_progress_line_with_sig(
    ev: ProgressUpdate,
    transfer_elapsed: Duration,
    verify_has_signature: bool,
) -> String {
    match ev.stage {
        ProgressStage::DerivingKey => "⏳ Deriving key (Argon2id)...".to_string(),
        ProgressStage::Padding => "⏳ Applying length-hiding padding...".to_string(),
        ProgressStage::Verifying => {
            if verify_has_signature {
                "⏳ Verifying CTX & Ed25519 signature...".to_string()
            } else {
                "⏳ Verifying CTX key-commitment...".to_string()
            }
        }
        ProgressStage::Committing => "⏳ Syncing & finalizing output...".to_string(),
        ProgressStage::Encrypting | ProgressStage::Decrypting | ProgressStage::Extracting => {
            let label = match ev.stage {
                ProgressStage::Encrypting => "Encrypting",
                ProgressStage::Decrypting => "Decrypting",
                _ => "Extracting",
            };
            if ev.total_bytes == 0 {
                return format!("⏳ {}...", label);
            }
            let clamped = ev.processed_bytes.min(ev.total_bytes);
            let pct = ((clamped as u128 * 100) / ev.total_bytes as u128) as usize;
            const BAR_WIDTH: usize = 16;
            let filled = (pct * BAR_WIDTH) / 100;
            let bar = format!("{}{}", "█".repeat(filled), "░".repeat(BAR_WIDTH - filled));
            let secs = transfer_elapsed.as_secs_f64();
            let rate_suffix = if secs >= 0.05 && clamped > 0 {
                format!("  {}/s", format_human_bytes((clamped as f64 / secs) as u64))
            } else {
                String::new()
            };
            format!(
                "⏳ {} [{}] {:>3}%  ({} / {}){}",
                label,
                bar,
                pct,
                format_human_bytes(clamped),
                format_human_bytes(ev.total_bytes),
                rate_suffix
            )
        }
    }
}

#[cfg(test)]
pub(crate) fn format_progress_line(ev: ProgressUpdate, elapsed: Duration) -> String {
    format_progress_line_with_sig(ev, elapsed, true)
}

/// 轻量 TTY `stderr` 单行进度条（非 TTY 下零输出，Drop 时自动清空进度行不污染后续输出）
pub struct CliProgressBar {
    enabled: bool,
    verify_has_signature: bool,
    transfer_started_at: Option<Instant>,
    last_draw: Option<Instant>,
    last_stage: Option<ProgressStage>,
    drew_any: bool,
}

impl CliProgressBar {
    pub fn new(verify_has_signature: bool) -> Self {
        Self {
            enabled: io::stderr().is_terminal(),
            verify_has_signature,
            transfer_started_at: None,
            last_draw: None,
            last_stage: None,
            drew_any: false,
        }
    }

    pub fn update(&mut self, ev: ProgressUpdate) {
        if !self.enabled {
            return;
        }
        let stage_changed = self.last_stage != Some(ev.stage);
        if matches!(
            ev.stage,
            ProgressStage::Encrypting | ProgressStage::Decrypting | ProgressStage::Extracting
        ) && (self.transfer_started_at.is_none() || stage_changed)
        {
            self.transfer_started_at = Some(Instant::now());
        }
        let at_end = ev.total_bytes > 0 && ev.processed_bytes >= ev.total_bytes;
        let throttle_elapsed =
            self.last_draw.is_none_or(|last| last.elapsed() >= Duration::from_millis(50));
        if !stage_changed && !at_end && !throttle_elapsed {
            return;
        }

        let transfer_elapsed = self.transfer_started_at.map_or(Duration::ZERO, |t| t.elapsed());
        let line = format_progress_line_with_sig(ev, transfer_elapsed, self.verify_has_signature);
        let mut err = io::stderr().lock();
        let _ = write!(err, "\r{}\x1b[K", line);
        let _ = err.flush();
        self.last_stage = Some(ev.stage);
        self.last_draw = Some(Instant::now());
        self.drew_any = true;
    }

    pub fn clear(&mut self) {
        if self.enabled && self.drew_any {
            let mut err = io::stderr().lock();
            let _ = write!(err, "\r\x1b[K");
            let _ = err.flush();
            self.drew_any = false;
        }
    }
}

impl Drop for CliProgressBar {
    fn drop(&mut self) {
        self.clear();
    }
}

fn run_with_cli_progress_mode<T, F>(verify_has_signature: bool, op: F) -> Result<T, CryptError>
where
    F: FnOnce(&mut OperationControl<'_>) -> Result<T, CryptError>,
{
    let sigint = SigintGuard::install();
    let mut bar = CliProgressBar::new(verify_has_signature);
    let mut on_progress = |ev: ProgressUpdate| {
        bar.update(ev);
    };
    let mut ctrl = OperationControl::new(Some(sigint.cancel_token()), Some(&mut on_progress));
    op(&mut ctrl)
}

/// 在 `SIGINT` 协作取消与 TTY `stderr` 进度条保护下执行公钥/签名流式操作
pub(crate) fn run_with_cli_progress<T, F>(op: F) -> Result<T, CryptError>
where
    F: FnOnce(&mut OperationControl<'_>) -> Result<T, CryptError>,
{
    run_with_cli_progress_mode(true, op)
}

/// 在 `SIGINT` 协作取消与 TTY `stderr` 进度条保护下执行纯口令对称或密钥维护操作（不显示 Ed25519 验签文案）
pub(crate) fn run_with_cli_progress_symmetric<T, F>(op: F) -> Result<T, CryptError>
where
    F: FnOnce(&mut OperationControl<'_>) -> Result<T, CryptError>,
{
    run_with_cli_progress_mode(false, op)
}
