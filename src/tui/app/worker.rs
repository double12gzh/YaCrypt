//! TUI 后台密码学工作线程、无锁进度快照与协作取消状态机

use super::{
    ArchiveSummaryInfo, CompanionInstrStatus, ModalState, PasswordAction, StatusKind, SummaryKind,
    TuiApp,
};
use crate::tui::i18n::UiLang;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering},
        mpsc, Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use yacrypt_core::{
    archive::ExtractOutcome,
    error::CryptError,
    keystore::{GeneratedKeys, KeyVerifyReport},
    progress::{OperationControl, ProgressStage, ProgressUpdate},
    utils::detect_file_type_hint,
    workflow::{DecryptOutcome, ExistingKeyEncryptOutcome, NewKeyEncryptOutcome},
};
use zeroize::Zeroizing;

/// 无锁原子进度状态（工作线程 O(1) 写入，UI 主线程定时轮询零锁读取）
pub(crate) struct AtomicProgress {
    started_at: Instant,
    stage: AtomicU8,
    processed: AtomicU64,
    total: AtomicU64,
    /// 首次进入 `Encrypting` / `Decrypting` 阶段距 `started_at` 的毫秒偏移 + 1（0 表示尚未进入流式传输，避免 Argon2id 耗时拉低吞吐率）
    transfer_start_offset_ms: AtomicU64,
}

impl AtomicProgress {
    pub(crate) fn new(initial_stage: ProgressStage) -> Self {
        let now = Instant::now();
        let initial_transfer = if matches!(
            initial_stage,
            ProgressStage::Encrypting | ProgressStage::Decrypting | ProgressStage::Extracting
        ) {
            1
        } else {
            0
        };
        Self {
            started_at: now,
            stage: AtomicU8::new(initial_stage as u8),
            processed: AtomicU64::new(0),
            total: AtomicU64::new(0),
            transfer_start_offset_ms: AtomicU64::new(initial_transfer),
        }
    }

    pub(crate) fn store(&self, ev: ProgressUpdate) {
        let prev_stage = ProgressStage::from_u8(self.stage.load(Ordering::Relaxed));
        if matches!(
            ev.stage,
            ProgressStage::Encrypting | ProgressStage::Decrypting | ProgressStage::Extracting
        ) {
            let offset_plus_one =
                (self.started_at.elapsed().as_millis().min(u64::MAX as u128 - 1) as u64) + 1;
            if prev_stage != ev.stage {
                self.transfer_start_offset_ms.store(offset_plus_one, Ordering::Relaxed);
            } else {
                let _ = self.transfer_start_offset_ms.compare_exchange(
                    0,
                    offset_plus_one,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
            }
        }
        self.stage.store(ev.stage as u8, Ordering::Relaxed);
        self.processed.store(ev.processed_bytes, Ordering::Relaxed);
        self.total.store(ev.total_bytes, Ordering::Relaxed);
    }

    pub(crate) fn load(&self) -> ProgressUpdate {
        ProgressUpdate {
            stage: ProgressStage::from_u8(self.stage.load(Ordering::Relaxed)),
            processed_bytes: self.processed.load(Ordering::Relaxed),
            total_bytes: self.total.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn transfer_elapsed(&self, total_elapsed: Duration) -> Duration {
        let off = self.transfer_start_offset_ms.load(Ordering::Relaxed);
        if off == 0 {
            Duration::ZERO
        } else {
            total_elapsed.saturating_sub(Duration::from_millis(off - 1))
        }
    }
}

#[cfg(test)]
pub(crate) fn worker_test_progress(ev: ProgressUpdate) -> AtomicProgress {
    let p = AtomicProgress::new(ev.stage);
    p.store(ev);
    p
}

/// 后台耗时密码学任务类型（供 UI 展示对应的多阶段流程提示）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackgroundJobKind {
    EncryptSymmetric,
    EncryptPubenc,
    EncryptNewKeypair,
    GenerateKeypair,
    DecryptSymmetric,
    DecryptSymmetricExtract,
    DecryptPubenc,
    DecryptPubencExtract,
    KeyExport,
    ChangeKeyPassword,
    VerifyKeypair,
}

/// 供 `ui::render` 只读渲染的活动后台任务视图快照
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveJobView {
    pub kind: BackgroundJobKind,
    pub message: String,
    pub progress: ProgressUpdate,
    pub elapsed: Duration,
    pub transfer_elapsed: Duration,
    pub cancel_requested: bool,
}

/// 后台工作线程完成后的结构化结果包
pub(crate) enum BackgroundJobOutcome {
    EncryptSymmetric {
        result: Result<PathBuf, CryptError>,
        auto_password: Option<Zeroizing<String>>,
        archive_summary: Option<ArchiveSummaryInfo>,
    },
    EncryptExistingUnsigned {
        result: Result<ExistingKeyEncryptOutcome, CryptError>,
        recipient_fp: Option<String>,
        archive_summary: Option<ArchiveSummaryInfo>,
    },
    EncryptExistingSigned {
        result: Result<ExistingKeyEncryptOutcome, CryptError>,
        recipient_fp: Option<String>,
        retry_title: String,
        archive_summary: Option<ArchiveSummaryInfo>,
    },
    EncryptNewKeypair {
        result: Result<NewKeyEncryptOutcome, CryptError>,
        archive_summary: Option<ArchiveSummaryInfo>,
    },
    GenerateKeypair {
        result: Result<GeneratedKeys, CryptError>,
    },
    DecryptSymmetric {
        result: Result<PathBuf, CryptError>,
        retry_title: String,
    },
    DecryptSymmetricExtract {
        result: Result<ExtractOutcome, CryptError>,
        retry_title: String,
    },
    DecryptPubenc {
        result: Result<DecryptOutcome, CryptError>,
        key_fp: String,
        retry_title: String,
    },
    DecryptPubencExtract {
        result: Result<ExtractOutcome, CryptError>,
        key_fp: String,
        retry_title: String,
    },
    ExportKeyBundle {
        result: Result<(String, PathBuf), CryptError>,
        fingerprint: String,
        display_name: String,
        output_path: String,
        force: bool,
    },
    ChangeKeyPassword {
        result: Result<String, CryptError>,
        fingerprint: String,
        display_name: String,
    },
    VerifyKeypair {
        result: Result<KeyVerifyReport, CryptError>,
        retry_title: String,
    },
}

pub(crate) struct ActiveBackgroundJob {
    pub(crate) kind: BackgroundJobKind,
    pub(crate) message: String,
    pub(crate) started_at: Instant,
    pub(crate) last_tick_redraw: Instant,
    pub(crate) cancel: Arc<AtomicBool>,
    pub(crate) cancel_requested: bool,
    pub(crate) progress: Arc<AtomicProgress>,
    pub(crate) last_snapshot: ProgressUpdate,
    pub(crate) rx: mpsc::Receiver<BackgroundJobOutcome>,
    pub(crate) handle: Option<JoinHandle<()>>,
}

impl TuiApp {
    /// 启用后台工作线程执行耗时加解密（真实终端入口 `tui::run` 及异步集成测试调用；默认同步以保持无头单步测试确定性）
    pub fn enable_background_worker(&mut self) {
        self.async_worker_enabled = true;
    }

    pub fn has_active_job(&self) -> bool {
        self.active_job.is_some()
    }

    /// 返回当前活动后台任务的只读进度快照供界面绘制进度条与阶段流水线
    pub fn active_job_view(&self) -> Option<ActiveJobView> {
        let job = self.active_job.as_ref()?;
        let elapsed = job.started_at.elapsed();
        Some(ActiveJobView {
            kind: job.kind,
            message: job.message.clone(),
            progress: job.progress.load(),
            elapsed,
            transfer_elapsed: job.progress.transfer_elapsed(elapsed),
            cancel_requested: job.cancel_requested,
        })
    }

    #[cfg(test)]
    pub(crate) fn install_test_active_job(
        &mut self,
        kind: BackgroundJobKind,
        message: &str,
        started_at: Instant,
        cancel: Arc<AtomicBool>,
        progress: Arc<AtomicProgress>,
        rx: mpsc::Receiver<BackgroundJobOutcome>,
    ) {
        let last_snapshot = progress.load();
        self.active_job = Some(ActiveBackgroundJob {
            kind,
            message: message.to_string(),
            started_at,
            last_tick_redraw: started_at,
            cancel,
            cancel_requested: false,
            progress,
            last_snapshot,
            rx,
            handle: None,
        });
    }

    /// 触发当前后台任务的协作取消令牌（将在下一 64 KiB 分块或阶段边界安全退栈清理暂存文件并清零密钥）
    pub fn request_cancel_active_job(&mut self) {
        if let Some(ref mut job) = self.active_job {
            job.cancel.store(true, Ordering::SeqCst);
            job.cancel_requested = true;
        }
    }

    /// 析构兜底：若 TUI 退出时仍有后台线程运行，先置位取消并等待其正常退栈清理暂存文件与秘密内存
    pub(super) fn wait_for_active_job_cancel(&mut self) {
        if let Some(mut job) = self.active_job.take() {
            job.cancel.store(true, Ordering::SeqCst);
            drop(job.rx);
            if let Some(handle) = job.handle.take() {
                let _ = handle.join();
            }
        }
    }

    /// 轮询后台工作线程进度与完成状态；当进度变化或任务完成时返回 `true` 通知事件循环重绘
    pub fn poll_background_job(&mut self) -> bool {
        let mut changed = false;
        let finished_outcome = if let Some(ref mut job) = self.active_job {
            let current = job.progress.load();
            if current != job.last_snapshot {
                job.last_snapshot = current;
                job.last_tick_redraw = Instant::now();
                changed = true;
            } else if job.last_tick_redraw.elapsed() >= Duration::from_millis(150) {
                job.last_tick_redraw = Instant::now();
                changed = true;
            }
            match job.rx.try_recv() {
                Ok(outcome) => Some(Ok(outcome)),
                Err(mpsc::TryRecvError::Empty) => None,
                Err(mpsc::TryRecvError::Disconnected) => Some(Err(())),
            }
        } else {
            return false;
        };

        if let Some(done) = finished_outcome {
            if let Some(mut job) = self.active_job.take() {
                if let Some(handle) = job.handle.take() {
                    let _ = handle.join();
                }
            }
            self.drain_events_requested = true;
            match done {
                Ok(outcome) => self.apply_job_outcome(outcome),
                Err(()) => {
                    let msg = self.lang.pick(
                        "❌ Background worker exited unexpectedly.",
                        "❌ 后台密码学工作线程意外终止。",
                    );
                    self.set_status(StatusKind::Error, msg);
                }
            }
            if self.quit_after_job {
                self.quit_after_job = false;
                if matches!(self.modal, ModalState::GeneratedPasswordDisplay { .. }) {
                    // 后台任务已在 Ctrl+C 生效前完成落盘并生成一次性口令：绝不能静默清零退出，
                    // 否则会导致磁盘上残留永久不可恢复的密钥对或 .enc 文件；强制保留口令弹窗并提示保存后再退出。
                    // 控制文案宽度 <= 76 列，确保 80×24 终端底栏与弹窗内均完整展示无截断。
                    let warn = self.lang.pick(
                        "⚠️ Committed before Ctrl+C — save password first (Ctrl+C again to quit)",
                        "⚠️ 已在 Ctrl+C 前落盘 — 请先保存一次性口令（再按 Ctrl+C 强制退出）",
                    );
                    self.modal_error = Some(warn.into());
                    self.set_status(StatusKind::Warning, warn);
                } else {
                    self.clear_secret_buffers();
                    self.clear_generated_password();
                    self.should_quit = true;
                }
            }
            return true;
        }
        changed
    }

    /// 统一分派耗时密码学任务：同步模式下内联执行并调用 `pre_heavy_op`，异步模式下派生后台线程并即时上报进度
    pub(crate) fn dispatch_heavy_job<F, W>(
        &mut self,
        kind: BackgroundJobKind,
        initial_stage: ProgressStage,
        busy_msg: &str,
        pre_heavy_op: &mut F,
        work_fn: W,
    ) where
        F: FnMut(&Self),
        W: FnOnce(&mut OperationControl<'_>) -> BackgroundJobOutcome + Send + 'static,
    {
        if !self.async_worker_enabled {
            let outcome = self.run_with_busy_overlay(busy_msg, pre_heavy_op, |_| {
                let mut ctrl = OperationControl::none();
                work_fn(&mut ctrl)
            });
            self.apply_job_outcome(outcome);
            return;
        }

        let cancel = Arc::new(AtomicBool::new(false));
        let progress = Arc::new(AtomicProgress::new(initial_stage));
        let (tx, rx) = mpsc::channel();
        let worker_cancel = Arc::clone(&cancel);
        let worker_progress = Arc::clone(&progress);
        let handle = thread::spawn(move || {
            let mut on_progress = |ev: ProgressUpdate| {
                worker_progress.store(ev);
            };
            let mut ctrl =
                OperationControl::new(Some(worker_cancel.as_ref()), Some(&mut on_progress));
            let outcome = work_fn(&mut ctrl);
            let _ = tx.send(outcome);
        });

        let last_snapshot = progress.load();
        let now = Instant::now();
        self.active_job = Some(ActiveBackgroundJob {
            kind,
            message: busy_msg.to_string(),
            started_at: now,
            last_tick_redraw: now,
            cancel,
            cancel_requested: false,
            progress,
            last_snapshot,
            rx,
            handle: Some(handle),
        });
        pre_heavy_op(self);
    }

    fn set_cancelled_status(&mut self) {
        self.clear_secret_buffers();
        self.modal_error = None;
        self.modal = ModalState::None;
        let msg = self.lang.pick(
            "⚠️ Operation cancelled — temporary files cleaned & secrets zeroized.",
            "⚠️ 操作已安全取消 — 已清理暂存文件并擦除敏感内存。",
        );
        self.set_status(StatusKind::Warning, msg);
    }

    fn apply_job_outcome(&mut self, outcome: BackgroundJobOutcome) {
        match outcome {
            BackgroundJobOutcome::EncryptSymmetric { result, auto_password, archive_summary } => {
                self.apply_encrypt_symmetric_outcome(result, auto_password, archive_summary);
            }
            BackgroundJobOutcome::EncryptExistingUnsigned {
                result,
                recipient_fp,
                archive_summary,
            } => {
                self.apply_encrypt_existing_unsigned_outcome(result, recipient_fp, archive_summary);
            }
            BackgroundJobOutcome::EncryptExistingSigned {
                result,
                recipient_fp,
                retry_title,
                archive_summary,
            } => {
                self.apply_encrypt_existing_signed_outcome(
                    result,
                    recipient_fp,
                    retry_title,
                    archive_summary,
                );
            }
            BackgroundJobOutcome::EncryptNewKeypair { result, archive_summary } => {
                self.apply_encrypt_new_keypair_outcome(result, archive_summary);
            }
            BackgroundJobOutcome::GenerateKeypair { result } => {
                self.apply_generate_keypair_outcome(result);
            }
            BackgroundJobOutcome::DecryptSymmetric { result, retry_title } => {
                self.apply_decrypt_symmetric_outcome(result, retry_title);
            }
            BackgroundJobOutcome::DecryptSymmetricExtract { result, retry_title } => {
                self.apply_decrypt_symmetric_extract_outcome(result, retry_title);
            }
            BackgroundJobOutcome::DecryptPubenc { result, key_fp, retry_title } => {
                self.apply_decrypt_pubenc_outcome(result, key_fp, retry_title);
            }
            BackgroundJobOutcome::DecryptPubencExtract { result, key_fp, retry_title } => {
                self.apply_decrypt_pubenc_extract_outcome(result, key_fp, retry_title);
            }
            BackgroundJobOutcome::ExportKeyBundle {
                result,
                fingerprint,
                display_name,
                output_path,
                force,
            } => {
                self.apply_export_key_bundle_outcome(
                    result,
                    fingerprint,
                    display_name,
                    output_path,
                    force,
                );
            }
            BackgroundJobOutcome::ChangeKeyPassword { result, fingerprint, display_name } => {
                self.apply_change_key_password_outcome(result, fingerprint, display_name);
            }
            BackgroundJobOutcome::VerifyKeypair { result, retry_title } => {
                self.apply_verify_keypair_outcome(result, retry_title);
            }
        }
    }

    fn apply_encrypt_symmetric_outcome(
        &mut self,
        res: Result<PathBuf, CryptError>,
        auto_password: Option<Zeroizing<String>>,
        archive_summary: Option<ArchiveSummaryInfo>,
    ) {
        self.last_decrypted_file_hint = None;
        self.last_archive_summary = None;
        match res {
            Ok(out_path) => {
                self.last_archive_summary = archive_summary;
                let status = match self.lang {
                    UiLang::En => {
                        format!("✅ Symmetrically encrypted (SGPGv3) -> {}", out_path.display())
                    }
                    UiLang::Zh => {
                        format!("✅ 纯口令对称加密完成 (SGPGv3) -> {}", out_path.display())
                    }
                };
                self.set_status(StatusKind::Success, status);
                let summary_modal = ModalState::OperationSummary {
                    kind: SummaryKind::EncryptSymmetric,
                    output_path: out_path.clone(),
                    key_fingerprint: None,
                    verified_signer_fp: None,
                    companion_instr: CompanionInstrStatus::None,
                };
                if let Some(pw) = auto_password {
                    self.backup_modal_encrypted_file = Some(out_path);
                    self.one_time_backup_pass = Some(pw);
                    self.pending_post_backup_summary = Some(summary_modal);
                    self.modal = ModalState::GeneratedPasswordDisplay {
                        fingerprint: String::new(),
                        confirmed_saved: false,
                        plain_copy_mode: false,
                    };
                } else {
                    self.modal = summary_modal;
                }
            }
            Err(CryptError::Cancelled(_)) => self.set_cancelled_status(),
            Err(e) => {
                let prefix = self.lang.pick("❌ Symmetric encryption failed", "❌ 对称加密失败");
                self.set_status(StatusKind::Error, format!("{}: {}", prefix, e));
            }
        }
    }

    fn apply_encrypt_existing_unsigned_outcome(
        &mut self,
        res: Result<ExistingKeyEncryptOutcome, CryptError>,
        rec_fp: Option<String>,
        archive_summary: Option<ArchiveSummaryInfo>,
    ) {
        self.last_decrypted_file_hint = None;
        self.last_archive_summary = None;
        match res {
            Ok(outcome) => {
                self.last_archive_summary = archive_summary;
                if !outcome.instructions_skipped && !outcome.instructions_written {
                    let reason = outcome.instructions_error.as_deref().unwrap_or(
                        self.lang.pick("already exists; not overwritten", "已存在，未覆盖"),
                    );
                    let msg = match self.lang {
                        UiLang::En => format!(
                            "✅ Encrypted (unsigned) -> {} (⚠️ companion {} not written: {})",
                            outcome.encrypted_file.display(),
                            outcome.instructions_file.display(),
                            reason
                        ),
                        UiLang::Zh => format!(
                            "✅ 已公钥加密（无签名）-> {}（⚠️ 伴生说明 {} 未写入：{}）",
                            outcome.encrypted_file.display(),
                            outcome.instructions_file.display(),
                            reason
                        ),
                    };
                    self.set_status(StatusKind::Warning, msg);
                } else {
                    let msg = match self.lang {
                        UiLang::En => {
                            format!(
                                "✅ Encrypted (unsigned) -> {}",
                                outcome.encrypted_file.display()
                            )
                        }
                        UiLang::Zh => {
                            format!(
                                "✅ 已公钥加密（无签名）-> {}",
                                outcome.encrypted_file.display()
                            )
                        }
                    };
                    self.set_status(StatusKind::Success, msg);
                }
                self.modal = ModalState::OperationSummary {
                    kind: SummaryKind::EncryptExistingUnsigned,
                    output_path: outcome.encrypted_file,
                    key_fingerprint: rec_fp,
                    verified_signer_fp: None,
                    companion_instr: Self::companion_status(
                        outcome.instructions_written,
                        outcome.instructions_skipped,
                        outcome.instructions_file,
                        outcome.instructions_error,
                    ),
                };
            }
            Err(CryptError::Cancelled(_)) => self.set_cancelled_status(),
            Err(e) => {
                let prefix = self.lang.pick("❌ Encryption failed", "❌ 加密失败");
                self.set_status(StatusKind::Error, format!("{}: {}", prefix, e));
            }
        }
    }

    fn apply_encrypt_existing_signed_outcome(
        &mut self,
        res: Result<ExistingKeyEncryptOutcome, CryptError>,
        rec_fp: Option<String>,
        retry_title: String,
        archive_summary: Option<ArchiveSummaryInfo>,
    ) {
        self.last_decrypted_file_hint = None;
        self.last_archive_summary = None;
        match res {
            Ok(outcome) => {
                self.last_archive_summary = archive_summary;
                self.pending_encrypt_output = None;
                if !outcome.instructions_skipped && !outcome.instructions_written {
                    let reason = outcome.instructions_error.as_deref().unwrap_or(
                        self.lang.pick("already exists; not overwritten", "已存在，未覆盖"),
                    );
                    let msg = match self.lang {
                        UiLang::En => format!(
                            "✅ Signed & encrypted -> {} (⚠️ companion {} not written: {})",
                            outcome.encrypted_file.display(),
                            outcome.instructions_file.display(),
                            reason
                        ),
                        UiLang::Zh => format!(
                            "✅ 已签名并加密 -> {}（⚠️ 伴生说明 {} 未写入：{}）",
                            outcome.encrypted_file.display(),
                            outcome.instructions_file.display(),
                            reason
                        ),
                    };
                    self.set_status(StatusKind::Warning, msg);
                } else {
                    let msg = match self.lang {
                        UiLang::En => {
                            format!("✅ Signed & encrypted -> {}", outcome.encrypted_file.display())
                        }
                        UiLang::Zh => {
                            format!("✅ 已签名并加密 -> {}", outcome.encrypted_file.display())
                        }
                    };
                    self.set_status(StatusKind::Success, msg);
                }
                self.modal = ModalState::OperationSummary {
                    kind: SummaryKind::EncryptExistingSigned,
                    output_path: outcome.encrypted_file,
                    key_fingerprint: rec_fp,
                    verified_signer_fp: outcome.signed_fingerprint,
                    companion_instr: Self::companion_status(
                        outcome.instructions_written,
                        outcome.instructions_skipped,
                        outcome.instructions_file,
                        outcome.instructions_error,
                    ),
                };
            }
            Err(CryptError::PrivateKeyUnlockFailed(msg)) => {
                self.clear_secret_buffers();
                let modal_err = match self.lang {
                    UiLang::En => {
                        format!("❌ Failed to unlock signing key ({}) — try again or Esc", msg)
                    }
                    UiLang::Zh => {
                        format!("❌ 签名私钥解锁失败 ({}) — 请重输口令或按 Esc 取消", msg)
                    }
                };
                self.modal_error = Some(modal_err);
                self.modal = ModalState::PasswordPrompt {
                    title: retry_title,
                    action: PasswordAction::SignAndEncrypt,
                };
                let prefix =
                    self.lang.pick("❌ Failed to unlock signing key", "❌ 解锁签名私钥失败");
                self.set_status(StatusKind::Error, format!("{}: {}", prefix, msg));
            }
            Err(CryptError::Cancelled(_)) => {
                self.pending_encrypt_output = None;
                self.set_cancelled_status();
            }
            Err(e) => {
                self.clear_secret_buffers();
                self.modal = ModalState::None;
                self.pending_encrypt_output = None;
                let prefix = self.lang.pick("❌ Encryption failed", "❌ 加密失败");
                self.set_status(StatusKind::Error, format!("{}: {}", prefix, e));
            }
        }
    }

    fn apply_encrypt_new_keypair_outcome(
        &mut self,
        res: Result<NewKeyEncryptOutcome, CryptError>,
        archive_summary: Option<ArchiveSummaryInfo>,
    ) {
        self.last_decrypted_file_hint = None;
        self.last_archive_summary = None;
        match res {
            Ok(outcome) => {
                self.last_archive_summary = archive_summary;
                let fp = outcome.keys.fingerprint.clone();
                let auto_pw = outcome.keys.auto_generated_password.clone();
                self.refresh_keyring();
                if let Some(pos) = self.keyring.iter().position(|k| k.fingerprint == fp) {
                    self.selected_key_idx = pos;
                }
                let _ = self.select_key_for_encryption(&fp);
                if !outcome.instructions_skipped && !outcome.instructions_written {
                    let reason = outcome.instructions_error.as_deref().unwrap_or(
                        self.lang.pick("already exists; not overwritten", "已存在，未覆盖"),
                    );
                    let msg = match self.lang {
                        UiLang::En => format!(
                            "✅ Generated keypair ({}) & encrypted -> {} (⚠️ companion {} not written: {})",
                            &fp[..12],
                            outcome.encrypted_file.display(),
                            outcome.instructions_file.display(),
                            reason
                        ),
                        UiLang::Zh => format!(
                            "✅ 已生成新密钥 ({}) 并加密 -> {}（⚠️ 伴生说明 {} 未写入：{}）",
                            &fp[..12],
                            outcome.encrypted_file.display(),
                            outcome.instructions_file.display(),
                            reason
                        ),
                    };
                    self.set_status(StatusKind::Warning, msg);
                } else {
                    let msg = match self.lang {
                        UiLang::En => format!(
                            "✅ Generated keypair ({}) & signed/encrypted -> {}",
                            &fp[..12],
                            outcome.encrypted_file.display()
                        ),
                        UiLang::Zh => format!(
                            "✅ 已生成新密钥 ({}) 并完成签名加密 -> {}",
                            &fp[..12],
                            outcome.encrypted_file.display()
                        ),
                    };
                    self.set_status(StatusKind::Success, msg);
                }
                let summary_modal = ModalState::OperationSummary {
                    kind: SummaryKind::EncryptNewKeypair,
                    output_path: outcome.encrypted_file.clone(),
                    key_fingerprint: Some(fp.clone()),
                    verified_signer_fp: Some(fp.clone()),
                    companion_instr: Self::companion_status(
                        outcome.instructions_written,
                        outcome.instructions_skipped,
                        outcome.instructions_file,
                        outcome.instructions_error,
                    ),
                };
                if let Some(pw) = auto_pw {
                    self.backup_modal_encrypted_file = Some(outcome.encrypted_file);
                    self.one_time_backup_pass = Some(pw);
                    self.pending_post_backup_summary = Some(summary_modal);
                    self.modal = ModalState::GeneratedPasswordDisplay {
                        fingerprint: fp,
                        confirmed_saved: false,
                        plain_copy_mode: false,
                    };
                } else {
                    self.modal = summary_modal;
                }
            }
            Err(CryptError::Cancelled(_)) => {
                self.refresh_keyring();
                self.set_cancelled_status();
            }
            Err(e) => {
                let prefix = self.lang.pick("❌ Encrypt workflow failed", "❌ 生成密钥并加密失败");
                self.set_status(StatusKind::Error, format!("{}: {}", prefix, e));
            }
        }
    }

    fn apply_generate_keypair_outcome(&mut self, res: Result<GeneratedKeys, CryptError>) {
        match res {
            Ok(keys) => {
                let fp = keys.fingerprint.clone();
                let auto_pw = keys.auto_generated_password.clone();
                self.refresh_keyring();
                if let Some(pos) = self.keyring.iter().position(|k| k.fingerprint == fp) {
                    self.selected_key_idx = pos;
                }
                let _ = self.select_key_for_encryption(&fp);
                let msg = match self.lang {
                    UiLang::En => format!("✅ Keypair generated: {}", fp),
                    UiLang::Zh => format!("✅ 新密钥对已生成: {}", fp),
                };
                self.set_status(StatusKind::Success, msg);
                if let Some(pw) = auto_pw {
                    self.one_time_backup_pass = Some(pw);
                    self.modal = ModalState::GeneratedPasswordDisplay {
                        fingerprint: fp,
                        confirmed_saved: false,
                        plain_copy_mode: false,
                    };
                }
            }
            Err(CryptError::Cancelled(_)) => self.set_cancelled_status(),
            Err(e) => {
                let prefix = self.lang.pick("❌ Key generation failed", "❌ 密钥对生成失败");
                self.set_status(StatusKind::Error, format!("{}: {}", prefix, e));
            }
        }
    }

    fn apply_decrypt_symmetric_outcome(
        &mut self,
        res: Result<PathBuf, CryptError>,
        retry_title: String,
    ) {
        self.last_archive_summary = None;
        match res {
            Ok(out_path) => {
                self.dec_last_verified_fp = None;
                self.last_decrypted_file_hint = detect_file_type_hint(&out_path);
                let msg = match self.lang {
                    UiLang::En => format!("✅ Symmetric file decrypted -> {}", out_path.display()),
                    UiLang::Zh => format!("✅ 对称文件解密成功 -> {}", out_path.display()),
                };
                self.set_status(StatusKind::Success, msg);
                self.modal = ModalState::OperationSummary {
                    kind: SummaryKind::DecryptSymmetric,
                    output_path: out_path,
                    key_fingerprint: None,
                    verified_signer_fp: None,
                    companion_instr: CompanionInstrStatus::None,
                };
            }
            Err(CryptError::AuthenticationFailed(msg)) => {
                self.clear_secret_buffers();
                let modal_err = match self.lang {
                    UiLang::En => format!(
                        "❌ Wrong password or authentication failed ({}) — try again or Esc",
                        msg
                    ),
                    UiLang::Zh => {
                        format!("❌ 口令错误或密文认证失败 ({}) — 请重输或按 Esc 取消", msg)
                    }
                };
                self.modal_error = Some(modal_err);
                self.modal = ModalState::PasswordPrompt {
                    title: retry_title,
                    action: PasswordAction::DecryptSymmetricFile,
                };
                let prefix = self.lang.pick("❌ Symmetric decryption failed", "❌ 对称解密失败");
                self.set_status(StatusKind::Error, format!("{}: {}", prefix, msg));
            }
            Err(CryptError::Cancelled(_)) => self.set_cancelled_status(),
            Err(e) => {
                self.modal = ModalState::None;
                let prefix = self.lang.pick("❌ Symmetric decryption failed", "❌ 对称解密失败");
                self.set_status(StatusKind::Error, format!("{}: {}", prefix, e));
            }
        }
    }

    fn apply_decrypt_symmetric_extract_outcome(
        &mut self,
        res: Result<ExtractOutcome, CryptError>,
        retry_title: String,
    ) {
        self.last_decrypted_file_hint = None;
        self.last_archive_summary = None;
        match res {
            Ok(outcome) => {
                self.dec_last_verified_fp = None;
                self.last_archive_summary = Some(ArchiveSummaryInfo {
                    file_count: outcome.file_count,
                    dir_count: outcome.dir_count,
                    hidden_file_count: 0,
                    total_bytes: outcome.total_bytes,
                    skipped_special_count: 0,
                    is_extract: true,
                });
                let msg = match self.lang {
                    UiLang::En => format!(
                        "✅ Symmetric archive extracted ({} files, {} dirs) -> {}",
                        outcome.file_count,
                        outcome.dir_count,
                        outcome.extract_dir.display()
                    ),
                    UiLang::Zh => format!(
                        "✅ 对称归档安全解包完成 ({} 文件, {} 目录) -> {}",
                        outcome.file_count,
                        outcome.dir_count,
                        outcome.extract_dir.display()
                    ),
                };
                self.set_status(StatusKind::Success, msg);
                self.modal = ModalState::OperationSummary {
                    kind: SummaryKind::DecryptSymmetric,
                    output_path: outcome.extract_dir,
                    key_fingerprint: None,
                    verified_signer_fp: None,
                    companion_instr: CompanionInstrStatus::None,
                };
            }
            Err(CryptError::AuthenticationFailed(msg)) => {
                self.clear_secret_buffers();
                let modal_err = match self.lang {
                    UiLang::En => format!(
                        "❌ Wrong password or authentication failed ({}) — try again or Esc",
                        msg
                    ),
                    UiLang::Zh => {
                        format!("❌ 口令错误或密文认证失败 ({}) — 请重输或按 Esc 取消", msg)
                    }
                };
                self.modal_error = Some(modal_err);
                self.modal = ModalState::PasswordPrompt {
                    title: retry_title,
                    action: PasswordAction::DecryptSymmetricFile,
                };
                let prefix =
                    self.lang.pick("❌ Symmetric archive extraction failed", "❌ 对称归档解包失败");
                self.set_status(StatusKind::Error, format!("{}: {}", prefix, msg));
            }
            Err(CryptError::Cancelled(_)) => self.set_cancelled_status(),
            Err(e) => {
                self.modal = ModalState::None;
                let prefix =
                    self.lang.pick("❌ Symmetric archive extraction failed", "❌ 对称归档解包失败");
                self.set_status(StatusKind::Error, format!("{}: {}", prefix, e));
            }
        }
    }

    fn apply_decrypt_pubenc_outcome(
        &mut self,
        res: Result<DecryptOutcome, CryptError>,
        key_fp: String,
        retry_title: String,
    ) {
        self.last_archive_summary = None;
        match res {
            Ok(outcome) => {
                self.dec_last_verified_fp = outcome.verified_signer_fingerprint.clone();
                self.last_decrypted_file_hint = detect_file_type_hint(&outcome.decrypted_file);
                match &outcome.verified_signer_fingerprint {
                    Some(fp) => {
                        let msg = match self.lang {
                            UiLang::En => format!(
                                "✅ Signature verified ({}…) & decrypted -> {}",
                                &fp[..12],
                                outcome.decrypted_file.display()
                            ),
                            UiLang::Zh => format!(
                                "✅ 验签通过 ({}…) 并解密还原 -> {}",
                                &fp[..12],
                                outcome.decrypted_file.display()
                            ),
                        };
                        self.set_status(StatusKind::Success, msg);
                    }
                    None => {
                        let msg = match self.lang {
                            UiLang::En => format!(
                                "ℹ️ Decrypted (no embedded signature) -> {}",
                                outcome.decrypted_file.display()
                            ),
                            UiLang::Zh => format!(
                                "ℹ️ 已解密还原（该密文无内嵌签名）-> {}",
                                outcome.decrypted_file.display()
                            ),
                        };
                        self.set_status(StatusKind::Warning, msg);
                    }
                }
                self.modal = ModalState::OperationSummary {
                    kind: SummaryKind::DecryptPubenc,
                    output_path: outcome.decrypted_file,
                    key_fingerprint: Some(key_fp),
                    verified_signer_fp: outcome.verified_signer_fingerprint,
                    companion_instr: CompanionInstrStatus::None,
                };
            }
            Err(CryptError::PrivateKeyUnlockFailed(msg)) => {
                self.clear_secret_buffers();
                self.dec_last_verified_fp = None;
                let modal_err = match self.lang {
                    UiLang::En => format!("❌ {} — try again or Esc", msg),
                    UiLang::Zh => format!("❌ {} — 请重试或按 Esc 取消", msg),
                };
                self.modal_error = Some(modal_err);
                self.modal = ModalState::PasswordPrompt {
                    title: retry_title,
                    action: PasswordAction::DecryptFile,
                };
                self.set_status(StatusKind::Error, format!("❌ {}", msg));
            }
            Err(CryptError::Cancelled(_)) => {
                self.dec_last_verified_fp = None;
                self.set_cancelled_status();
            }
            Err(e) => {
                self.modal = ModalState::None;
                self.dec_last_verified_fp = None;
                self.set_status(StatusKind::Error, format!("{}", e));
            }
        }
    }

    fn apply_decrypt_pubenc_extract_outcome(
        &mut self,
        res: Result<ExtractOutcome, CryptError>,
        key_fp: String,
        retry_title: String,
    ) {
        self.last_decrypted_file_hint = None;
        self.last_archive_summary = None;
        match res {
            Ok(outcome) => {
                self.dec_last_verified_fp = outcome.verified_signer_fingerprint.clone();
                self.last_archive_summary = Some(ArchiveSummaryInfo {
                    file_count: outcome.file_count,
                    dir_count: outcome.dir_count,
                    hidden_file_count: 0,
                    total_bytes: outcome.total_bytes,
                    skipped_special_count: 0,
                    is_extract: true,
                });
                let msg = match (&outcome.verified_signer_fingerprint, self.lang) {
                    (Some(fp), UiLang::En) => format!(
                        "✅ Verified ({}…) & extracted ({} files, {} dirs) -> {}",
                        &fp[..12],
                        outcome.file_count,
                        outcome.dir_count,
                        outcome.extract_dir.display()
                    ),
                    (Some(fp), UiLang::Zh) => format!(
                        "✅ 验签通过 ({}…) 并安全解包 ({} 文件, {} 目录) -> {}",
                        &fp[..12],
                        outcome.file_count,
                        outcome.dir_count,
                        outcome.extract_dir.display()
                    ),
                    (None, UiLang::En) => format!(
                        "ℹ️ Extracted (no signature, {} files, {} dirs) -> {}",
                        outcome.file_count,
                        outcome.dir_count,
                        outcome.extract_dir.display()
                    ),
                    (None, UiLang::Zh) => format!(
                        "ℹ️ 已安全解包（无内嵌签名，{} 文件, {} 目录）-> {}",
                        outcome.file_count,
                        outcome.dir_count,
                        outcome.extract_dir.display()
                    ),
                };
                self.set_status(
                    if outcome.verified_signer_fingerprint.is_some() {
                        StatusKind::Success
                    } else {
                        StatusKind::Warning
                    },
                    msg,
                );
                self.modal = ModalState::OperationSummary {
                    kind: SummaryKind::DecryptPubenc,
                    output_path: outcome.extract_dir,
                    key_fingerprint: Some(key_fp),
                    verified_signer_fp: outcome.verified_signer_fingerprint,
                    companion_instr: CompanionInstrStatus::None,
                };
            }
            Err(CryptError::PrivateKeyUnlockFailed(msg)) => {
                self.clear_secret_buffers();
                self.dec_last_verified_fp = None;
                let modal_err = match self.lang {
                    UiLang::En => format!("❌ {} — try again or Esc", msg),
                    UiLang::Zh => format!("❌ {} — 请重试或按 Esc 取消", msg),
                };
                self.modal_error = Some(modal_err);
                self.modal = ModalState::PasswordPrompt {
                    title: retry_title,
                    action: PasswordAction::DecryptFile,
                };
                self.set_status(StatusKind::Error, format!("❌ {}", msg));
            }
            Err(CryptError::Cancelled(_)) => {
                self.dec_last_verified_fp = None;
                self.set_cancelled_status();
            }
            Err(e) => {
                self.modal = ModalState::None;
                self.dec_last_verified_fp = None;
                self.set_status(StatusKind::Error, format!("{}", e));
            }
        }
    }

    fn apply_export_key_bundle_outcome(
        &mut self,
        res: Result<(String, PathBuf), CryptError>,
        fingerprint: String,
        display_name: String,
        output_path: String,
        force: bool,
    ) {
        match res {
            Ok((fp, written_path)) => {
                let msg = match self.lang {
                    UiLang::En => format!(
                        "✅ Exported self-signed public key bundle ({}) -> {}",
                        &fp[..12],
                        written_path.display()
                    ),
                    UiLang::Zh => format!(
                        "✅ 已导出自签名合并公钥包 ({}) -> {}",
                        &fp[..12],
                        written_path.display()
                    ),
                };
                self.set_status(StatusKind::Success, msg);
            }
            Err(CryptError::Cancelled(_)) => self.set_cancelled_status(),
            Err(e) => {
                let next_focus = match &e {
                    CryptError::PrivateKeyUnlockFailed(_) => 1,
                    _ => 0,
                };
                self.text_cursor_from_end = 0;
                self.modal_error = Some(format!("❌ {}", e));
                self.modal = ModalState::ExportKeyBundle {
                    fingerprint,
                    display_name,
                    output_path,
                    force,
                    focus_field: next_focus,
                };
                let prefix = self.lang.pick("❌ Key export failed", "❌ 公钥包导出失败");
                self.set_status(StatusKind::Error, format!("{}: {}", prefix, e));
            }
        }
    }

    fn apply_change_key_password_outcome(
        &mut self,
        res: Result<String, CryptError>,
        fingerprint: String,
        display_name: String,
    ) {
        match res {
            Ok(fp) => {
                self.modal = ModalState::None;
                let msg = match self.lang {
                    UiLang::En => format!("✅ Rotated backup password for keypair {}", &fp[..16]),
                    UiLang::Zh => format!("✅ 已轮换密钥 {} 的备份口令", &fp[..16]),
                };
                self.set_status(StatusKind::Success, msg);
            }
            Err(CryptError::Cancelled(_)) => self.set_cancelled_status(),
            Err(e) => {
                self.clear_secret_buffers();
                let err_modal = match self.lang {
                    UiLang::En => format!("❌ {} — please try again", e),
                    UiLang::Zh => format!("❌ {} — 请重试", e),
                };
                self.modal_error = Some(err_modal);
                self.modal =
                    ModalState::ChangeKeyPassword { fingerprint, display_name, focus_field: 0 };
                self.set_status(StatusKind::Error, format!("❌ {}", e));
            }
        }
    }

    fn apply_verify_keypair_outcome(
        &mut self,
        res: Result<KeyVerifyReport, CryptError>,
        retry_title: String,
    ) {
        match res {
            Ok(report) => {
                self.pending_verify_fp = None;
                let warn_count = report.permission_warnings.len();
                if warn_count == 0 {
                    let msg = match self.lang {
                        UiLang::En => format!(
                            "✅ Backup self-check passed ({}…, 0700/0600 strict, zero plaintext written)",
                            &report.fingerprint[..12]
                        ),
                        UiLang::Zh => format!(
                            "✅ 备份完好性与口令演练通过 ({}…，权限 0700/0600 合规，零落盘)",
                            &report.fingerprint[..12]
                        ),
                    };
                    self.set_status(StatusKind::Success, msg);
                } else {
                    let msg = match self.lang {
                        UiLang::En => format!(
                            "⚠️ Keys unlocked & verified ({}…), but {} permission warning(s) found",
                            &report.fingerprint[..12],
                            warn_count
                        ),
                        UiLang::Zh => format!(
                            "⚠️ 双私钥口令演练通过 ({}…)，但发现 {} 项目录/文件权限偏宽告警",
                            &report.fingerprint[..12],
                            warn_count
                        ),
                    };
                    self.set_status(StatusKind::Warning, msg);
                }
                self.modal = ModalState::KeyVerifyResult { report };
            }
            Err(CryptError::PrivateKeyUnlockFailed(msg)) => {
                self.clear_secret_buffers();
                let modal_err = match self.lang {
                    UiLang::En => format!("❌ {} — try again or Esc", msg),
                    UiLang::Zh => format!("❌ {} — 请重输口令或按 Esc 取消", msg),
                };
                self.modal_error = Some(modal_err);
                self.modal = ModalState::PasswordPrompt {
                    title: retry_title,
                    action: PasswordAction::VerifyKeypair,
                };
                self.set_status(StatusKind::Error, format!("❌ {}", msg));
            }
            Err(CryptError::Cancelled(_)) => {
                self.pending_verify_fp = None;
                self.set_cancelled_status();
            }
            Err(e) => {
                self.pending_verify_fp = None;
                self.modal = ModalState::None;
                let prefix = self.lang.pick("❌ Key verification failed", "❌ 密钥自检失败");
                self.set_status(StatusKind::Error, format!("{}: {}", prefix, e));
            }
        }
    }
}
