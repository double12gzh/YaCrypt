//! TUI 核心状态机与事件分发模块

mod browser;
mod decrypt;
mod encrypt;
mod keyring;
mod modals;
mod text_edit;
mod types;
mod worker;

#[cfg(test)]
mod tests;

pub(crate) use text_edit::split_text_at_cursor;
pub use types::{
    ActiveTab, ArchiveSummaryInfo, CompanionInstrStatus, FileBrowserEntry, FileBrowserTarget,
    ModalState, PasswordAction, StatusKind, SummaryKind,
};
#[cfg(test)]
pub(crate) use worker::worker_test_progress;
pub use worker::{ActiveJobView, BackgroundJobKind};

use crate::tui::i18n::UiLang;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    path::{Path, PathBuf},
};
use text_edit::insert_chars_at_cursor;
use types::{new_secret_buffer, plain_char, push_secret_char, reset_secret_buffer};
use yacrypt_core::{
    archive::{ArchivePlan, ArchiveStats},
    keystore::KeyringEntry,
    utils::{is_terminal_unsafe_char, FileTypeHint},
    workflow::{resolve_signer_fingerprint_in_dir, verify_signer_pubkey_file, InspectedFile},
};
use zeroize::{Zeroize, Zeroizing};

// TuiApp 是 4 个标签页的顶层视图模型，其公共 bool 开关直接受 tests/security_invariants.rs 红线契约断言保护
struct DirPreflightCache {
    path: String,
    skip_special: bool,
    result: Result<ArchiveStats, String>,
}

#[allow(clippy::struct_excessive_bools)]
pub struct TuiApp {
    pub keystore_dir: PathBuf,
    pub lang: UiLang,
    pub active_tab: ActiveTab,
    pub should_quit: bool,
    pub quit_confirm_pending: bool,

    // Keyring tab state
    pub keyring: Vec<KeyringEntry>,
    pub keyring_bech32: BTreeMap<String, (Option<String>, Option<String>)>,
    pub selected_key_idx: usize,
    pub keyring_detail_scroll: u16,

    // Encrypt tab state
    pub enc_focus: usize,
    pub enc_editing: bool,
    pub enc_input_path: String,
    pub enc_output_path: String,
    /// 0: `<Generate New Keypair>`, 1: `<Symmetric Password Only (.enc)>`,
    /// 2..2+recipient_keys.len(): `recipient_keys[choice - 2]`,
    /// 2+recipient_keys.len(): `<External X25519 Public Key (.asc file)>`
    pub enc_key_choice: usize,
    pub enc_external_pub_path: String,
    pub enc_sign_file: bool,
    /// 自有签名私钥索引（对应 `own_signing_keys()[enc_sign_key_idx]`，与接收方公钥解耦）
    pub enc_sign_key_idx: usize,
    pub enc_no_instructions: bool,
    pub enc_force: bool,
    pub enc_skip_special: bool,
    enc_dir_preflight_cache: RefCell<Option<DirPreflightCache>>,

    // Decrypt tab state
    pub dec_focus: usize,
    pub dec_editing: bool,
    pub dec_input_path: String,
    pub dec_output_path: String,
    /// 自有解密私钥索引（对应 `own_decrypt_keys()[dec_key_idx]`，仅过滤含 `x25519_enc_path` 的条目）
    pub dec_key_idx: usize,
    /// 0: `<Self: Decryption Key Owner>`, `1..=verifiable_signer_keys().len()`: 含 `public_<FP>.asc` 的本地密钥环条目作为显式预期发送方
    pub dec_signer_choice: usize,
    pub dec_signer_arg: String,
    pub dec_require_sig: bool,
    pub dec_force: bool,
    pub dec_extract_archive: bool,
    pub dec_inspected: Option<Result<InspectedFile, String>>,
    pub dec_inspect_is_not_found: bool,
    pub dec_inspect_is_dir: bool,
    pub dec_last_verified_fp: Option<String>,
    pub last_decrypted_file_hint: Option<FileTypeHint>,
    pub last_archive_summary: Option<ArchiveSummaryInfo>,

    // Password tab state
    pub pw_length: usize,
    pub pw_reveal: bool,
    pub pw_plain_copy_mode: bool,
    pub generated_password: Option<Zeroizing<String>>,

    // Modal & sensitive buffers (all secret buffers wrapped in Zeroizing)
    pub modal: ModalState,
    pub modal_error: Option<String>,
    pub busy_message: Option<String>,
    pub password_buf: Zeroizing<String>,
    pub confirm_buf: Zeroizing<String>,
    pub old_password_buf: Zeroizing<String>,
    pub one_time_backup_pass: Option<Zeroizing<String>>,
    pub backup_modal_encrypted_file: Option<PathBuf>,
    pub pending_post_backup_summary: Option<ModalState>,
    pub pending_encrypt_output: Option<PathBuf>,
    pub label_input_buf: String,
    pub modal_password_reveal: bool,
    pub text_cursor_from_end: usize,
    pub browser_filter: String,
    pub browser_filter_editing: bool,
    pub browser_filter_cursor_from_end: usize,
    pub last_browser_dir: Option<PathBuf>,

    // Footer status message
    pub status_kind: StatusKind,
    pub status_msg: String,

    pub(super) drain_events_requested: bool,
    pub(super) pending_browser_return_modal: Option<ModalState>,
    pub(super) pending_verify_fp: Option<String>,
    pub(crate) async_worker_enabled: bool,
    pub(crate) quit_after_job: bool,
    pub(crate) active_job: Option<worker::ActiveBackgroundJob>,
    pub viewport_size: (u16, u16),
}

impl Drop for TuiApp {
    fn drop(&mut self) {
        self.wait_for_active_job_cancel();
        self.clear_secret_buffers();
        self.clear_generated_password();
    }
}

impl TuiApp {
    /// 用于确定性测试与默认英文入口的构造器
    #[allow(dead_code)]
    pub fn new(keystore_dir: PathBuf) -> Self {
        Self::new_with_lang(keystore_dir, UiLang::En)
    }

    pub fn new_with_lang(keystore_dir: PathBuf, lang: UiLang) -> Self {
        let mut app = Self {
            keystore_dir,
            lang,
            active_tab: ActiveTab::Keyring,
            should_quit: false,
            quit_confirm_pending: false,
            keyring: Vec::new(),
            keyring_bech32: BTreeMap::new(),
            selected_key_idx: 0,
            keyring_detail_scroll: 0,
            enc_focus: 0,
            enc_editing: false,
            enc_input_path: String::new(),
            enc_output_path: String::new(),
            enc_key_choice: 0,
            enc_external_pub_path: String::new(),
            enc_sign_file: true,
            enc_sign_key_idx: 0,
            enc_no_instructions: true,
            enc_force: false,
            enc_skip_special: false,
            enc_dir_preflight_cache: RefCell::new(None),
            dec_focus: 0,
            dec_editing: false,
            dec_input_path: String::new(),
            dec_output_path: String::new(),
            dec_key_idx: 0,
            dec_signer_choice: 0,
            dec_signer_arg: String::new(),
            dec_require_sig: true,
            dec_force: false,
            dec_extract_archive: false,
            dec_inspected: None,
            dec_inspect_is_not_found: false,
            dec_inspect_is_dir: false,
            dec_last_verified_fp: None,
            last_decrypted_file_hint: None,
            last_archive_summary: None,
            pw_length: 32,
            pw_reveal: false,
            pw_plain_copy_mode: false,
            generated_password: None,
            modal: ModalState::None,
            modal_error: None,
            busy_message: None,
            password_buf: new_secret_buffer(),
            confirm_buf: new_secret_buffer(),
            old_password_buf: new_secret_buffer(),
            one_time_backup_pass: None,
            backup_modal_encrypted_file: None,
            pending_post_backup_summary: None,
            pending_encrypt_output: None,
            label_input_buf: String::new(),
            modal_password_reveal: false,
            text_cursor_from_end: 0,
            browser_filter: String::new(),
            browser_filter_editing: false,
            browser_filter_cursor_from_end: 0,
            last_browser_dir: None,
            status_kind: StatusKind::Info,
            status_msg: lang
                .pick(
                    "Welcome to YaCrypt TUI Workbench — Tab/1-4: Switch | ?: File Guide | Shift+L: 中文 | q: Quit",
                    "欢迎使用 YaCrypt 终端安全工作台 — Tab/1-4: 切换标签 | ?: 文件与保密说明 | Shift+L: EN | q: 退出",
                )
                .into(),
            drain_events_requested: false,
            pending_browser_return_modal: None,
            pending_verify_fp: None,
            async_worker_enabled: false,
            quit_after_job: false,
            active_job: None,
            viewport_size: (80, 24),
        };
        app.refresh_keyring();
        // 默认优先选中本地已有的完整自有密钥对，避免在已有密钥时误触发反复新建密钥对
        if let Some(own_fp) = app
            .keyring
            .iter()
            .find(|k| k.x25519_enc_path.is_some() && k.x25519_pub_path.is_some())
            .map(|k| k.fingerprint.clone())
        {
            let _ = app.select_key_for_encryption(&own_fp);
        }
        app
    }

    /// 显式擦除所有口令缓冲与临时敏感数据（保留预分配容量以防后续输入动态扩容）
    pub fn clear_secret_buffers(&mut self) {
        reset_secret_buffer(&mut self.password_buf);
        reset_secret_buffer(&mut self.confirm_buf);
        reset_secret_buffer(&mut self.old_password_buf);
        if let Some(ref mut p) = self.one_time_backup_pass {
            p.zeroize();
        }
        self.one_time_backup_pass = None;
        self.backup_modal_encrypted_file = None;
        self.pending_post_backup_summary = None;
        self.modal_password_reveal = false;
    }

    pub(super) fn reset_browser_filter(&mut self) {
        self.browser_filter.clear();
        self.browser_filter_editing = false;
        self.browser_filter_cursor_from_end = 0;
    }

    /// 计算当前 `FileBrowser` 过滤后的条目索引集合（过滤串为空时原样返回全量索引）
    pub fn browser_visible_indices(&self, entries: &[FileBrowserEntry]) -> Vec<usize> {
        let needle = self.browser_filter.trim().to_lowercase();
        if needle.is_empty() {
            return (0..entries.len()).collect();
        }
        entries
            .iter()
            .enumerate()
            .filter(|(_, e)| !e.is_parent && e.name.to_lowercase().contains(&needle))
            .map(|(idx, _)| idx)
            .collect()
    }

    /// 判断 `[2] Encrypt` 当前输入路径是否指向待归档目录（或指向目录的符号链接）
    pub fn is_encrypt_input_dir(&self) -> bool {
        let trimmed = self.enc_input_path.trim();
        !trimmed.is_empty() && ArchivePlan::is_archive_inputs(&[Path::new(trimmed)])
    }

    /// 刷新 `[2] Encrypt` 目录归档预检缓存（仅在非编辑态触发，避免输入路径前缀时意外扫描大目录）
    pub fn refresh_encrypt_preflight(&mut self) {
        let trimmed = self.enc_input_path.trim();
        if trimmed.is_empty() || !ArchivePlan::is_archive_inputs(&[Path::new(trimmed)]) {
            *self.enc_dir_preflight_cache.borrow_mut() = None;
            if self.enc_focus == 8 {
                self.enc_focus = 6;
            }
            return;
        }
        let res = ArchivePlan::prepare(&[Path::new(trimmed)], self.enc_skip_special)
            .map(|p| p.stats().clone())
            .map_err(|e| e.to_string());
        *self.enc_dir_preflight_cache.borrow_mut() = Some(DirPreflightCache {
            path: trimmed.to_string(),
            skip_special: self.enc_skip_special,
            result: res,
        });
    }

    /// 读取或按需缓存 `[2] Encrypt` 目录归档预检结果（保证 `render()` 对同一 `(path, skip_special)` 至多扫描一次，绝不每帧递归扫盘）
    pub fn cached_encrypt_dir_preflight(&self) -> Option<Result<ArchiveStats, String>> {
        let trimmed = self.enc_input_path.trim();
        if trimmed.is_empty() || !ArchivePlan::is_archive_inputs(&[Path::new(trimmed)]) {
            return None;
        }
        let mut cache = self.enc_dir_preflight_cache.borrow_mut();
        if let Some(ref cached) = *cache {
            if cached.path == trimmed && cached.skip_special == self.enc_skip_special {
                return Some(cached.result.clone());
            }
        }
        let res = ArchivePlan::prepare(&[Path::new(trimmed)], self.enc_skip_special)
            .map(|p| p.stats().clone())
            .map_err(|e| e.to_string());
        *cache = Some(DirPreflightCache {
            path: trimmed.to_string(),
            skip_special: self.enc_skip_special,
            result: res.clone(),
        });
        Some(res)
    }

    /// 判断 `[2] Encrypt` 指定字段索引在当前模式下是否为 N/A：
    /// - 纯口令对称模式跳过字段 4/5/6（索引 3/4/5）；
    /// - 字段 8（索引 8，`Skip special files`）仅在输入为目录时激活，普通文件模式跳过并灰显。
    pub fn is_encrypt_field_na(&self, idx: usize) -> bool {
        if self.enc_key_choice == 1 && matches!(idx, 3..=5) {
            return true;
        }
        idx == 8 && !self.is_encrypt_input_dir()
    }

    /// 判断 `[3] Decrypt` 当前透视结果是否为纯口令对称数据文件 (`SGPGv3 type=file`)
    pub fn is_decrypt_symmetric_file(&self) -> bool {
        matches!(
            self.dec_inspected,
            Some(Ok(InspectedFile::Sgpg(ref s))) if s.blob_type.as_deref() == Some("file")
        )
    }

    /// 判断 `[3] Decrypt` 指定字段索引在当前透视结果下是否为 N/A（对称 `.enc` 跳过字段 3/4/5，即索引 2/3/4；
    /// 若用户显式设置了期望签名方则保留索引 3 可达以便重置）
    pub fn is_decrypt_field_na(&self, idx: usize) -> bool {
        if !self.is_decrypt_symmetric_file() {
            return false;
        }
        let has_explicit_signer =
            self.dec_signer_choice > 0 || !self.dec_signer_arg.trim().is_empty();
        match idx {
            2 | 4 => true,
            3 => !has_explicit_signer,
            _ => false,
        }
    }

    /// 将指定指纹密钥设置为 `[2] Encrypt` 的当前接收方公钥（若同时具备自有签名私钥则一并选中）
    pub fn select_key_for_encryption(&mut self, fp: &str) -> bool {
        let Some(rec_pos) =
            self.recipient_keyring_entries().iter().position(|k| k.fingerprint == fp)
        else {
            return false;
        };
        self.enc_key_choice = 2 + rec_pos;
        if let Some(sign_pos) = self.own_signing_keys().iter().position(|k| k.fingerprint == fp) {
            self.enc_sign_key_idx = sign_pos;
        }
        true
    }

    /// 将指定指纹的自有密钥设置为 `[3] Decrypt` 的当前解密私钥
    pub fn select_key_for_decryption(&mut self, fp: &str) -> bool {
        let Some(dec_pos) = self.own_decrypt_keys().iter().position(|k| k.fingerprint == fp) else {
            return false;
        };
        self.dec_key_idx = dec_pos;
        true
    }

    /// 将指定指纹的可验签密钥（对端或自有 `public_<FP>.asc`）设置为 `[3] Decrypt` 的 `Expected Signer`
    pub fn select_key_for_expected_signer(&mut self, fp: &str) -> bool {
        let Some(sig_pos) = self.verifiable_signer_keys().iter().position(|k| k.fingerprint == fp)
        else {
            return false;
        };
        self.dec_signer_arg.clear();
        self.dec_signer_choice = sig_pos + 1;
        true
    }

    /// 同步终端当前视口尺寸，并在 `HelpGuide` 或 `[1] Keyring` 详情面板滚动时立即按新视口折行上限收口偏移
    pub fn set_viewport_size(&mut self, width: u16, height: u16) {
        self.viewport_size = (width, height);
        self.clamp_help_guide_scroll();
        self.clamp_keyring_detail_scroll();
    }

    pub(crate) fn help_guide_max_scroll(&self) -> u16 {
        crate::tui::ui::help_guide_max_scroll(
            self.lang,
            &self.keystore_dir,
            self.viewport_size.0,
            self.viewport_size.1,
        )
    }

    pub(crate) fn keyring_detail_max_scroll(&self) -> u16 {
        crate::tui::ui::keyring_detail_max_scroll(self, self.viewport_size.0, self.viewport_size.1)
    }

    pub(super) fn clamp_keyring_detail_scroll(&mut self) {
        let max_scroll = self.keyring_detail_max_scroll();
        if self.keyring_detail_scroll > max_scroll {
            self.keyring_detail_scroll = max_scroll;
        }
    }

    pub(super) fn clamp_help_guide_scroll(&mut self) {
        if let ModalState::HelpGuide { scroll } = self.modal {
            let max_scroll = self.help_guide_max_scroll();
            if scroll > max_scroll {
                self.modal = ModalState::HelpGuide { scroll: max_scroll };
            }
        }
    }

    pub fn toggle_lang(&mut self) {
        self.lang = self.lang.toggle();
        self.lang.persist_if_keystore_exists(&self.keystore_dir);
        self.clamp_help_guide_scroll();
        self.clamp_keyring_detail_scroll();
        let msg = match self.lang {
            UiLang::Zh => "界面语言已切换为简体中文（按 Shift+L 或 F2 可切回英文）",
            UiLang::En => "Switched UI language to English (press Shift+L or F2 to switch to 中文)",
        };
        self.set_status(StatusKind::Info, msg);
    }

    pub(super) fn companion_status(
        written: bool,
        skipped: bool,
        path: PathBuf,
        error: Option<String>,
    ) -> CompanionInstrStatus {
        if skipped {
            CompanionInstrStatus::Skipped
        } else if written {
            CompanionInstrStatus::Written(path)
        } else {
            CompanionInstrStatus::NotWritten { path, reason: error }
        }
    }

    pub fn clear_generated_password(&mut self) {
        if let Some(ref mut pw) = self.generated_password {
            pw.zeroize();
        }
        self.generated_password = None;
        self.pw_reveal = false;
        self.pw_plain_copy_mode = false;
    }

    fn paste_into_secret_buf(buf: &mut Zeroizing<String>, chars: impl Iterator<Item = char>) {
        for c in chars {
            push_secret_char(buf, c);
        }
    }

    fn paste_into_modal(&mut self, filtered: impl Iterator<Item = char>) {
        match &mut self.modal {
            ModalState::PasswordPrompt { .. } => {
                Self::paste_into_secret_buf(&mut self.password_buf, filtered);
                self.modal_error = None;
            }
            ModalState::SymmetricPassword { focus_field } => match *focus_field {
                0 => {
                    Self::paste_into_secret_buf(&mut self.password_buf, filtered);
                    self.modal_error = None;
                }
                1 => {
                    Self::paste_into_secret_buf(&mut self.confirm_buf, filtered);
                    self.modal_error = None;
                }
                _ => {}
            },
            ModalState::NewKeypair { auto_generate, focus_field, .. } => match *focus_field {
                1 if !*auto_generate => {
                    Self::paste_into_secret_buf(&mut self.password_buf, filtered);
                    self.modal_error = None;
                }
                2 if !*auto_generate => {
                    Self::paste_into_secret_buf(&mut self.confirm_buf, filtered);
                    self.modal_error = None;
                }
                3 => {
                    insert_chars_at_cursor(
                        &mut self.label_input_buf,
                        &mut self.text_cursor_from_end,
                        filtered,
                    );
                    self.modal_error = None;
                }
                _ => {}
            },
            ModalState::ExportKeyBundle { output_path, focus_field, .. } => match *focus_field {
                0 => {
                    insert_chars_at_cursor(output_path, &mut self.text_cursor_from_end, filtered);
                    self.modal_error = None;
                }
                1 => {
                    Self::paste_into_secret_buf(&mut self.password_buf, filtered);
                    self.modal_error = None;
                }
                _ => {}
            },
            ModalState::ImportKeyBundle { bundle_path, label, focus_field, .. } => {
                match *focus_field {
                    0 => {
                        insert_chars_at_cursor(
                            bundle_path,
                            &mut self.text_cursor_from_end,
                            filtered,
                        );
                        self.modal_error = None;
                    }
                    1 => {
                        insert_chars_at_cursor(label, &mut self.text_cursor_from_end, filtered);
                        self.modal_error = None;
                    }
                    _ => {}
                }
            }
            ModalState::ChangeKeyPassword { focus_field, .. } => match *focus_field {
                0 => {
                    Self::paste_into_secret_buf(&mut self.old_password_buf, filtered);
                    self.modal_error = None;
                }
                1 => {
                    Self::paste_into_secret_buf(&mut self.password_buf, filtered);
                    self.modal_error = None;
                }
                2 => {
                    Self::paste_into_secret_buf(&mut self.confirm_buf, filtered);
                    self.modal_error = None;
                }
                _ => {}
            },
            ModalState::SetKeyLabel { .. } => {
                insert_chars_at_cursor(
                    &mut self.label_input_buf,
                    &mut self.text_cursor_from_end,
                    filtered,
                );
                self.modal_error = None;
            }
            ModalState::FileBrowser { selected_idx, .. } if self.browser_filter_editing => {
                insert_chars_at_cursor(
                    &mut self.browser_filter,
                    &mut self.browser_filter_cursor_from_end,
                    filtered,
                );
                *selected_idx = 0;
            }
            _ => {}
        }
    }

    /// 处理 Bracketed Paste 终端粘贴事件：自动剥离 CR/LF 等控制字符、BiDi 欺骗符与零宽字符，避免粘贴换行提前误提交半截口令或触发视觉欺骗。
    /// 全路径直接流式迭代字符并写入预分配 `Zeroizing<String>` 或目标字段，严禁在堆上分配未清零的临时明文副本。
    pub fn handle_paste_event(&mut self, pasted: &str) {
        if self.active_job.is_some() {
            return;
        }
        let mut filtered = pasted.chars().filter(|c| !is_terminal_unsafe_char(*c)).peekable();
        if filtered.peek().is_none() {
            return;
        }

        if self.modal != ModalState::None {
            self.paste_into_modal(filtered);
            return;
        }

        match self.active_tab {
            ActiveTab::Encrypt => {
                if !self.enc_editing {
                    self.text_cursor_from_end = 0;
                }
                match self.enc_focus {
                    0 => {
                        insert_chars_at_cursor(
                            &mut self.enc_input_path,
                            &mut self.text_cursor_from_end,
                            filtered,
                        );
                        if !self.enc_editing {
                            self.refresh_encrypt_preflight();
                        }
                    }
                    1 => insert_chars_at_cursor(
                        &mut self.enc_output_path,
                        &mut self.text_cursor_from_end,
                        filtered,
                    ),
                    3 => {
                        self.enc_key_choice = self.external_recipient_choice_idx();
                        insert_chars_at_cursor(
                            &mut self.enc_external_pub_path,
                            &mut self.text_cursor_from_end,
                            filtered,
                        );
                    }
                    _ => {}
                }
            }
            ActiveTab::Decrypt => {
                if !self.dec_editing {
                    self.text_cursor_from_end = 0;
                }
                match self.dec_focus {
                    0 => {
                        insert_chars_at_cursor(
                            &mut self.dec_input_path,
                            &mut self.text_cursor_from_end,
                            filtered,
                        );
                        self.update_decrypt_inspection();
                    }
                    1 => insert_chars_at_cursor(
                        &mut self.dec_output_path,
                        &mut self.text_cursor_from_end,
                        filtered,
                    ),
                    3 => {
                        self.dec_signer_choice = 0;
                        insert_chars_at_cursor(
                            &mut self.dec_signer_arg,
                            &mut self.text_cursor_from_end,
                            filtered,
                        );
                    }
                    _ => {}
                }
            }
            ActiveTab::Keyring | ActiveTab::Password => {}
        }
    }

    pub fn take_drain_events_flag(&mut self) -> bool {
        std::mem::take(&mut self.drain_events_requested)
    }

    pub fn set_status(&mut self, kind: StatusKind, msg: impl Into<String>) {
        self.status_kind = kind;
        self.status_msg = msg.into();
    }

    /// 返回本地密钥环中所有包含 `x25519_pub_path` 的接收方公钥条目（含自有密钥与导入的对端公钥）
    pub fn recipient_keyring_entries(&self) -> Vec<&KeyringEntry> {
        self.keyring.iter().filter(|k| k.x25519_pub_path.is_some()).collect()
    }

    /// 返回本地密钥环中所有包含 `ed25519_enc_path` 的自有签名私钥条目
    pub fn own_signing_keys(&self) -> Vec<&KeyringEntry> {
        self.keyring.iter().filter(|k| k.ed25519_enc_path.is_some()).collect()
    }

    /// 返回本地密钥环中所有包含 `x25519_enc_path` 的自有解密私钥条目
    pub fn own_decrypt_keys(&self) -> Vec<&KeyringEntry> {
        self.keyring.iter().filter(|k| k.x25519_enc_path.is_some()).collect()
    }

    /// 返回本地密钥环中所有包含 `ed25519_pub_path`（`public_<FP>.asc`）的可验签签名方条目
    pub fn verifiable_signer_keys(&self) -> Vec<&KeyringEntry> {
        self.keyring.iter().filter(|k| k.ed25519_pub_path.is_some()).collect()
    }

    /// 返回 `[2] Encrypt` 中外部 `.asc` 接收方公钥模式对应的 `enc_key_choice` 值
    pub fn external_recipient_choice_idx(&self) -> usize {
        self.recipient_keyring_entries().len() + 2
    }

    /// 返回 `[2] Encrypt` 当前生效的接收方模式总数（新生成 + 对称口令 + 密钥环公钥 + 外部 `.asc`）
    pub fn total_encrypt_recipient_modes(&self) -> usize {
        self.recipient_keyring_entries().len() + 3
    }

    /// 计算 `[3] Decrypt` 当前选定的预期签名者指纹（用于右侧 Inspector 预检对比，严禁自动信任密文头；
    /// 选中密钥环条目时强制读取并核验 `public_<FP>.asc` 存在性、弱公钥与指纹一致性）
    pub fn effective_expected_signer_fp(&self) -> Option<String> {
        let custom = self.dec_signer_arg.trim();
        if !custom.is_empty() {
            return resolve_signer_fingerprint_in_dir(custom, &self.keystore_dir).ok();
        }
        if self.dec_signer_choice > 0 {
            let entry = self.verifiable_signer_keys().get(self.dec_signer_choice - 1).copied()?;
            let ed_pub = entry.ed25519_pub_path.as_ref()?;
            return verify_signer_pubkey_file(ed_pub, Some(&entry.fingerprint), &self.keystore_dir)
                .ok();
        }
        self.own_decrypt_keys().get(self.dec_key_idx).map(|k| k.fingerprint.clone())
    }

    pub fn switch_tab(&mut self, next_tab: ActiveTab) {
        if self.active_tab == ActiveTab::Password && next_tab != ActiveTab::Password {
            self.clear_generated_password();
        }
        let was_enc_editing = self.enc_editing;
        self.enc_editing = false;
        self.dec_editing = false;
        self.text_cursor_from_end = 0;
        self.quit_confirm_pending = false;
        self.active_tab = next_tab;
        if was_enc_editing || next_tab == ActiveTab::Encrypt {
            self.refresh_encrypt_preflight();
        }
    }

    fn is_focused_on_unedited_text_field(&self) -> bool {
        match self.active_tab {
            ActiveTab::Encrypt => !self.enc_editing && matches!(self.enc_focus, 0 | 1 | 3),
            ActiveTab::Decrypt => !self.dec_editing && matches!(self.dec_focus, 0 | 1 | 3),
            ActiveTab::Keyring | ActiveTab::Password => false,
        }
    }

    #[allow(dead_code)]
    pub fn handle_key_event(&mut self, key: KeyEvent) {
        self.handle_key_event_with_hook(key, |_| {});
    }

    pub fn handle_key_event_with_hook<F>(&mut self, key: KeyEvent, mut pre_heavy_op: F)
    where
        F: FnMut(&Self),
    {
        if self.active_job.is_some() {
            if key.modifiers.contains(KeyModifiers::CONTROL)
                && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
            {
                self.quit_after_job = true;
                self.request_cancel_active_job();
            } else if key.code == KeyCode::Esc {
                self.request_cancel_active_job();
            } else if key.code == KeyCode::F(2) || plain_char(key) == Some('L') {
                self.toggle_lang();
            }
            return;
        }

        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
        {
            self.clear_secret_buffers();
            self.clear_generated_password();
            self.should_quit = true;
            return;
        }

        if self.modal != ModalState::None {
            self.quit_confirm_pending = false;
            self.handle_modal_key(key, &mut pre_heavy_op);
            return;
        }

        if self.active_tab == ActiveTab::Password && self.pw_plain_copy_mode {
            let ch = plain_char(key);
            if key.code == KeyCode::F(2) || ch == Some('L') {
                self.toggle_lang();
            } else if ch == Some('c') {
                self.clear_generated_password();
                let msg = self
                    .lang
                    .pick("Cleared password buffer from memory.", "已从内存中擦除当前生成的口令。");
                self.set_status(StatusKind::Info, msg);
            } else if matches!(key.code, KeyCode::Esc | KeyCode::Enter)
                || matches!(ch, Some('p') | Some('P') | Some('q'))
            {
                self.pw_plain_copy_mode = false;
            }
            return;
        }

        if self.active_tab == ActiveTab::Encrypt && self.enc_editing {
            self.quit_confirm_pending = false;
            self.handle_encrypt_edit_key(key);
            return;
        }
        if self.active_tab == ActiveTab::Decrypt && self.dec_editing {
            self.quit_confirm_pending = false;
            self.handle_decrypt_edit_key(key);
            return;
        }

        if key.code == KeyCode::F(2) || plain_char(key) == Some('L') {
            self.quit_confirm_pending = false;
            self.toggle_lang();
            return;
        }
        if key.code == KeyCode::F(1) || plain_char(key) == Some('?') {
            self.quit_confirm_pending = false;
            self.modal_error = None;
            self.modal = ModalState::HelpGuide { scroll: 0 };
            return;
        }

        if plain_char(key) != Some('q') {
            self.quit_confirm_pending = false;
        }

        match plain_char(key) {
            Some('q') => {
                if self.is_focused_on_unedited_text_field() && !self.quit_confirm_pending {
                    self.quit_confirm_pending = true;
                    let warn = self.lang.pick(
                        "Field is not in edit mode — press Enter to edit path, or press 'q' again (or Ctrl+C) to quit.",
                        "当前输入框未处于编辑态 — 按 Enter 编辑路径，或再按一次 'q'（或 Ctrl+C）退出。",
                    );
                    self.set_status(StatusKind::Warning, warn);
                    return;
                }
                self.clear_secret_buffers();
                self.clear_generated_password();
                self.should_quit = true;
                return;
            }
            Some('1') => {
                self.switch_tab(ActiveTab::Keyring);
                return;
            }
            Some('2') => {
                self.switch_tab(ActiveTab::Encrypt);
                return;
            }
            Some('3') => {
                self.switch_tab(ActiveTab::Decrypt);
                return;
            }
            Some('4') => {
                self.switch_tab(ActiveTab::Password);
                return;
            }
            _ => {}
        }

        match key.code {
            KeyCode::Tab => {
                self.switch_tab(self.active_tab.next());
                return;
            }
            KeyCode::BackTab => {
                self.switch_tab(self.active_tab.prev());
                return;
            }
            _ => {}
        }

        match self.active_tab {
            ActiveTab::Keyring => self.handle_keyring_key(key),
            ActiveTab::Encrypt => self.handle_encrypt_key(key, &mut pre_heavy_op),
            ActiveTab::Decrypt => self.handle_decrypt_key(key),
            ActiveTab::Password => self.handle_password_key(key),
        }
    }

    pub(super) fn run_with_busy_overlay<F, R, T>(
        &mut self,
        msg: &str,
        pre_heavy_op: &mut F,
        task: T,
    ) -> R
    where
        F: FnMut(&Self),
        T: FnOnce(&mut Self) -> R,
    {
        self.busy_message = Some(msg.to_string());
        pre_heavy_op(self);
        let res = task(self);
        self.busy_message = None;
        self.drain_events_requested = true;
        res
    }
}
