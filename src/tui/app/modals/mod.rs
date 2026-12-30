//! TUI 模态弹窗按键分发、口令校验与子模块路由

mod browser_modal;
mod crypto_actions;
mod keyring_modals;

use super::{
    text_edit::{apply_text_edit_key, TextEditResult},
    types::{
        is_backspace_key, is_clear_line_key, is_toggle_reveal_key, plain_char, pop_secret_char,
        push_secret_char, reset_secret_buffer,
    },
    ActiveTab, ModalState, PasswordAction, StatusKind, SummaryKind, TuiApp,
};
use crate::tui::i18n::UiLang;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use yacrypt_core::constants::{MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH};
use zeroize::Zeroizing;

impl TuiApp {
    pub(super) fn handle_modal_key<F>(&mut self, key: KeyEvent, pre_heavy_op: &mut F)
    where
        F: FnMut(&Self),
    {
        // GeneratedPasswordDisplay 拥有专属的防误触关闭保护，不能被单次 Esc 直接擦除！
        if matches!(self.modal, ModalState::GeneratedPasswordDisplay { .. }) {
            if let ModalState::GeneratedPasswordDisplay {
                fingerprint,
                confirmed_saved,
                plain_copy_mode,
            } = std::mem::replace(&mut self.modal, ModalState::None)
            {
                self.handle_generated_password_modal(
                    key,
                    fingerprint,
                    confirmed_saved,
                    plain_copy_mode,
                );
            }
            return;
        }

        if matches!(self.modal, ModalState::OperationSummary { .. }) {
            self.handle_operation_summary_modal(key);
            return;
        }

        if matches!(self.modal, ModalState::PublicKeyCopyView { .. }) {
            if key.code == KeyCode::F(2) || plain_char(key) == Some('L') {
                self.toggle_lang();
                return;
            }
            if matches!(key.code, KeyCode::Esc | KeyCode::Enter)
                || matches!(plain_char(key), Some('y') | Some('Y') | Some('q'))
            {
                self.modal_error = None;
                self.modal = ModalState::None;
            }
            return;
        }

        if matches!(self.modal, ModalState::KeyVerifyResult { .. }) {
            if key.code == KeyCode::F(2) || plain_char(key) == Some('L') {
                self.toggle_lang();
                return;
            }
            if matches!(key.code, KeyCode::Esc | KeyCode::Enter)
                || matches!(plain_char(key), Some(' ') | Some('q'))
            {
                self.modal_error = None;
                self.modal = ModalState::None;
            }
            return;
        }

        if let ModalState::HelpGuide { scroll } = self.modal {
            self.handle_help_guide_modal(key, scroll);
            return;
        }

        if key.code == KeyCode::Esc {
            if matches!(self.modal, ModalState::FileBrowser { .. }) {
                if self.browser_filter_editing || !self.browser_filter.is_empty() {
                    if let ModalState::FileBrowser {
                        target,
                        current_dir,
                        entries,
                        selected_idx,
                        show_hidden,
                    } = std::mem::replace(&mut self.modal, ModalState::None)
                    {
                        self.handle_file_browser_modal(
                            key,
                            target,
                            current_dir,
                            entries,
                            selected_idx,
                            show_hidden,
                        );
                    }
                    return;
                }
                self.reset_browser_filter();
                if let Some(return_modal) = self.pending_browser_return_modal.take() {
                    self.modal_error = None;
                    self.text_cursor_from_end = 0;
                    self.modal = return_modal;
                    return;
                }
            }
            self.clear_secret_buffers();
            self.reset_browser_filter();
            self.text_cursor_from_end = 0;
            self.pending_encrypt_output = None;
            self.pending_browser_return_modal = None;
            self.pending_verify_fp = None;
            self.label_input_buf.clear();
            self.modal_error = None;
            self.modal = ModalState::None;
            let msg = self.lang.pick(
                "Cancelled modal dialog (buffers zeroized).",
                "已取消弹窗操作（临时口令缓冲已清零）。",
            );
            self.set_status(StatusKind::Info, msg);
            return;
        }

        // 以 O(1) move 取出当前弹窗状态（避免每次按键深拷贝 FileBrowser 的条目列表与路径字符串）
        match std::mem::replace(&mut self.modal, ModalState::None) {
            ModalState::None
            | ModalState::GeneratedPasswordDisplay { .. }
            | ModalState::OperationSummary { .. }
            | ModalState::PublicKeyCopyView { .. }
            | ModalState::KeyVerifyResult { .. }
            | ModalState::HelpGuide { .. } => {}
            ModalState::PasswordPrompt { title, action } => {
                self.handle_password_prompt_modal(key, title, action, pre_heavy_op);
            }
            ModalState::SymmetricPassword { focus_field } => {
                self.handle_symmetric_password_modal(key, focus_field, pre_heavy_op);
            }
            ModalState::NewKeypair { for_encrypt, auto_generate, focus_field } => {
                self.handle_new_keypair_modal(
                    key,
                    for_encrypt,
                    auto_generate,
                    focus_field,
                    pre_heavy_op,
                );
            }
            ModalState::ChangeKeyPassword { fingerprint, display_name, focus_field } => {
                self.handle_change_key_password_modal(
                    key,
                    fingerprint,
                    display_name,
                    focus_field,
                    pre_heavy_op,
                );
            }
            ModalState::SetKeyLabel { fingerprint, display_name } => {
                self.handle_set_key_label_modal(key, fingerprint, display_name);
            }
            ModalState::ExportKeyBundle {
                fingerprint,
                display_name,
                output_path,
                force,
                focus_field,
            } => {
                self.handle_export_key_bundle_modal(
                    key,
                    fingerprint,
                    display_name,
                    output_path,
                    force,
                    focus_field,
                    pre_heavy_op,
                );
            }
            ModalState::ImportKeyBundle { bundle_path, label, force, focus_field } => {
                self.handle_import_key_bundle_modal(key, bundle_path, label, force, focus_field);
            }
            ModalState::FileBrowser { target, current_dir, entries, selected_idx, show_hidden } => {
                self.handle_file_browser_modal(
                    key,
                    target,
                    current_dir,
                    entries,
                    selected_idx,
                    show_hidden,
                );
            }
        }
    }

    fn handle_generated_password_modal(
        &mut self,
        key: KeyEvent,
        fingerprint: String,
        mut confirmed_saved: bool,
        mut plain_copy_mode: bool,
    ) {
        let ch = plain_char(key);
        if key.code == KeyCode::F(2) || ch == Some('L') {
            self.modal = ModalState::GeneratedPasswordDisplay {
                fingerprint,
                confirmed_saved,
                plain_copy_mode,
            };
            self.toggle_lang();
            return;
        }
        if matches!(ch, Some('p') | Some('P')) {
            plain_copy_mode = !plain_copy_mode;
            self.modal_error = None;
            self.modal = ModalState::GeneratedPasswordDisplay {
                fingerprint,
                confirmed_saved,
                plain_copy_mode,
            };
            return;
        }
        if matches!(ch, Some(' ') | Some('y') | Some('Y')) {
            confirmed_saved = !confirmed_saved;
            self.modal_error = None;
            self.modal = ModalState::GeneratedPasswordDisplay {
                fingerprint,
                confirmed_saved,
                plain_copy_mode,
            };
            return;
        }
        if key.code == KeyCode::Esc && plain_copy_mode {
            self.modal = ModalState::GeneratedPasswordDisplay {
                fingerprint,
                confirmed_saved,
                plain_copy_mode: false,
            };
            return;
        }
        if matches!(key.code, KeyCode::Enter | KeyCode::Esc) {
            let is_symmetric = fingerprint.is_empty();
            if confirmed_saved {
                let pending_summary = self.pending_post_backup_summary.take();
                self.clear_secret_buffers();
                self.modal_error = None;
                if let Some(summary) = pending_summary {
                    let out_desc = match &summary {
                        ModalState::OperationSummary { output_path, .. } => {
                            output_path.display().to_string()
                        }
                        _ => String::new(),
                    };
                    self.modal = summary;
                    let msg = match (is_symmetric, self.lang) {
                        (true, UiLang::En) => format!(
                            "Encryption password zeroized; showing encryption summary ({}).",
                            out_desc
                        ),
                        (true, UiLang::Zh) => {
                            format!("加密口令缓冲已清零；正在展示加密结果摘要（{}）。", out_desc)
                        }
                        (false, UiLang::En) => format!(
                            "Backup password zeroized; showing encryption summary ({}).",
                            out_desc
                        ),
                        (false, UiLang::Zh) => {
                            format!("备份口令缓冲已清零；正在展示加密结果摘要（{}）。", out_desc)
                        }
                    };
                    self.set_status(StatusKind::Success, msg);
                } else {
                    self.modal = ModalState::None;
                    let msg = if is_symmetric {
                        self.lang.pick(
                            "Closed one-time encryption password dialog (memory buffer zeroized).",
                            "已关闭一次性加密口令弹窗（内存口令缓冲已立即清零）。",
                        )
                    } else {
                        self.lang.pick(
                            "Closed one-time backup password dialog (memory buffer zeroized).",
                            "已关闭一次性备份口令弹窗（内存口令缓冲已立即清零）。",
                        )
                    };
                    self.set_status(StatusKind::Info, msg);
                }
                return;
            } else {
                let warn = if is_symmetric {
                    self.lang.pick(
                        "Please press [Space] to confirm you have saved this encryption password before closing.",
                        "关闭前请先按 [Space] 勾选确认您已妥善保存此加密口令。",
                    )
                } else {
                    self.lang.pick(
                        "Please press [Space] to confirm you have saved this backup password before closing.",
                        "关闭前请先按 [Space] 勾选确认您已妥善保存此备份口令。",
                    )
                };
                self.modal_error = Some(warn.into());
                self.set_status(StatusKind::Warning, warn);
            }
        }
        self.modal =
            ModalState::GeneratedPasswordDisplay { fingerprint, confirmed_saved, plain_copy_mode };
    }

    fn handle_operation_summary_modal(&mut self, key: KeyEvent) {
        let ch = plain_char(key);
        if key.code == KeyCode::F(2) || ch == Some('L') {
            self.toggle_lang();
            return;
        }
        if key.code == KeyCode::F(1) || ch == Some('?') {
            self.modal_error = None;
            self.modal = ModalState::HelpGuide { scroll: 0 };
            return;
        }
        if matches!(ch, Some('d') | Some('D')) {
            let prefill_path = match &self.modal {
                ModalState::OperationSummary {
                    kind:
                        SummaryKind::EncryptNewKeypair
                        | SummaryKind::EncryptExistingSigned
                        | SummaryKind::EncryptExistingUnsigned
                        | SummaryKind::EncryptSymmetric,
                    output_path,
                    ..
                } => Some(output_path.clone()),
                _ => None,
            };
            if let Some(enc_out) = prefill_path {
                // 仅预填密文路径并触发免密头透视，绝不预填口令、绝不改动解密私钥或信任锚设置，并重置解包开关保持显式勾选
                self.modal_error = None;
                self.modal = ModalState::None;
                self.last_decrypted_file_hint = None;
                self.last_archive_summary = None;
                self.dec_extract_archive = false;
                self.dec_input_path = enc_out.to_string_lossy().to_string();
                self.dec_output_path.clear();
                self.update_decrypt_inspection();
                self.switch_tab(ActiveTab::Decrypt);
                self.dec_focus = 0;
                let msg = match self.lang {
                    UiLang::En => format!(
                        "Pre-filled {} into [3] Decrypt (password & trust anchor untouched).",
                        enc_out.display()
                    ),
                    UiLang::Zh => format!(
                        "已将 {} 预填至 [3] 解密与验签（不预填口令，不改动信任锚）。",
                        enc_out.display()
                    ),
                };
                self.set_status(StatusKind::Info, msg);
                return;
            }
        }
        if matches!(key.code, KeyCode::Enter | KeyCode::Esc) || matches!(ch, Some(' ') | Some('q'))
        {
            self.modal_error = None;
            self.last_decrypted_file_hint = None;
            self.last_archive_summary = None;
            self.modal = ModalState::None;
        }
    }

    fn handle_help_guide_modal(&mut self, key: KeyEvent, scroll: u16) {
        if key.code == KeyCode::F(2) || plain_char(key) == Some('L') {
            self.toggle_lang();
            return;
        }
        let max_scroll = self.help_guide_max_scroll();
        let mut scroll = scroll.min(max_scroll);
        let ch = plain_char(key);
        if key.code == KeyCode::Up || ch == Some('k') {
            scroll = scroll.saturating_sub(1);
            self.modal = ModalState::HelpGuide { scroll };
            return;
        }
        if key.code == KeyCode::Down || ch == Some('j') {
            scroll = scroll.saturating_add(1).min(max_scroll);
            self.modal = ModalState::HelpGuide { scroll };
            return;
        }
        if key.code == KeyCode::PageUp {
            scroll = scroll.saturating_sub(8);
            self.modal = ModalState::HelpGuide { scroll };
            return;
        }
        if key.code == KeyCode::PageDown {
            scroll = scroll.saturating_add(8).min(max_scroll);
            self.modal = ModalState::HelpGuide { scroll };
            return;
        }
        if key.code == KeyCode::Home || ch == Some('g') {
            self.modal = ModalState::HelpGuide { scroll: 0 };
            return;
        }
        if key.code == KeyCode::End || ch == Some('G') {
            self.modal = ModalState::HelpGuide { scroll: max_scroll };
            return;
        }
        if matches!(key.code, KeyCode::Esc | KeyCode::Enter | KeyCode::F(1))
            || matches!(ch, Some('?') | Some('q'))
        {
            self.modal_error = None;
            self.modal = ModalState::None;
        }
    }

    fn handle_password_prompt_modal<F>(
        &mut self,
        key: KeyEvent,
        title: String,
        action: PasswordAction,
        pre_heavy_op: &mut F,
    ) where
        F: FnMut(&Self),
    {
        if is_clear_line_key(key) {
            reset_secret_buffer(&mut self.password_buf);
            self.modal_error = None;
        } else if is_backspace_key(key) {
            pop_secret_char(&mut self.password_buf);
            self.modal_error = None;
        } else if key.code == KeyCode::Enter {
            let pass_copy = self.password_buf.clone();
            self.clear_secret_buffers();
            self.modal_error = None;
            self.execute_password_action(title, action, &pass_copy, pre_heavy_op);
            return;
        } else if let Some(c) = plain_char(key) {
            push_secret_char(&mut self.password_buf, c);
            self.modal_error = None;
        }
        self.modal = ModalState::PasswordPrompt { title, action };
    }

    fn handle_symmetric_password_modal<F>(
        &mut self,
        key: KeyEvent,
        mut focus_field: usize,
        pre_heavy_op: &mut F,
    ) where
        F: FnMut(&Self),
    {
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && !key
                .modifiers
                .intersects(KeyModifiers::ALT | KeyModifiers::SUPER | KeyModifiers::META)
            && matches!(key.code, KeyCode::Char('g') | KeyCode::Char('G'))
        {
            self.submit_symmetric_encrypt_auto_password(pre_heavy_op);
            return;
        }
        if is_toggle_reveal_key(key) {
            self.modal_password_reveal = !self.modal_password_reveal;
            self.modal = ModalState::SymmetricPassword { focus_field };
            return;
        }
        if matches!(key.code, KeyCode::Up | KeyCode::BackTab) {
            focus_field = (focus_field + 3) % 4;
        } else if matches!(key.code, KeyCode::Down | KeyCode::Tab) {
            focus_field = (focus_field + 1) % 4;
        } else if is_clear_line_key(key) {
            if focus_field == 0 {
                reset_secret_buffer(&mut self.password_buf);
            } else if focus_field == 1 {
                reset_secret_buffer(&mut self.confirm_buf);
            }
            self.modal_error = None;
        } else if is_backspace_key(key) {
            if focus_field == 0 {
                pop_secret_char(&mut self.password_buf);
            } else if focus_field == 1 {
                pop_secret_char(&mut self.confirm_buf);
            }
            self.modal_error = None;
        } else if key.code == KeyCode::Enter {
            match focus_field {
                0 => focus_field = 1,
                1 | 2 => {
                    self.submit_symmetric_encrypt(pre_heavy_op);
                    return;
                }
                3 => {
                    self.submit_symmetric_encrypt_auto_password(pre_heavy_op);
                    return;
                }
                _ => {}
            }
        } else if let Some(c) = plain_char(key) {
            if focus_field == 0 {
                push_secret_char(&mut self.password_buf, c);
                self.modal_error = None;
            } else if focus_field == 1 {
                push_secret_char(&mut self.confirm_buf, c);
                self.modal_error = None;
            }
        }
        self.modal = ModalState::SymmetricPassword { focus_field };
    }

    fn step_new_keypair_focus(auto_generate: bool, focus_field: usize, forward: bool) -> usize {
        if auto_generate {
            match (focus_field, forward) {
                (0, true) => 3,
                (3, true) => 4,
                (4, true) => 0,
                (0, false) => 4,
                (4, false) => 3,
                _ => 0,
            }
        } else if forward {
            (focus_field + 1) % 5
        } else {
            (focus_field + 4) % 5
        }
    }

    fn toggle_new_keypair_auto_generate(&mut self, auto_generate: &mut bool) {
        *auto_generate = !*auto_generate;
        if *auto_generate {
            reset_secret_buffer(&mut self.password_buf);
            reset_secret_buffer(&mut self.confirm_buf);
            self.modal_password_reveal = false;
        }
        self.modal_error = None;
    }

    fn active_new_keypair_secret_buf(
        &mut self,
        auto_generate: bool,
        focus_field: usize,
    ) -> Option<&mut zeroize::Zeroizing<String>> {
        if auto_generate {
            return None;
        }
        match focus_field {
            1 => Some(&mut self.password_buf),
            2 => Some(&mut self.confirm_buf),
            _ => None,
        }
    }

    fn edit_new_keypair_field(
        &mut self,
        key: KeyEvent,
        auto_generate: bool,
        focus_field: usize,
    ) -> bool {
        if focus_field == 3 {
            let res =
                apply_text_edit_key(&mut self.label_input_buf, &mut self.text_cursor_from_end, key);
            if res == TextEditResult::Modified {
                self.modal_error = None;
            }
            return res != TextEditResult::Ignored;
        }
        if is_clear_line_key(key) {
            if let Some(buf) = self.active_new_keypair_secret_buf(auto_generate, focus_field) {
                reset_secret_buffer(buf);
            }
            self.modal_error = None;
            return true;
        }
        if is_backspace_key(key) {
            if let Some(buf) = self.active_new_keypair_secret_buf(auto_generate, focus_field) {
                pop_secret_char(buf);
            }
            self.modal_error = None;
            return true;
        }
        if let Some(c) = plain_char(key) {
            if let Some(buf) = self.active_new_keypair_secret_buf(auto_generate, focus_field) {
                push_secret_char(buf, c);
                self.modal_error = None;
                return true;
            }
        }
        false
    }

    fn handle_new_keypair_modal<F>(
        &mut self,
        key: KeyEvent,
        for_encrypt: bool,
        mut auto_generate: bool,
        mut focus_field: usize,
        pre_heavy_op: &mut F,
    ) where
        F: FnMut(&Self),
    {
        if is_toggle_reveal_key(key) && !auto_generate {
            self.modal_password_reveal = !self.modal_password_reveal;
            self.modal = ModalState::NewKeypair { for_encrypt, auto_generate, focus_field };
            return;
        }
        if matches!(key.code, KeyCode::Up | KeyCode::BackTab) {
            focus_field = Self::step_new_keypair_focus(auto_generate, focus_field, false);
            self.text_cursor_from_end = 0;
        } else if matches!(key.code, KeyCode::Down | KeyCode::Tab) {
            focus_field = Self::step_new_keypair_focus(auto_generate, focus_field, true);
            self.text_cursor_from_end = 0;
        } else if plain_char(key) == Some(' ') && focus_field == 0 {
            self.toggle_new_keypair_auto_generate(&mut auto_generate);
        } else if key.code == KeyCode::Enter {
            match focus_field {
                0 => self.toggle_new_keypair_auto_generate(&mut auto_generate),
                1 if !auto_generate => focus_field = 2,
                2 if !auto_generate => {
                    focus_field = 3;
                    self.text_cursor_from_end = 0;
                }
                3 => {
                    focus_field = 4;
                    self.text_cursor_from_end = 0;
                }
                4 => {
                    self.submit_new_keypair(for_encrypt, auto_generate, pre_heavy_op);
                    return;
                }
                _ => {}
            }
        } else {
            self.edit_new_keypair_field(key, auto_generate, focus_field);
        }
        self.modal = ModalState::NewKeypair { for_encrypt, auto_generate, focus_field };
    }

    pub(super) fn validate_confirmed_buffers(&mut self) -> Result<Zeroizing<String>, String> {
        if self.password_buf.chars().count() < MIN_PASSWORD_LENGTH {
            let err = match self.lang {
                UiLang::En => {
                    format!("Password too short; must be >= {} chars", MIN_PASSWORD_LENGTH)
                }
                UiLang::Zh => {
                    format!("口令长度过短，至少需要 {} 个字符", MIN_PASSWORD_LENGTH)
                }
            };
            return Err(err);
        }
        if self.password_buf.len() > MAX_PASSWORD_LENGTH {
            let err = match self.lang {
                UiLang::En => {
                    format!("Password too long; must be <= {} bytes", MAX_PASSWORD_LENGTH)
                }
                UiLang::Zh => {
                    format!("口令长度超出上限（最多 {} 字节）", MAX_PASSWORD_LENGTH)
                }
            };
            return Err(err);
        }
        if *self.password_buf != *self.confirm_buf {
            let err = self.lang.pick(
                "Passwords mismatched! Buffers wiped — please re-enter.",
                "两次输入的口令不一致！已清空重输缓冲，请重新输入。",
            );
            return Err(err.into());
        }
        Ok(self.password_buf.clone())
    }
}
