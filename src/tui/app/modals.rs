use super::{
    types::{
        is_backspace_key, is_clear_line_key, plain_char, pop_secret_char, push_secret_char,
        reset_secret_buffer,
    },
    CompanionInstrStatus, FileBrowserEntry, FileBrowserTarget, ModalState, PasswordAction,
    StatusKind, SummaryKind, TuiApp,
};
use crate::tui::i18n::UiLang;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::path::PathBuf;
use yacrypt_core::{
    constants::{MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH},
    error::CryptError,
    file_ops::{
        decrypt_file_symmetric, encrypt_file_symmetric, preflight_validate_recipient_pubkey,
    },
    keystore::{
        change_keypair_password, export_public_key_bundle, generate_and_store_keys_with_label,
        import_public_key_bundle, load_signing_key_with_password, scan_keystore, set_key_label,
        validate_key_label,
    },
    utils::{
        default_pubenc_output_path, preflight_check_output_path,
        preflight_check_output_path_against,
    },
    workflow::{
        decrypt_workflow_with_password_in_dir, encrypt_workflow_with_existing_key_in_dir,
        encrypt_workflow_with_new_keys_opts, verify_signer_pubkey_file,
    },
};
use zeroize::{Zeroize, Zeroizing};

impl TuiApp {
    pub(super) fn handle_modal_key<F>(&mut self, key: KeyEvent, pre_heavy_op: &mut F)
    where
        F: FnMut(&Self),
    {
        // GeneratedPasswordDisplay 拥有专属的防误触关闭保护，不能被单次 Esc 直接擦除！
        if let ModalState::GeneratedPasswordDisplay {
            fingerprint,
            confirmed_saved,
            plain_copy_mode,
        } = self.modal.clone()
        {
            self.handle_generated_password_modal(
                key,
                fingerprint,
                confirmed_saved,
                plain_copy_mode,
            );
            return;
        }

        if matches!(self.modal, ModalState::OperationSummary { .. }) {
            self.handle_operation_summary_modal(key);
            return;
        }

        if let ModalState::HelpGuide { scroll } = self.modal {
            self.handle_help_guide_modal(key, scroll);
            return;
        }

        if key.code == KeyCode::Esc {
            if matches!(self.modal, ModalState::FileBrowser { .. }) {
                if let Some(return_modal) = self.pending_browser_return_modal.take() {
                    self.modal_error = None;
                    self.browser_for_recipient_key = false;
                    self.modal = return_modal;
                    return;
                }
            }
            self.clear_secret_buffers();
            self.pending_encrypt_output = None;
            self.pending_browser_return_modal = None;
            self.label_input_buf.clear();
            self.modal_error = None;
            self.browser_for_recipient_key = false;
            self.modal = ModalState::None;
            let msg = self.lang.pick(
                "Cancelled modal dialog (buffers zeroized).",
                "已取消弹窗操作（临时口令缓冲已清零）。",
            );
            self.set_status(StatusKind::Info, msg);
            return;
        }

        match self.modal.clone() {
            ModalState::None
            | ModalState::GeneratedPasswordDisplay { .. }
            | ModalState::OperationSummary { .. }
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
            ModalState::SetKeyLabel { fingerprint, .. } => {
                self.handle_set_key_label_modal(key, fingerprint);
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
                    let msg = match self.lang {
                        UiLang::En => format!(
                            "Backup password zeroized; showing encryption summary ({}).",
                            out_desc
                        ),
                        UiLang::Zh => {
                            format!("备份口令缓冲已清零；正在展示加密结果摘要（{}）。", out_desc)
                        }
                    };
                    self.set_status(StatusKind::Success, msg);
                } else {
                    self.modal = ModalState::None;
                    let msg = self.lang.pick(
                        "Closed one-time backup password dialog (memory buffer zeroized).",
                        "已关闭一次性备份口令弹窗（内存口令缓冲已立即清零）。",
                    );
                    self.set_status(StatusKind::Info, msg);
                }
            } else {
                let warn = self.lang.pick(
                    "Please press [Space] to confirm you have saved this backup password before closing.",
                    "关闭前请先按 [Space] 勾选确认您已妥善保存此备份口令。",
                );
                self.modal_error = Some(warn.into());
                self.set_status(StatusKind::Warning, warn);
            }
        }
    }

    fn handle_operation_summary_modal(&mut self, key: KeyEvent) {
        if key.code == KeyCode::F(2) || plain_char(key) == Some('L') {
            self.toggle_lang();
            return;
        }
        if key.code == KeyCode::F(1) || plain_char(key) == Some('?') {
            self.modal_error = None;
            self.modal = ModalState::HelpGuide { scroll: 0 };
            return;
        }
        if matches!(key.code, KeyCode::Enter | KeyCode::Esc)
            || matches!(plain_char(key), Some(' ') | Some('q'))
        {
            self.modal_error = None;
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
        } else if let Some(c) = plain_char(key) {
            push_secret_char(&mut self.password_buf, c);
            self.modal_error = None;
        }
    }

    fn handle_symmetric_password_modal<F>(
        &mut self,
        key: KeyEvent,
        mut focus_field: usize,
        pre_heavy_op: &mut F,
    ) where
        F: FnMut(&Self),
    {
        if matches!(key.code, KeyCode::Up | KeyCode::BackTab) {
            focus_field = (focus_field + 2) % 3;
            self.modal = ModalState::SymmetricPassword { focus_field };
        } else if matches!(key.code, KeyCode::Down | KeyCode::Tab) {
            focus_field = (focus_field + 1) % 3;
            self.modal = ModalState::SymmetricPassword { focus_field };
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
            if focus_field == 0 {
                self.modal = ModalState::SymmetricPassword { focus_field: 1 };
            } else {
                self.submit_symmetric_encrypt(pre_heavy_op);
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
        if is_clear_line_key(key) {
            if focus_field == 3 {
                self.label_input_buf.clear();
            } else if let Some(buf) = self.active_new_keypair_secret_buf(auto_generate, focus_field)
            {
                reset_secret_buffer(buf);
            }
            self.modal_error = None;
            return true;
        }
        if is_backspace_key(key) {
            if focus_field == 3 {
                self.label_input_buf.pop();
            } else if let Some(buf) = self.active_new_keypair_secret_buf(auto_generate, focus_field)
            {
                pop_secret_char(buf);
            }
            self.modal_error = None;
            return true;
        }
        if let Some(c) = plain_char(key) {
            if focus_field == 3 {
                self.label_input_buf.push(c);
                self.modal_error = None;
                return true;
            }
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
        if matches!(key.code, KeyCode::Up | KeyCode::BackTab) {
            focus_field = Self::step_new_keypair_focus(auto_generate, focus_field, false);
            self.modal = ModalState::NewKeypair { for_encrypt, auto_generate, focus_field };
        } else if matches!(key.code, KeyCode::Down | KeyCode::Tab) {
            focus_field = Self::step_new_keypair_focus(auto_generate, focus_field, true);
            self.modal = ModalState::NewKeypair { for_encrypt, auto_generate, focus_field };
        } else if plain_char(key) == Some(' ') && focus_field == 0 {
            self.toggle_new_keypair_auto_generate(&mut auto_generate);
            self.modal = ModalState::NewKeypair { for_encrypt, auto_generate, focus_field };
        } else if key.code == KeyCode::Enter {
            match focus_field {
                0 => {
                    self.toggle_new_keypair_auto_generate(&mut auto_generate);
                    self.modal = ModalState::NewKeypair { for_encrypt, auto_generate, focus_field };
                }
                1 if !auto_generate => {
                    self.modal =
                        ModalState::NewKeypair { for_encrypt, auto_generate, focus_field: 2 };
                }
                2 if !auto_generate => {
                    self.modal =
                        ModalState::NewKeypair { for_encrypt, auto_generate, focus_field: 3 };
                }
                3 => {
                    self.modal =
                        ModalState::NewKeypair { for_encrypt, auto_generate, focus_field: 4 };
                }
                4 => self.submit_new_keypair(for_encrypt, auto_generate, pre_heavy_op),
                _ => {}
            }
        } else {
            self.edit_new_keypair_field(key, auto_generate, focus_field);
        }
    }

    fn handle_change_key_password_modal<F>(
        &mut self,
        key: KeyEvent,
        fingerprint: String,
        display_name: String,
        mut focus_field: usize,
        pre_heavy_op: &mut F,
    ) where
        F: FnMut(&Self),
    {
        if matches!(key.code, KeyCode::Up | KeyCode::BackTab) {
            focus_field = (focus_field + 3) % 4;
            self.modal = ModalState::ChangeKeyPassword { fingerprint, display_name, focus_field };
        } else if matches!(key.code, KeyCode::Down | KeyCode::Tab) {
            focus_field = (focus_field + 1) % 4;
            self.modal = ModalState::ChangeKeyPassword { fingerprint, display_name, focus_field };
        } else if is_clear_line_key(key) {
            match focus_field {
                0 => reset_secret_buffer(&mut self.old_password_buf),
                1 => reset_secret_buffer(&mut self.password_buf),
                2 => reset_secret_buffer(&mut self.confirm_buf),
                _ => {}
            }
            self.modal_error = None;
        } else if is_backspace_key(key) {
            match focus_field {
                0 => pop_secret_char(&mut self.old_password_buf),
                1 => pop_secret_char(&mut self.password_buf),
                2 => pop_secret_char(&mut self.confirm_buf),
                _ => {}
            }
            self.modal_error = None;
        } else if key.code == KeyCode::Enter {
            if focus_field < 2 {
                self.modal = ModalState::ChangeKeyPassword {
                    fingerprint,
                    display_name,
                    focus_field: focus_field + 1,
                };
            } else {
                self.submit_change_key_password(fingerprint, display_name, pre_heavy_op);
            }
        } else if let Some(c) = plain_char(key) {
            match focus_field {
                0 => push_secret_char(&mut self.old_password_buf, c),
                1 => push_secret_char(&mut self.password_buf, c),
                2 => push_secret_char(&mut self.confirm_buf, c),
                _ => {}
            }
            self.modal_error = None;
        }
    }

    fn handle_set_key_label_modal(&mut self, key: KeyEvent, fingerprint: String) {
        if is_clear_line_key(key) {
            self.label_input_buf.clear();
            self.modal_error = None;
        } else if is_backspace_key(key) {
            self.label_input_buf.pop();
            self.modal_error = None;
        } else if key.code == KeyCode::Enter {
            let desired = if self.label_input_buf.trim().is_empty() {
                None
            } else {
                Some(self.label_input_buf.trim().to_string())
            };
            match set_key_label(&self.keystore_dir, &fingerprint, desired.as_deref()) {
                Ok(()) => {
                    self.label_input_buf.clear();
                    self.modal_error = None;
                    self.modal = ModalState::None;
                    self.refresh_keyring();
                    match desired {
                        Some(lbl) => {
                            let msg = match self.lang {
                                UiLang::En => {
                                    format!("✅ Assigned local label [{}] (0600 local-only)", lbl)
                                }
                                UiLang::Zh => {
                                    format!("✅ 已设置本机别名 [{}]（0600 仅本机保存）", lbl)
                                }
                            };
                            self.set_status(StatusKind::Success, msg);
                        }
                        None => self.set_status(
                            StatusKind::Info,
                            self.lang.pick(
                                "Cleared local label from keypair.",
                                "已清除该密钥对的本机别名。",
                            ),
                        ),
                    }
                }
                Err(e) => {
                    self.modal_error = Some(format!("❌ {}", e));
                    self.set_status(StatusKind::Error, format!("{}", e));
                }
            }
        } else if let Some(c) = plain_char(key) {
            self.label_input_buf.push(c);
            self.modal_error = None;
        }
    }

    fn is_open_browser_ctrl_o(key: KeyEvent) -> bool {
        key.modifiers.contains(KeyModifiers::CONTROL)
            && !key
                .modifiers
                .intersects(KeyModifiers::ALT | KeyModifiers::SUPER | KeyModifiers::META)
            && matches!(key.code, KeyCode::Char('o') | KeyCode::Char('O'))
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_export_key_bundle_modal<F>(
        &mut self,
        key: KeyEvent,
        fingerprint: String,
        display_name: String,
        mut output_path: String,
        mut force: bool,
        mut focus_field: usize,
        pre_heavy_op: &mut F,
    ) where
        F: FnMut(&Self),
    {
        if Self::is_open_browser_ctrl_o(key) && focus_field == 0 {
            self.pending_browser_return_modal = Some(ModalState::ExportKeyBundle {
                fingerprint,
                display_name,
                output_path,
                force,
                focus_field: 0,
            });
            self.open_file_browser(FileBrowserTarget::KeyExportOutput);
            return;
        }
        if matches!(key.code, KeyCode::Up | KeyCode::BackTab) {
            focus_field = (focus_field + 3) % 4;
        } else if matches!(key.code, KeyCode::Down | KeyCode::Tab) {
            focus_field = (focus_field + 1) % 4;
        } else if plain_char(key) == Some(' ') && focus_field == 2 {
            force = !force;
            self.modal_error = None;
        } else if is_clear_line_key(key) {
            if focus_field == 0 {
                output_path.clear();
            } else if focus_field == 1 {
                reset_secret_buffer(&mut self.password_buf);
            }
            self.modal_error = None;
        } else if is_backspace_key(key) {
            if focus_field == 0 {
                output_path.pop();
            } else if focus_field == 1 {
                pop_secret_char(&mut self.password_buf);
            }
            self.modal_error = None;
        } else if key.code == KeyCode::Enter {
            match focus_field {
                0 => focus_field = 1,
                2 => {
                    force = !force;
                    self.modal_error = None;
                }
                1 | 3 => {
                    self.submit_export_key_bundle(
                        fingerprint,
                        display_name,
                        output_path,
                        force,
                        pre_heavy_op,
                    );
                    return;
                }
                _ => {}
            }
        } else if let Some(c) = plain_char(key) {
            if focus_field == 0 {
                output_path.push(c);
                self.modal_error = None;
            } else if focus_field == 1 {
                push_secret_char(&mut self.password_buf, c);
                self.modal_error = None;
            }
        }
        self.modal = ModalState::ExportKeyBundle {
            fingerprint,
            display_name,
            output_path,
            force,
            focus_field,
        };
    }

    fn submit_export_key_bundle<F>(
        &mut self,
        fingerprint: String,
        display_name: String,
        output_path: String,
        force: bool,
        pre_heavy_op: &mut F,
    ) where
        F: FnMut(&Self),
    {
        if self.password_buf.is_empty() {
            let warn = self.lang.pick(
                "Please enter the Ed25519 signing key backup password.",
                "请输入 Ed25519 签名私钥的备份口令。",
            );
            self.modal_error = Some(format!("❌ {}", warn));
            self.modal = ModalState::ExportKeyBundle {
                fingerprint,
                display_name,
                output_path,
                force,
                focus_field: 1,
            };
            self.set_status(StatusKind::Error, warn);
            return;
        }
        let pass = self.password_buf.clone();
        self.clear_secret_buffers();
        self.modal_error = None;
        self.modal = ModalState::None;

        let ks_dir = self.keystore_dir.clone();
        let trimmed_out = output_path.trim();
        let out_opt = (!trimmed_out.is_empty()).then(|| PathBuf::from(trimmed_out));
        let busy_msg = self.lang.pick(
            "⏳ Unlocking Ed25519 key (Argon2id 64 MiB) & exporting signed public key bundle...",
            "⏳ 正在解锁 Ed25519 私钥（Argon2id 64 MiB）并签发合并公钥包...",
        );
        let res = self.run_with_busy_overlay(busy_msg, pre_heavy_op, |_| {
            export_public_key_bundle(&ks_dir, &fingerprint, &pass, out_opt.as_deref(), force)
        });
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
            Err(e) => {
                let next_focus = match &e {
                    CryptError::Io(_) => 0,
                    _ => 1,
                };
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

    fn handle_import_key_bundle_modal(
        &mut self,
        key: KeyEvent,
        mut bundle_path: String,
        mut label: String,
        mut force: bool,
        mut focus_field: usize,
    ) {
        if Self::is_open_browser_ctrl_o(key) && focus_field == 0 {
            self.pending_browser_return_modal =
                Some(ModalState::ImportKeyBundle { bundle_path, label, force, focus_field: 0 });
            self.open_file_browser(FileBrowserTarget::KeyImportBundle);
            return;
        }
        if matches!(key.code, KeyCode::Up | KeyCode::BackTab) {
            focus_field = (focus_field + 3) % 4;
        } else if matches!(key.code, KeyCode::Down | KeyCode::Tab) {
            focus_field = (focus_field + 1) % 4;
        } else if plain_char(key) == Some(' ') && focus_field == 2 {
            force = !force;
            self.modal_error = None;
        } else if is_clear_line_key(key) {
            if focus_field == 0 {
                bundle_path.clear();
            } else if focus_field == 1 {
                label.clear();
            }
            self.modal_error = None;
        } else if is_backspace_key(key) {
            if focus_field == 0 {
                bundle_path.pop();
            } else if focus_field == 1 {
                label.pop();
            }
            self.modal_error = None;
        } else if key.code == KeyCode::Enter {
            match focus_field {
                0 => focus_field = 1,
                1 => focus_field = 3,
                2 => {
                    force = !force;
                    self.modal_error = None;
                }
                3 => {
                    self.submit_import_key_bundle(bundle_path, label, force);
                    return;
                }
                _ => {}
            }
        } else if let Some(c) = plain_char(key) {
            if focus_field == 0 {
                bundle_path.push(c);
                self.modal_error = None;
            } else if focus_field == 1 {
                label.push(c);
                self.modal_error = None;
            }
        }
        self.modal = ModalState::ImportKeyBundle { bundle_path, label, force, focus_field };
    }

    fn submit_import_key_bundle(&mut self, bundle_path: String, label: String, force: bool) {
        let trimmed_path = bundle_path.trim();
        if trimmed_path.is_empty() {
            let warn = self.lang.pick(
                "Please specify a public key bundle (.asc) file path (or press Ctrl+O to browse).",
                "请输入合并公钥包（.asc）路径，或按 Ctrl+O 打开文件浏览器选择。",
            );
            self.modal_error = Some(format!("❌ {}", warn));
            self.modal = ModalState::ImportKeyBundle { bundle_path, label, force, focus_field: 0 };
            self.set_status(StatusKind::Error, warn);
            return;
        }
        let trimmed_label = label.trim();
        let label_opt = (!trimmed_label.is_empty()).then_some(trimmed_label);
        match import_public_key_bundle(
            &self.keystore_dir,
            &PathBuf::from(trimmed_path),
            label_opt,
            force,
        ) {
            Ok(fp) => {
                self.modal_error = None;
                self.modal = ModalState::None;
                self.refresh_keyring();
                if let Some(pos) = self.keyring.iter().position(|k| k.fingerprint == fp) {
                    self.selected_key_idx = pos;
                }
                let msg = match (label_opt, self.lang) {
                    (Some(lbl), UiLang::En) => format!(
                        "✅ Verified & imported peer public key bundle [{}] ({})",
                        lbl,
                        &fp[..12]
                    ),
                    (Some(lbl), UiLang::Zh) => {
                        format!("✅ 已验签并导入对端公钥包 [{}] ({})", lbl, &fp[..12])
                    }
                    (None, UiLang::En) => {
                        format!("✅ Verified & imported peer public key bundle ({})", &fp[..12])
                    }
                    (None, UiLang::Zh) => {
                        format!("✅ 已验签并导入对端公钥包 ({})", &fp[..12])
                    }
                };
                self.set_status(StatusKind::Success, msg);
            }
            Err(e) => {
                let err_str = e.to_string();
                let next_focus = if err_str.contains("Key label") || err_str.contains("Label '") {
                    1
                } else if matches!(
                    &e,
                    CryptError::Io(ioe) if ioe.kind() == std::io::ErrorKind::AlreadyExists
                ) {
                    2
                } else {
                    0
                };
                self.modal_error = Some(format!("❌ {}", e));
                self.modal = ModalState::ImportKeyBundle {
                    bundle_path,
                    label,
                    force,
                    focus_field: next_focus,
                };
                let prefix = self.lang.pick("❌ Key import failed", "❌ 公钥包导入失败");
                self.set_status(StatusKind::Error, format!("{}: {}", prefix, e));
            }
        }
    }

    fn apply_file_browser_dir_prefix(&mut self, target: FileBrowserTarget, formatted: String) {
        self.modal_error = None;
        if target == FileBrowserTarget::KeyExportOutput {
            if let Some(ModalState::ExportKeyBundle { fingerprint, display_name, force, .. }) =
                self.pending_browser_return_modal.take()
            {
                self.modal = ModalState::ExportKeyBundle {
                    fingerprint,
                    display_name,
                    output_path: formatted.clone(),
                    force,
                    focus_field: 0,
                };
            } else {
                self.modal = ModalState::None;
            }
        } else {
            self.modal = ModalState::None;
            match target {
                FileBrowserTarget::EncryptOutput => self.enc_output_path = formatted.clone(),
                FileBrowserTarget::DecryptOutput => self.dec_output_path = formatted.clone(),
                _ => {}
            }
        }
        let msg = match self.lang {
            UiLang::En => {
                format!("Selected output directory prefix: {} (append filename)", formatted)
            }
            UiLang::Zh => {
                format!("已选择输出目录前缀: {}（请补充输出文件名）", formatted)
            }
        };
        self.set_status(StatusKind::Info, msg);
    }

    fn apply_file_browser_selected_file(
        &mut self,
        target: FileBrowserTarget,
        for_rec_key: bool,
        formatted: String,
    ) {
        self.browser_for_recipient_key = false;
        self.modal_error = None;
        self.modal = ModalState::None;
        if for_rec_key {
            self.enc_external_pub_path = formatted.clone();
            let msg = match self.lang {
                UiLang::En => format!("Selected external recipient public key: {}", formatted),
                UiLang::Zh => format!("已选择外部接收方公钥: {}", formatted),
            };
            self.set_status(StatusKind::Info, msg);
            return;
        }
        match target {
            FileBrowserTarget::EncryptInput => {
                self.enc_input_path = formatted.clone();
                let msg = match self.lang {
                    UiLang::En => format!("Selected input file: {}", formatted),
                    UiLang::Zh => format!("已选择待加密文件: {}", formatted),
                };
                self.set_status(StatusKind::Info, msg);
            }
            FileBrowserTarget::EncryptOutput => {
                self.enc_output_path = formatted.clone();
                let msg = match self.lang {
                    UiLang::En => format!("Selected output path: {}", formatted),
                    UiLang::Zh => format!("已选择输出路径: {}", formatted),
                };
                self.set_status(StatusKind::Info, msg);
            }
            FileBrowserTarget::DecryptInput => {
                self.dec_input_path = formatted.clone();
                self.update_decrypt_inspection();
                let msg = match self.lang {
                    UiLang::En => format!("Selected & inspected encrypted file: {}", formatted),
                    UiLang::Zh => format!("已选择并透视加密文件: {}", formatted),
                };
                self.set_status(StatusKind::Info, msg);
            }
            FileBrowserTarget::DecryptOutput => {
                self.dec_output_path = formatted.clone();
                let msg = match self.lang {
                    UiLang::En => format!("Selected output path: {}", formatted),
                    UiLang::Zh => format!("已选择输出路径: {}", formatted),
                };
                self.set_status(StatusKind::Info, msg);
            }
            FileBrowserTarget::KeyExportOutput => {
                if let Some(ModalState::ExportKeyBundle {
                    fingerprint, display_name, force, ..
                }) = self.pending_browser_return_modal.take()
                {
                    self.modal = ModalState::ExportKeyBundle {
                        fingerprint,
                        display_name,
                        output_path: formatted.clone(),
                        force,
                        focus_field: 1,
                    };
                }
                let msg = match self.lang {
                    UiLang::En => format!("Selected bundle output path: {}", formatted),
                    UiLang::Zh => format!("已选择公钥包输出路径: {}", formatted),
                };
                self.set_status(StatusKind::Info, msg);
            }
            FileBrowserTarget::KeyImportBundle => {
                if let Some(ModalState::ImportKeyBundle { label, force, .. }) =
                    self.pending_browser_return_modal.take()
                {
                    self.modal = ModalState::ImportKeyBundle {
                        bundle_path: formatted.clone(),
                        label,
                        force,
                        focus_field: 1,
                    };
                }
                let msg = match self.lang {
                    UiLang::En => format!("Selected peer bundle: {}", formatted),
                    UiLang::Zh => format!("已选择对端公钥包: {}", formatted),
                };
                self.set_status(StatusKind::Info, msg);
            }
        }
    }

    fn handle_file_browser_modal(
        &mut self,
        key: KeyEvent,
        target: FileBrowserTarget,
        current_dir: PathBuf,
        entries: Vec<FileBrowserEntry>,
        mut selected_idx: usize,
        mut show_hidden: bool,
    ) {
        let ch = plain_char(key);
        if key.code == KeyCode::Up || ch == Some('k') {
            selected_idx = selected_idx.saturating_sub(1);
            self.modal =
                ModalState::FileBrowser { target, current_dir, entries, selected_idx, show_hidden };
        } else if key.code == KeyCode::Down || ch == Some('j') {
            if selected_idx + 1 < entries.len() {
                selected_idx += 1;
            }
            self.modal =
                ModalState::FileBrowser { target, current_dir, entries, selected_idx, show_hidden };
        } else if ch == Some('.') {
            show_hidden = !show_hidden;
            self.open_file_browser_in_dir_preserving_aux(target, current_dir, show_hidden);
        } else if is_backspace_key(key) || key.code == KeyCode::Left || ch == Some('h') {
            if let Some(parent) = current_dir.parent() {
                let parent_buf = parent.to_path_buf();
                self.open_file_browser_in_dir_preserving_aux(target, parent_buf, show_hidden);
            }
        } else if ch == Some(' ')
            && !self.browser_for_recipient_key
            && matches!(
                target,
                FileBrowserTarget::EncryptOutput
                    | FileBrowserTarget::DecryptOutput
                    | FileBrowserTarget::KeyExportOutput
            )
        {
            let dir_path = entries
                .get(selected_idx)
                .filter(|e| e.is_dir && !e.is_parent)
                .map(|e| e.path.as_path())
                .unwrap_or(current_dir.as_path());
            let mut formatted = Self::format_selected_path(dir_path);
            if !formatted.ends_with('/') {
                formatted.push('/');
            }
            self.apply_file_browser_dir_prefix(target, formatted);
        } else if matches!(key.code, KeyCode::Enter | KeyCode::Right) || ch == Some('l') {
            let Some(chosen) = entries.get(selected_idx).cloned() else {
                return;
            };
            if chosen.is_dir {
                self.open_file_browser_in_dir_preserving_aux(target, chosen.path, show_hidden);
            } else if key.code == KeyCode::Enter {
                let is_output_target = !self.browser_for_recipient_key
                    && matches!(
                        target,
                        FileBrowserTarget::EncryptOutput
                            | FileBrowserTarget::DecryptOutput
                            | FileBrowserTarget::KeyExportOutput
                    );
                let is_symlink = chosen.is_symlink
                    || std::fs::symlink_metadata(&chosen.path)
                        .is_ok_and(|m| m.file_type().is_symlink());
                if is_output_target && is_symlink {
                    let msg = match self.lang {
                        UiLang::En => format!(
                            "❌ Refusing to select symlink as output path: {}",
                            chosen.path.display()
                        ),
                        UiLang::Zh => format!(
                            "❌ 拒绝选择符号链接作为输出目标（O_NOFOLLOW 保护）：{}",
                            chosen.path.display()
                        ),
                    };
                    self.modal_error = Some(msg.clone());
                    self.set_status(StatusKind::Error, msg);
                    self.modal = ModalState::FileBrowser {
                        target,
                        current_dir,
                        entries,
                        selected_idx,
                        show_hidden,
                    };
                    return;
                }
                let formatted = Self::format_selected_path(&chosen.path);
                let for_rec_key = self.browser_for_recipient_key;
                self.apply_file_browser_selected_file(target, for_rec_key, formatted);
            }
        }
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

    fn submit_symmetric_encrypt<F>(&mut self, pre_heavy_op: &mut F)
    where
        F: FnMut(&Self),
    {
        let pw = match self.validate_confirmed_buffers() {
            Ok(p) => p,
            Err(err_msg) => {
                self.clear_secret_buffers();
                self.modal = ModalState::SymmetricPassword { focus_field: 0 };
                self.modal_error = Some(format!("❌ {}", err_msg));
                self.set_status(StatusKind::Error, err_msg);
                return;
            }
        };

        self.clear_secret_buffers();
        self.modal_error = None;
        self.modal = ModalState::None;

        let input_path = PathBuf::from(self.enc_input_path.trim());
        let out_opt = self.pending_encrypt_output.take().or_else(|| {
            if self.enc_output_path.trim().is_empty() {
                None
            } else {
                Some(PathBuf::from(self.enc_output_path.trim()))
            }
        });
        let force = self.enc_force;

        let busy_msg = self.lang.pick(
            "⏳ Deriving Argon2id key (64 MiB) & encrypting file...",
            "⏳ 正在派生 Argon2id 密钥（64 MiB）并加密文件...",
        );
        let res = self.run_with_busy_overlay(busy_msg, pre_heavy_op, |_| {
            encrypt_file_symmetric(&input_path, &pw, out_opt.as_deref(), force)
        });

        match res {
            Ok(out_path) => {
                let status = match self.lang {
                    UiLang::En => {
                        format!("✅ Symmetrically encrypted (SGPGv2) -> {}", out_path.display())
                    }
                    UiLang::Zh => {
                        format!("✅ 纯口令对称加密完成 (SGPGv2) -> {}", out_path.display())
                    }
                };
                self.set_status(StatusKind::Success, status);
                self.modal = ModalState::OperationSummary {
                    kind: SummaryKind::EncryptSymmetric,
                    output_path: out_path,
                    key_fingerprint: None,
                    verified_signer_fp: None,
                    companion_instr: CompanionInstrStatus::None,
                };
            }
            Err(e) => {
                let prefix = self.lang.pick("❌ Symmetric encryption failed", "❌ 对称加密失败");
                self.set_status(StatusKind::Error, format!("{}: {}", prefix, e));
            }
        }
    }

    fn submit_new_keypair<F>(
        &mut self,
        for_encrypt: bool,
        auto_generate: bool,
        pre_heavy_op: &mut F,
    ) where
        F: FnMut(&Self),
    {
        self.backup_modal_encrypted_file = None;
        let trimmed_label = self.label_input_buf.trim().to_string();
        let label_opt = if trimmed_label.is_empty() {
            None
        } else {
            match validate_key_label(&trimmed_label) {
                Ok(clean) => {
                    let existing =
                        scan_keystore(&self.keystore_dir).unwrap_or_else(|_| self.keyring.clone());
                    if let Some(other) = existing.iter().find(|entry| {
                        entry.label.as_deref().is_some_and(|lbl| lbl.eq_ignore_ascii_case(&clean))
                    }) {
                        let dup_err = format!(
                            "Label '{}' is already assigned to key {}",
                            clean, other.fingerprint
                        );
                        self.modal =
                            ModalState::NewKeypair { for_encrypt, auto_generate, focus_field: 3 };
                        self.modal_error = Some(format!("❌ {}", dup_err));
                        self.set_status(StatusKind::Error, dup_err);
                        return;
                    }
                    Some(clean)
                }
                Err(e) => {
                    self.modal =
                        ModalState::NewKeypair { for_encrypt, auto_generate, focus_field: 3 };
                    self.modal_error = Some(format!("❌ {}", e));
                    self.set_status(StatusKind::Error, format!("{}", e));
                    return;
                }
            }
        };
        let user_pw: Option<Zeroizing<String>> = if auto_generate {
            None
        } else {
            match self.validate_confirmed_buffers() {
                Ok(pw) => Some(pw),
                Err(err_msg) => {
                    self.clear_secret_buffers();
                    self.modal =
                        ModalState::NewKeypair { for_encrypt, auto_generate, focus_field: 1 };
                    self.modal_error = Some(format!("❌ {}", err_msg));
                    self.set_status(StatusKind::Error, err_msg);
                    return;
                }
            }
        };

        self.clear_secret_buffers();
        self.label_input_buf.clear();
        self.modal_error = None;
        self.modal = ModalState::None;

        if for_encrypt {
            let ks_dir = self.keystore_dir.clone();
            let input_path = PathBuf::from(self.enc_input_path.trim());
            let out_opt = self.pending_encrypt_output.take().or_else(|| {
                if self.enc_output_path.trim().is_empty() {
                    None
                } else {
                    Some(PathBuf::from(self.enc_output_path.trim()))
                }
            });
            let write_instr = !self.enc_no_instructions;
            let force = self.enc_force;

            let busy_msg = self.lang.pick(
                "⏳ Generating Ed25519+X25519 keys (Argon2id 2×64 MiB) & encrypting file...",
                "⏳ 正在生成 Ed25519+X25519 密钥对（Argon2id 2×64 MiB）并加密文件...",
            );
            let res = self.run_with_busy_overlay(busy_msg, pre_heavy_op, |_| {
                encrypt_workflow_with_new_keys_opts(
                    &ks_dir,
                    &input_path,
                    user_pw.as_deref().map(|s| s.as_str()),
                    out_opt.as_deref(),
                    label_opt.as_deref(),
                    write_instr,
                    force,
                )
            });

            match res {
                Ok(outcome) => {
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
                Err(e) => {
                    let prefix =
                        self.lang.pick("❌ Encrypt workflow failed", "❌ 生成密钥并加密失败");
                    self.set_status(StatusKind::Error, format!("{}: {}", prefix, e));
                }
            }
        } else {
            let ks_dir = self.keystore_dir.clone();
            let busy_msg = self.lang.pick(
                "⏳ Generating Ed25519+X25519 keypair & encrypting backups (Argon2id 2×64 MiB)...",
                "⏳ 正在生成 Ed25519+X25519 密钥对并加密私钥备份（Argon2id 2×64 MiB）...",
            );
            let res = self.run_with_busy_overlay(busy_msg, pre_heavy_op, |_| {
                generate_and_store_keys_with_label(
                    &ks_dir,
                    user_pw.as_deref().map(|s| s.as_str()),
                    label_opt.as_deref(),
                )
            });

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
                Err(e) => {
                    let prefix = self.lang.pick("❌ Key generation failed", "❌ 密钥对生成失败");
                    self.set_status(StatusKind::Error, format!("{}: {}", prefix, e));
                }
            }
        }
    }

    fn submit_change_key_password<F>(
        &mut self,
        fingerprint: String,
        display_name: String,
        pre_heavy_op: &mut F,
    ) where
        F: FnMut(&Self),
    {
        if self.old_password_buf.is_empty() {
            self.modal_error = Some(
                self.lang
                    .pick("❌ Please enter the current backup password.", "❌ 请输入当前备份口令。")
                    .into(),
            );
            self.modal =
                ModalState::ChangeKeyPassword { fingerprint, display_name, focus_field: 0 };
            return;
        }
        let old_pw = self.old_password_buf.clone();
        let new_pw = match self.validate_confirmed_buffers() {
            Ok(p) => p,
            Err(err_msg) => {
                self.password_buf.zeroize();
                self.confirm_buf.zeroize();
                self.modal_error = Some(format!("❌ {}", err_msg));
                self.modal =
                    ModalState::ChangeKeyPassword { fingerprint, display_name, focus_field: 1 };
                self.set_status(StatusKind::Error, err_msg);
                return;
            }
        };

        self.clear_secret_buffers();
        self.modal_error = None;
        let ks_dir = self.keystore_dir.clone();
        let fp_ref = fingerprint.clone();
        let busy = self.lang.pick(
            "⏳ Unlocking & re-encrypting Ed25519+X25519 backups (Argon2id)...",
            "⏳ 正在解锁并重新加密 Ed25519+X25519 私钥备份 (Argon2id)...",
        );

        let res = self.run_with_busy_overlay(busy, pre_heavy_op, |_| {
            change_keypair_password(&ks_dir, &fp_ref, &old_pw, &new_pw)
        });

        match res {
            Ok(fp) => {
                self.modal = ModalState::None;
                let msg = match self.lang {
                    UiLang::En => format!("✅ Rotated backup password for keypair {}", &fp[..16]),
                    UiLang::Zh => format!("✅ 已轮换密钥 {} 的备份口令", &fp[..16]),
                };
                self.set_status(StatusKind::Success, msg);
            }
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

    fn execute_password_action<F>(
        &mut self,
        title: String,
        action: PasswordAction,
        password: &str,
        pre_heavy_op: &mut F,
    ) where
        F: FnMut(&Self),
    {
        match action {
            PasswordAction::DecryptSymmetricFile => {
                self.execute_decrypt_symmetric_file(title, action, password, pre_heavy_op);
            }
            PasswordAction::SignAndEncrypt => {
                self.execute_sign_and_encrypt(title, action, password, pre_heavy_op);
            }
            PasswordAction::DecryptFile => {
                self.execute_decrypt_pubenc_file(title, action, password, pre_heavy_op);
            }
        }
    }

    fn execute_decrypt_symmetric_file<F>(
        &mut self,
        title: String,
        action: PasswordAction,
        password: &str,
        pre_heavy_op: &mut F,
    ) where
        F: FnMut(&Self),
    {
        let input_path = PathBuf::from(self.dec_input_path.trim());
        let out_opt = if self.dec_output_path.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(self.dec_output_path.trim()))
        };
        let force = self.dec_force;
        let busy_msg = self.lang.pick(
            "⏳ Deriving Argon2id key (64 MiB) & decrypting file...",
            "⏳ 正在派生 Argon2id 密钥（64 MiB）并解密文件...",
        );
        let res = self.run_with_busy_overlay(busy_msg, pre_heavy_op, |_| {
            decrypt_file_symmetric(&input_path, password, out_opt.as_deref(), force)
        });
        match res {
            Ok(out_path) => {
                self.dec_last_verified_fp = None;
                let msg = match self.lang {
                    UiLang::En => {
                        format!("✅ Symmetric file decrypted -> {}", out_path.display())
                    }
                    UiLang::Zh => {
                        format!("✅ 对称文件解密成功 -> {}", out_path.display())
                    }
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
            Err(CryptError::Crypto(msg)) => {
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
                self.modal = ModalState::PasswordPrompt { title, action };
                let prefix = self.lang.pick("❌ Symmetric decryption failed", "❌ 对称解密失败");
                self.set_status(StatusKind::Error, format!("{}: {}", prefix, msg));
            }
            Err(e) => {
                self.modal = ModalState::None;
                let prefix = self.lang.pick("❌ Symmetric decryption failed", "❌ 对称解密失败");
                self.set_status(StatusKind::Error, format!("{}: {}", prefix, e));
            }
        }
    }

    fn execute_sign_and_encrypt<F>(
        &mut self,
        title: String,
        action: PasswordAction,
        password: &str,
        pre_heavy_op: &mut F,
    ) where
        F: FnMut(&Self),
    {
        let ext_idx = self.external_recipient_choice_idx();
        let rec_fp = if self.enc_key_choice >= 2 && self.enc_key_choice < ext_idx {
            self.recipient_keyring_entries()
                .get(self.enc_key_choice - 2)
                .map(|k| k.fingerprint.clone())
        } else {
            None
        };
        let x_pub = match self.resolve_selected_recipient_pubkey_path() {
            Ok(p) => p,
            Err(msg) => {
                self.modal = ModalState::None;
                self.set_status(StatusKind::Error, msg);
                return;
            }
        };
        if let Err(e) = preflight_validate_recipient_pubkey(&x_pub, Some(&self.keystore_dir)) {
            self.modal = ModalState::None;
            self.set_status(StatusKind::Error, format!("❌ {}", e));
            return;
        }
        let Some(ed_enc) = self
            .own_signing_keys()
            .get(self.enc_sign_key_idx)
            .and_then(|e| e.ed25519_enc_path.clone())
        else {
            self.modal = ModalState::None;
            let msg = self
                .lang
                .pick("Own signing key backup not found.", "未找到自有 Ed25519 签名私钥备份。");
            self.set_status(StatusKind::Error, msg);
            return;
        };

        let input_path = PathBuf::from(self.enc_input_path.trim());
        let planned_out = self.pending_encrypt_output.clone().unwrap_or_else(|| {
            if self.enc_output_path.trim().is_empty() {
                default_pubenc_output_path(&input_path)
            } else {
                PathBuf::from(self.enc_output_path.trim())
            }
        });
        if let Err(e) = preflight_check_output_path_against(
            &[input_path.as_path(), x_pub.as_path(), ed_enc.as_path()],
            &planned_out,
            self.enc_force,
        ) {
            self.modal = ModalState::None;
            self.pending_encrypt_output = None;
            self.set_status(StatusKind::Error, format!("❌ {}", e));
            return;
        }

        let busy_msg = self.lang.pick(
            "⏳ Unlocking Ed25519 signing key (Argon2id 64 MiB)...",
            "⏳ 正在解锁 Ed25519 签名私钥（Argon2id 64 MiB）...",
        );
        let unlock_res = self.run_with_busy_overlay(busy_msg, pre_heavy_op, |_| {
            load_signing_key_with_password(&ed_enc, password)
        });
        let sk = match unlock_res {
            Ok(k) => k,
            Err(CryptError::Crypto(msg)) => {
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
                self.modal = ModalState::PasswordPrompt { title, action };
                let prefix =
                    self.lang.pick("❌ Failed to unlock signing key", "❌ 解锁签名私钥失败");
                self.set_status(StatusKind::Error, format!("{}: {}", prefix, msg));
                return;
            }
            Err(e) => {
                self.clear_secret_buffers();
                self.modal = ModalState::None;
                self.pending_encrypt_output = None;
                let prefix =
                    self.lang.pick("❌ Failed to unlock signing key", "❌ 解锁签名私钥失败");
                self.set_status(StatusKind::Error, format!("{}: {}", prefix, e));
                return;
            }
        };

        self.modal = ModalState::None;
        let ks_dir = self.keystore_dir.clone();
        let input_path = PathBuf::from(self.enc_input_path.trim());
        let out_opt = self.pending_encrypt_output.take().or_else(|| {
            if self.enc_output_path.trim().is_empty() {
                None
            } else {
                Some(PathBuf::from(self.enc_output_path.trim()))
            }
        });
        let write_instr = !self.enc_no_instructions;
        let force = self.enc_force;
        let enc_busy_msg = self
            .lang
            .pick("⏳ Signing & encrypting file (SCFv2)...", "⏳ 正在签名并加密文件（SCFv2）...");
        let enc_res = self.run_with_busy_overlay(enc_busy_msg, pre_heavy_op, |_| {
            encrypt_workflow_with_existing_key_in_dir(
                Some(&ks_dir),
                &input_path,
                &x_pub,
                out_opt.as_deref(),
                Some(&sk),
                write_instr,
                force,
            )
        });

        match enc_res {
            Ok(outcome) => {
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
            Err(e) => {
                let prefix = self.lang.pick("❌ Encryption failed", "❌ 加密失败");
                self.set_status(StatusKind::Error, format!("{}: {}", prefix, e));
            }
        }
    }

    fn execute_decrypt_pubenc_file<F>(
        &mut self,
        title: String,
        action: PasswordAction,
        password: &str,
        pre_heavy_op: &mut F,
    ) where
        F: FnMut(&Self),
    {
        let Some(entry) = self.own_decrypt_keys().get(self.dec_key_idx).copied().cloned() else {
            self.modal = ModalState::None;
            let msg = self
                .lang
                .pick("No decryption private key selected.", "未选中有效的 X25519 解密私钥。");
            self.set_status(StatusKind::Error, msg);
            return;
        };
        let Some(ref x_enc) = entry.x25519_enc_path else {
            self.modal = ModalState::None;
            let msg = self
                .lang
                .pick("Missing X25519 private key file.", "缺少 X25519 解密私钥备份文件。");
            self.set_status(StatusKind::Error, msg);
            return;
        };

        let ks_dir = self.keystore_dir.clone();
        let input_path = PathBuf::from(self.dec_input_path.trim());
        let x_enc_path = x_enc.clone();
        let out_opt = if self.dec_output_path.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(self.dec_output_path.trim()))
        };
        let signer_owned: Option<String> = if !self.dec_signer_arg.trim().is_empty() {
            Some(self.dec_signer_arg.trim().to_string())
        } else if self.dec_signer_choice > 0 {
            let Some(signer_entry) =
                self.verifiable_signer_keys().get(self.dec_signer_choice - 1).copied().cloned()
            else {
                self.modal = ModalState::None;
                let msg = self.lang.pick(
                    "Selected Expected Signer key is no longer available.",
                    "所选期望签名方密钥已不可用。",
                );
                self.set_status(StatusKind::Error, msg);
                return;
            };
            let Some(ref ed_pub) = signer_entry.ed25519_pub_path else {
                self.modal = ModalState::None;
                let msg = match self.lang {
                    UiLang::En => format!(
                        "Selected Expected Signer ({}) is missing public_{}.asc.",
                        signer_entry.display_name(),
                        signer_entry.fingerprint
                    ),
                    UiLang::Zh => format!(
                        "所选期望签名方 ({}) 缺少 public_{}.asc。",
                        signer_entry.display_name(),
                        signer_entry.fingerprint
                    ),
                };
                self.set_status(StatusKind::Error, msg);
                return;
            };
            let verified_fp =
                match verify_signer_pubkey_file(ed_pub, Some(&signer_entry.fingerprint), &ks_dir) {
                    Ok(fp) => fp,
                    Err(e) => {
                        self.modal = ModalState::None;
                        self.set_status(StatusKind::Error, format!("❌ {}", e));
                        return;
                    }
                };
            if let Some(ref planned) = out_opt {
                if let Err(e) = preflight_check_output_path(Some(ed_pub), planned, self.dec_force) {
                    self.modal = ModalState::None;
                    self.set_status(StatusKind::Error, format!("❌ {}", e));
                    return;
                }
            }
            Some(ed_pub.to_str().map(str::to_string).unwrap_or(verified_fp))
        } else {
            None
        };
        let require_sig = self.dec_require_sig;
        let force = self.dec_force;

        let busy_msg = self.lang.pick(
            "⏳ Unlocking X25519 key (Argon2id 64 MiB), verifying & decrypting...",
            "⏳ 正在解锁 X25519 私钥（Argon2id 64 MiB）、验签并解密...",
        );
        let res = self.run_with_busy_overlay(busy_msg, pre_heavy_op, |_| {
            decrypt_workflow_with_password_in_dir(
                &ks_dir,
                &input_path,
                &x_enc_path,
                password,
                out_opt.as_deref(),
                signer_owned.as_deref(),
                require_sig,
                force,
            )
        });

        match res {
            Ok(outcome) => {
                self.dec_last_verified_fp = outcome.verified_signer_fingerprint.clone();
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
                    key_fingerprint: Some(entry.fingerprint),
                    verified_signer_fp: outcome.verified_signer_fingerprint,
                    companion_instr: CompanionInstrStatus::None,
                };
            }
            Err(CryptError::Key(msg)) if msg.contains("Failed to unlock private key") => {
                self.clear_secret_buffers();
                self.dec_last_verified_fp = None;
                let modal_err = match self.lang {
                    UiLang::En => format!("❌ {} — try again or Esc", msg),
                    UiLang::Zh => format!("❌ {} — 请重试或按 Esc 取消", msg),
                };
                self.modal_error = Some(modal_err);
                self.modal = ModalState::PasswordPrompt { title, action };
                self.set_status(StatusKind::Error, format!("❌ {}", msg));
            }
            Err(e) => {
                self.modal = ModalState::None;
                self.dec_last_verified_fp = None;
                self.set_status(StatusKind::Error, format!("{}", e));
            }
        }
    }
}
