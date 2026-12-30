//! 密钥环相关弹窗处理（改密、别名设置、导出与导入合并公钥包）

use super::super::{
    text_edit::{apply_text_edit_key, TextEditResult},
    types::{
        is_backspace_key, is_clear_line_key, is_toggle_reveal_key, plain_char, pop_secret_char,
        push_secret_char, reset_secret_buffer,
    },
    worker::{BackgroundJobKind, BackgroundJobOutcome},
    FileBrowserTarget, ModalState, StatusKind, TuiApp,
};
use crate::tui::i18n::UiLang;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::path::PathBuf;
use yacrypt_core::{
    error::CryptError,
    keystore::{
        change_keypair_password_with_control, export_public_key_bundle_with_control,
        import_public_key_bundle, set_key_label,
    },
    progress::ProgressStage,
};

impl TuiApp {
    pub(super) fn handle_change_key_password_modal<F>(
        &mut self,
        key: KeyEvent,
        fingerprint: String,
        display_name: String,
        mut focus_field: usize,
        pre_heavy_op: &mut F,
    ) where
        F: FnMut(&Self),
    {
        if is_toggle_reveal_key(key) {
            self.modal_password_reveal = !self.modal_password_reveal;
            self.modal = ModalState::ChangeKeyPassword { fingerprint, display_name, focus_field };
            return;
        }
        if matches!(key.code, KeyCode::Up | KeyCode::BackTab) {
            focus_field = (focus_field + 3) % 4;
        } else if matches!(key.code, KeyCode::Down | KeyCode::Tab) {
            focus_field = (focus_field + 1) % 4;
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
                focus_field += 1;
            } else {
                self.submit_change_key_password(fingerprint, display_name, pre_heavy_op);
                return;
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
        self.modal = ModalState::ChangeKeyPassword { fingerprint, display_name, focus_field };
    }

    pub(super) fn handle_set_key_label_modal(
        &mut self,
        key: KeyEvent,
        fingerprint: String,
        display_name: String,
    ) {
        if key.code == KeyCode::Enter {
            let desired = if self.label_input_buf.trim().is_empty() {
                None
            } else {
                Some(self.label_input_buf.trim().to_string())
            };
            match set_key_label(&self.keystore_dir, &fingerprint, desired.as_deref()) {
                Ok(()) => {
                    self.label_input_buf.clear();
                    self.text_cursor_from_end = 0;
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
                    return;
                }
                Err(e) => {
                    self.modal_error = Some(format!("❌ {}", e));
                    self.set_status(StatusKind::Error, format!("{}", e));
                }
            }
        } else if apply_text_edit_key(
            &mut self.label_input_buf,
            &mut self.text_cursor_from_end,
            key,
        ) == TextEditResult::Modified
        {
            self.modal_error = None;
        }
        self.modal = ModalState::SetKeyLabel { fingerprint, display_name };
    }

    fn is_open_browser_ctrl_o(key: KeyEvent) -> bool {
        key.modifiers.contains(KeyModifiers::CONTROL)
            && !key
                .modifiers
                .intersects(KeyModifiers::ALT | KeyModifiers::SUPER | KeyModifiers::META)
            && matches!(key.code, KeyCode::Char('o') | KeyCode::Char('O'))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_export_key_bundle_modal<F>(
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
            self.text_cursor_from_end = 0;
        } else if matches!(key.code, KeyCode::Down | KeyCode::Tab) {
            focus_field = (focus_field + 1) % 4;
            self.text_cursor_from_end = 0;
        } else if plain_char(key) == Some(' ') && focus_field == 2 {
            force = !force;
            self.modal_error = None;
        } else if key.code == KeyCode::Enter {
            match focus_field {
                0 => {
                    focus_field = 1;
                    self.text_cursor_from_end = 0;
                }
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
        } else if focus_field == 0 {
            if apply_text_edit_key(&mut output_path, &mut self.text_cursor_from_end, key)
                == TextEditResult::Modified
            {
                self.modal_error = None;
            }
        } else if focus_field == 1 {
            if is_clear_line_key(key) {
                reset_secret_buffer(&mut self.password_buf);
                self.modal_error = None;
            } else if is_backspace_key(key) {
                pop_secret_char(&mut self.password_buf);
                self.modal_error = None;
            } else if let Some(c) = plain_char(key) {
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
        self.dispatch_heavy_job(
            BackgroundJobKind::KeyExport,
            ProgressStage::DerivingKey,
            busy_msg,
            pre_heavy_op,
            move |ctrl| {
                let result = export_public_key_bundle_with_control(
                    &ks_dir,
                    &fingerprint,
                    &pass,
                    out_opt.as_deref(),
                    force,
                    ctrl,
                );
                BackgroundJobOutcome::ExportKeyBundle {
                    result,
                    fingerprint,
                    display_name,
                    output_path,
                    force,
                }
            },
        );
    }

    pub(super) fn handle_import_key_bundle_modal(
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
            self.text_cursor_from_end = 0;
        } else if matches!(key.code, KeyCode::Down | KeyCode::Tab) {
            focus_field = (focus_field + 1) % 4;
            self.text_cursor_from_end = 0;
        } else if plain_char(key) == Some(' ') && focus_field == 2 {
            force = !force;
            self.modal_error = None;
        } else if key.code == KeyCode::Enter {
            match focus_field {
                0 => {
                    focus_field = 1;
                    self.text_cursor_from_end = 0;
                }
                1 => {
                    focus_field = 3;
                    self.text_cursor_from_end = 0;
                }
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
        } else if focus_field == 0 {
            if apply_text_edit_key(&mut bundle_path, &mut self.text_cursor_from_end, key)
                == TextEditResult::Modified
            {
                self.modal_error = None;
            }
        } else if focus_field == 1
            && apply_text_edit_key(&mut label, &mut self.text_cursor_from_end, key)
                == TextEditResult::Modified
        {
            self.modal_error = None;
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
                let next_focus = match &e {
                    CryptError::InvalidLabel(_) => 1,
                    CryptError::Io(ioe) if ioe.kind() == std::io::ErrorKind::AlreadyExists => 2,
                    _ => 0,
                };
                self.text_cursor_from_end = 0;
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
                reset_secret_buffer(&mut self.password_buf);
                reset_secret_buffer(&mut self.confirm_buf);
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

        self.dispatch_heavy_job(
            BackgroundJobKind::ChangeKeyPassword,
            ProgressStage::DerivingKey,
            busy,
            pre_heavy_op,
            move |ctrl| {
                let result =
                    change_keypair_password_with_control(&ks_dir, &fp_ref, &old_pw, &new_pw, ctrl);
                BackgroundJobOutcome::ChangeKeyPassword { result, fingerprint, display_name }
            },
        );
    }
}
