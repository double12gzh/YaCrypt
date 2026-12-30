use super::{
    types::{is_backspace_key, is_clear_line_key, plain_char},
    FileBrowserTarget, ModalState, PasswordAction, StatusKind, SummaryKind, TuiApp,
};
use crate::tui::i18n::UiLang;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::path::PathBuf;
use yacrypt_core::{
    constants::MAX_IN_MEMORY_FILE_BYTES,
    file_ops::preflight_validate_recipient_pubkey,
    keystore::ResolvedRecipientKey,
    pubkey::{decode_x25519_pubkey_str, is_inline_bech32_pubkey},
    utils::{
        companion_instructions_path, default_pubenc_output_path, default_symmetric_output_path,
        preflight_check_input_file_bounded, preflight_check_output_path,
        preflight_check_output_path_against,
    },
    workflow::{
        encrypt_workflow_with_existing_key_in_dir, encrypt_workflow_with_inline_pubkey,
        preflight_expect_key_backup_type,
    },
};

impl TuiApp {
    pub(super) fn handle_encrypt_edit_key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('o') | KeyCode::Char('O'))
        {
            match self.enc_focus {
                0 => self.open_file_browser(FileBrowserTarget::EncryptInput),
                1 => self.open_file_browser(FileBrowserTarget::EncryptOutput),
                _ => self.open_recipient_pubkey_browser(),
            }
            return;
        }
        if key.code == KeyCode::Tab {
            match self.enc_focus {
                0 => self.handle_tab_completion_or_browser(FileBrowserTarget::EncryptInput),
                1 => self.handle_tab_completion_or_browser(FileBrowserTarget::EncryptOutput),
                _ => self.handle_recipient_key_tab_completion(),
            }
            return;
        }

        let target = match self.enc_focus {
            0 => &mut self.enc_input_path,
            1 => &mut self.enc_output_path,
            _ => &mut self.enc_external_pub_path,
        };

        if matches!(key.code, KeyCode::Enter | KeyCode::Esc) {
            self.enc_editing = false;
            return;
        }
        if is_clear_line_key(key) {
            target.clear();
            return;
        }
        if is_backspace_key(key) {
            target.pop();
            return;
        }
        if let Some(c) = plain_char(key) {
            target.push(c);
        }
    }

    fn cycle_encrypt_signing_key(&mut self, forward: bool) {
        let own_len = self.own_signing_keys().len();
        // 状态空间: 0 => Unsigned, 1..=own_len => own_signing_keys()[state - 1]
        let total = own_len + 1;
        let cur = if !self.enc_sign_file || own_len == 0 {
            0
        } else {
            (self.enc_sign_key_idx + 1).min(own_len)
        };
        let next = if forward { (cur + 1) % total } else { (cur + total - 1) % total };
        if next == 0 {
            self.enc_sign_file = false;
        } else {
            self.enc_sign_file = true;
            self.enc_sign_key_idx = next - 1;
        }
    }

    pub(super) fn handle_encrypt_key<F>(&mut self, key: KeyEvent, pre_heavy_op: &mut F)
    where
        F: FnMut(&Self),
    {
        const FIELD_COUNT: usize = 8;
        let total_modes = self.total_encrypt_recipient_modes();
        let ext_choice = self.external_recipient_choice_idx();
        let ch = plain_char(key);

        if (key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('o') | KeyCode::Char('O')))
            || ch == Some('f')
        {
            match self.enc_focus {
                0 => {
                    self.open_file_browser(FileBrowserTarget::EncryptInput);
                    return;
                }
                1 => {
                    self.open_file_browser(FileBrowserTarget::EncryptOutput);
                    return;
                }
                3 => {
                    self.enc_key_choice = ext_choice;
                    self.open_recipient_pubkey_browser();
                    return;
                }
                _ => {}
            }
        }

        if key.code == KeyCode::Up || ch == Some('k') {
            self.enc_focus = (self.enc_focus + FIELD_COUNT - 1) % FIELD_COUNT;
            return;
        }
        if key.code == KeyCode::Down || ch == Some('j') {
            self.enc_focus = (self.enc_focus + 1) % FIELD_COUNT;
            return;
        }
        if (key.code == KeyCode::Left || ch == Some('h')) && self.enc_focus == 2 {
            self.enc_key_choice = (self.enc_key_choice + total_modes - 1) % total_modes;
            return;
        }
        if (key.code == KeyCode::Right || ch == Some('l')) && self.enc_focus == 2 {
            self.enc_key_choice = (self.enc_key_choice + 1) % total_modes;
            return;
        }
        if (key.code == KeyCode::Left || ch == Some('h')) && self.enc_focus == 4 {
            if self.enc_key_choice >= 2 {
                self.cycle_encrypt_signing_key(false);
            }
            return;
        }
        if (key.code == KeyCode::Right || ch == Some('l')) && self.enc_focus == 4 {
            if self.enc_key_choice >= 2 {
                self.cycle_encrypt_signing_key(true);
            }
            return;
        }
        if ch == Some(' ') {
            match self.enc_focus {
                4 if self.enc_key_choice >= 2 => self.enc_sign_file = !self.enc_sign_file,
                5 => self.enc_no_instructions = !self.enc_no_instructions,
                6 => self.enc_force = !self.enc_force,
                _ => {}
            }
            return;
        }
        if key.code == KeyCode::Enter || ch == Some('e') {
            match self.enc_focus {
                0 | 1 => self.enc_editing = true,
                2 => self.enc_key_choice = (self.enc_key_choice + 1) % total_modes,
                3 => {
                    self.enc_key_choice = ext_choice;
                    self.enc_editing = true;
                }
                4 if self.enc_key_choice >= 2 => self.cycle_encrypt_signing_key(true),
                5 => self.enc_no_instructions = !self.enc_no_instructions,
                6 => self.enc_force = !self.enc_force,
                7 => self.trigger_encrypt_action_with_hook(pre_heavy_op),
                _ => {}
            }
        }
    }

    pub(super) fn resolve_selected_recipient_key(&self) -> Result<ResolvedRecipientKey, String> {
        let recipients = self.recipient_keyring_entries();
        let ext_idx = self.external_recipient_choice_idx();
        if self.enc_key_choice >= 2 && self.enc_key_choice < ext_idx {
            let entry = recipients
                .get(self.enc_key_choice - 2)
                .ok_or_else(|| "Selected recipient key is no longer available.".to_string())?;
            entry
                .x25519_pub_path
                .clone()
                .map(ResolvedRecipientKey::File)
                .ok_or_else(|| format!("Missing X25519 public key for {}", entry.display_name()))
        } else if self.enc_key_choice == ext_idx {
            let trimmed = self.enc_external_pub_path.trim();
            if trimmed.is_empty() {
                return Err(
                    "Please enter a Bech32m key (ycxpub1...) or browse an External Recipient X25519 Public Key (.asc) file."
                        .into(),
                );
            }
            if is_inline_bech32_pubkey(trimmed) {
                decode_x25519_pubkey_str(trimmed)
                    .map(ResolvedRecipientKey::Inline)
                    .map_err(|e| format!("❌ {}", e))
            } else {
                Ok(ResolvedRecipientKey::File(PathBuf::from(trimmed)))
            }
        } else {
            Err("Invalid recipient key selection.".into())
        }
    }

    #[allow(dead_code)]
    pub fn trigger_encrypt_action(&mut self) {
        let mut noop = |_: &Self| {};
        self.trigger_encrypt_action_with_hook(&mut noop);
    }

    fn trigger_encrypt_action_with_hook<F>(&mut self, pre_heavy_op: &mut F)
    where
        F: FnMut(&Self),
    {
        let input_trimmed = self.enc_input_path.trim();
        if input_trimmed.is_empty() {
            let msg = self.lang.pick(
                "Please enter an Input File path to encrypt.",
                "请先输入或选择要加密的源文件路径。",
            );
            self.set_status(StatusKind::Error, msg);
            return;
        }
        let input_path = PathBuf::from(input_trimmed);
        if let Err(e) = preflight_check_input_file_bounded(
            &input_path,
            MAX_IN_MEMORY_FILE_BYTES,
            "Input file not found",
        ) {
            self.set_status(StatusKind::Error, format!("❌ {}", e));
            return;
        }

        // 前置输出冲突与 (dev, ino) 同文件自覆盖拦截（在弹窗输口令前立即反馈），并锁定单次解析出的输出路径
        self.pending_encrypt_output = None;
        let planned_out = if self.enc_output_path.trim().is_empty() {
            if self.enc_key_choice == 1 {
                default_symmetric_output_path(&input_path)
            } else {
                default_pubenc_output_path(&input_path)
            }
        } else {
            PathBuf::from(self.enc_output_path.trim())
        };
        if let Err(e) = preflight_check_output_path(Some(&input_path), &planned_out, self.enc_force)
        {
            self.set_status(StatusKind::Error, format!("❌ {}", e));
            return;
        }

        if self.enc_key_choice == 0 {
            self.clear_secret_buffers();
            self.label_input_buf.clear();
            self.pending_encrypt_output = Some(planned_out);
            self.modal_error = None;
            self.modal =
                ModalState::NewKeypair { for_encrypt: true, auto_generate: true, focus_field: 0 };
        } else if self.enc_key_choice == 1 {
            self.clear_secret_buffers();
            self.pending_encrypt_output = Some(planned_out);
            self.modal_error = None;
            self.modal = ModalState::SymmetricPassword { focus_field: 0 };
        } else {
            let ext_idx = self.external_recipient_choice_idx();
            let rec_fp = if self.enc_key_choice >= 2 && self.enc_key_choice < ext_idx {
                self.recipient_keyring_entries()
                    .get(self.enc_key_choice - 2)
                    .map(|k| k.fingerprint.clone())
            } else {
                None
            };
            let rec_target = match self.resolve_selected_recipient_key() {
                Ok(t) => t,
                Err(msg) => {
                    self.set_status(StatusKind::Error, msg);
                    return;
                }
            };
            if let ResolvedRecipientKey::File(ref x_pub) = rec_target {
                if let Err(e) = preflight_validate_recipient_pubkey(x_pub, Some(&self.keystore_dir))
                {
                    self.set_status(StatusKind::Error, format!("❌ {}", e));
                    return;
                }
                if let Err(e) = preflight_check_output_path_against(
                    &[input_path.as_path(), x_pub.as_path()],
                    &planned_out,
                    self.enc_force,
                ) {
                    self.set_status(StatusKind::Error, format!("❌ {}", e));
                    return;
                }
            }

            if self.enc_sign_file {
                let Some(sign_entry) = self.own_signing_keys().get(self.enc_sign_key_idx).copied()
                else {
                    let msg = self.lang.pick(
                        "No own Ed25519 signing key in keystore — generate a keypair first or toggle Signing Key to Unsigned.",
                        "密钥环中暂无自有 Ed25519 签名私钥 — 请先生成密钥对或按 Space 切换为无签名加密。",
                    );
                    self.set_status(StatusKind::Error, msg);
                    return;
                };
                if let Some(ref ed_enc) = sign_entry.ed25519_enc_path {
                    if let Err(e) =
                        preflight_expect_key_backup_type(ed_enc, "ed25519", "Ed25519 signing key")
                    {
                        self.set_status(StatusKind::Error, format!("❌ {}", e));
                        return;
                    }
                    if let Err(e) =
                        preflight_check_output_path(Some(ed_enc), &planned_out, self.enc_force)
                    {
                        self.set_status(StatusKind::Error, format!("❌ {}", e));
                        return;
                    }
                    if !self.enc_no_instructions && self.enc_force {
                        let instr_path = companion_instructions_path(&planned_out);
                        if let Err(e) = preflight_check_output_path(Some(ed_enc), &instr_path, true)
                        {
                            self.set_status(StatusKind::Error, format!("❌ {}", e));
                            return;
                        }
                    }
                }
                let sign_disp = sign_entry.display_name();
                self.clear_secret_buffers();
                self.pending_encrypt_output = Some(planned_out);
                self.modal_error = None;
                let prompt_title = match self.lang {
                    UiLang::En => {
                        format!("Enter password for own signing key ({})", sign_disp)
                    }
                    UiLang::Zh => {
                        format!("请输入自有签名私钥的解锁口令 ({})", sign_disp)
                    }
                };
                self.modal = ModalState::PasswordPrompt {
                    title: prompt_title,
                    action: PasswordAction::SignAndEncrypt,
                };
            } else {
                let ks_dir = self.keystore_dir.clone();
                let write_instr = !self.enc_no_instructions;
                let force = self.enc_force;
                let busy_msg = self.lang.pick(
                    "⏳ Encrypting file with recipient X25519 public key (SCFv2)...",
                    "⏳ 正在使用接收方 X25519 公钥加密文件（SCFv2）...",
                );
                let enc_res =
                    self.run_with_busy_overlay(busy_msg, pre_heavy_op, |_| match &rec_target {
                        ResolvedRecipientKey::File(x_pub) => {
                            encrypt_workflow_with_existing_key_in_dir(
                                Some(&ks_dir),
                                &input_path,
                                x_pub,
                                Some(planned_out.as_path()),
                                None,
                                write_instr,
                                force,
                            )
                        }
                        ResolvedRecipientKey::Inline(pub_bytes) => {
                            encrypt_workflow_with_inline_pubkey(
                                &input_path,
                                pub_bytes,
                                Some(planned_out.as_path()),
                                None,
                                write_instr,
                                force,
                            )
                        }
                    });
                match enc_res {
                    Ok(outcome) => {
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
                                UiLang::En => format!(
                                    "✅ Encrypted (unsigned) -> {}",
                                    outcome.encrypted_file.display()
                                ),
                                UiLang::Zh => format!(
                                    "✅ 已公钥加密（无签名）-> {}",
                                    outcome.encrypted_file.display()
                                ),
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
                    Err(e) => {
                        let prefix = self.lang.pick("❌ Encryption failed", "❌ 加密失败");
                        self.set_status(StatusKind::Error, format!("{}: {}", prefix, e));
                    }
                }
            }
        }
    }
}
