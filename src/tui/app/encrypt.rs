use super::{
    text_edit::apply_text_edit_key,
    types::plain_char,
    worker::{BackgroundJobKind, BackgroundJobOutcome},
    ArchiveSummaryInfo, FileBrowserTarget, ModalState, PasswordAction, StatusKind, TuiApp,
};
use crate::tui::i18n::UiLang;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::path::PathBuf;
use yacrypt_core::{
    archive::ArchivePlan,
    file_ops::preflight_validate_recipient_pubkey,
    keystore::ResolvedRecipientKey,
    progress::ProgressStage,
    pubkey::{decode_x25519_pubkey_str, is_inline_bech32_pubkey},
    utils::{
        companion_instructions_path, default_pubenc_output_path, default_symmetric_output_path,
        preflight_check_input_file, preflight_check_output_path,
        preflight_check_output_path_against,
    },
    workflow::{
        encrypt_archive_workflow_with_existing_key_in_dir_with_control,
        encrypt_archive_workflow_with_inline_pubkey_with_control,
        encrypt_workflow_with_existing_key_in_dir_with_control,
        encrypt_workflow_with_inline_pubkey_with_control, preflight_expect_key_backup_type,
    },
};

const ENCRYPT_FOCUS_ORDER: [usize; 9] = [0, 1, 2, 3, 4, 5, 6, 8, 7];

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

        if matches!(key.code, KeyCode::Enter | KeyCode::Esc) {
            self.enc_editing = false;
            self.text_cursor_from_end = 0;
            if self.enc_focus == 0 {
                self.refresh_encrypt_preflight();
            }
            return;
        }

        let target = match self.enc_focus {
            0 => &mut self.enc_input_path,
            1 => &mut self.enc_output_path,
            _ => &mut self.enc_external_pub_path,
        };
        let _ = apply_text_edit_key(target, &mut self.text_cursor_from_end, key);
    }

    fn step_encrypt_focus(&mut self, forward: bool) {
        let len = ENCRYPT_FOCUS_ORDER.len();
        let mut pos = ENCRYPT_FOCUS_ORDER.iter().position(|&f| f == self.enc_focus).unwrap_or(0);
        for _ in 0..len {
            pos = if forward { (pos + 1) % len } else { (pos + len - 1) % len };
            let next = ENCRYPT_FOCUS_ORDER[pos];
            if !self.is_encrypt_field_na(next) {
                self.enc_focus = next;
                break;
            }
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
                3 if !self.is_encrypt_field_na(3) => {
                    self.enc_key_choice = ext_choice;
                    self.open_recipient_pubkey_browser();
                    return;
                }
                _ => {}
            }
        }

        if key.code == KeyCode::Up || ch == Some('k') {
            self.step_encrypt_focus(false);
            return;
        }
        if key.code == KeyCode::Down || ch == Some('j') {
            self.step_encrypt_focus(true);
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
                5 if !self.is_encrypt_field_na(5) => {
                    self.enc_no_instructions = !self.enc_no_instructions
                }
                6 => self.enc_force = !self.enc_force,
                8 if !self.is_encrypt_field_na(8) => {
                    self.enc_skip_special = !self.enc_skip_special;
                    self.refresh_encrypt_preflight();
                }
                _ => {}
            }
            return;
        }
        if key.code == KeyCode::Enter || ch == Some('e') {
            match self.enc_focus {
                0 | 1 => {
                    self.enc_editing = true;
                    self.text_cursor_from_end = 0;
                }
                2 => self.enc_key_choice = (self.enc_key_choice + 1) % total_modes,
                3 if !self.is_encrypt_field_na(3) => {
                    self.enc_key_choice = ext_choice;
                    self.enc_editing = true;
                    self.text_cursor_from_end = 0;
                }
                4 if self.enc_key_choice >= 2 => self.cycle_encrypt_signing_key(true),
                5 if !self.is_encrypt_field_na(5) => {
                    self.enc_no_instructions = !self.enc_no_instructions
                }
                6 => self.enc_force = !self.enc_force,
                8 if !self.is_encrypt_field_na(8) => {
                    self.enc_skip_special = !self.enc_skip_special;
                    self.refresh_encrypt_preflight();
                }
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
                "Please enter an Input File or Directory path to encrypt.",
                "请先输入或选择要加密的文件或目录路径。",
            );
            self.set_status(StatusKind::Error, msg);
            return;
        }
        let input_path = PathBuf::from(input_trimmed);
        let archive_plan: Option<ArchivePlan> = if ArchivePlan::is_archive_inputs(&[&input_path]) {
            match ArchivePlan::prepare(&[&input_path], self.enc_skip_special) {
                Ok(plan) => Some(plan),
                Err(e) => {
                    self.set_status(StatusKind::Error, format!("❌ {}", e));
                    return;
                }
            }
        } else {
            if let Err(e) = preflight_check_input_file(&input_path, "Input file not found") {
                self.set_status(StatusKind::Error, format!("❌ {}", e));
                return;
            }
            None
        };

        // 前置输出冲突与 (dev, ino) 同文件/输入目录内自覆盖拦截（在弹窗输口令前立即反馈），并锁定单次解析出的输出路径
        self.pending_encrypt_output = None;
        let planned_out = if self.enc_output_path.trim().is_empty() {
            let ext = if self.enc_key_choice == 1 { "enc" } else { "pubenc" };
            match &archive_plan {
                Some(plan) => plan.default_output_path(ext),
                None if self.enc_key_choice == 1 => default_symmetric_output_path(&input_path),
                None => default_pubenc_output_path(&input_path),
            }
        } else {
            PathBuf::from(self.enc_output_path.trim())
        };
        let check_out_res = match &archive_plan {
            Some(plan) => plan.check_output_path(&planned_out, &[], self.enc_force),
            None => preflight_check_output_path(Some(&input_path), &planned_out, self.enc_force),
        };
        if let Err(e) = check_out_res {
            self.set_status(StatusKind::Error, format!("❌ {}", e));
            return;
        }

        if self.enc_key_choice == 0 {
            self.clear_secret_buffers();
            self.label_input_buf.clear();
            self.text_cursor_from_end = 0;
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
                let out_res = match &archive_plan {
                    Some(plan) => {
                        plan.check_output_path(&planned_out, &[x_pub.as_path()], self.enc_force)
                    }
                    None => preflight_check_output_path_against(
                        &[input_path.as_path(), x_pub.as_path()],
                        &planned_out,
                        self.enc_force,
                    ),
                };
                if let Err(e) = out_res {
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
                let is_archive = archive_plan.is_some();
                let archive_summary = archive_plan.as_ref().map(|p| {
                    let s = p.stats();
                    ArchiveSummaryInfo {
                        file_count: s.file_count,
                        dir_count: s.dir_count,
                        hidden_file_count: s.hidden_file_count,
                        total_bytes: s.total_file_bytes,
                        skipped_special_count: s.skipped_special.len(),
                        is_extract: false,
                    }
                });
                let busy_msg = if is_archive {
                    self.lang.pick(
                        "⏳ Streaming directory archive with recipient X25519 key (PAX -> SCFv3)...",
                        "⏳ 正在使用接收方 X25519 公钥流式归档加密目录（PAX -> SCFv3）...",
                    )
                } else {
                    self.lang.pick(
                        "⏳ Encrypting file with recipient X25519 public key (SCFv3 STREAM)...",
                        "⏳ 正在使用接收方 X25519 公钥流式加密文件（SCFv3）...",
                    )
                };
                self.dispatch_heavy_job(
                    BackgroundJobKind::EncryptPubenc,
                    ProgressStage::Encrypting,
                    busy_msg,
                    pre_heavy_op,
                    move |ctrl| {
                        let result = match (&archive_plan, &rec_target) {
                            (Some(plan), ResolvedRecipientKey::File(x_pub)) => {
                                encrypt_archive_workflow_with_existing_key_in_dir_with_control(
                                    Some(&ks_dir),
                                    plan,
                                    x_pub,
                                    Some(planned_out.as_path()),
                                    None,
                                    write_instr,
                                    force,
                                    ctrl,
                                )
                            }
                            (Some(plan), ResolvedRecipientKey::Inline(pub_bytes)) => {
                                encrypt_archive_workflow_with_inline_pubkey_with_control(
                                    plan,
                                    pub_bytes,
                                    Some(planned_out.as_path()),
                                    None,
                                    write_instr,
                                    force,
                                    ctrl,
                                )
                            }
                            (None, ResolvedRecipientKey::File(x_pub)) => {
                                encrypt_workflow_with_existing_key_in_dir_with_control(
                                    Some(&ks_dir),
                                    &input_path,
                                    x_pub,
                                    Some(planned_out.as_path()),
                                    None,
                                    write_instr,
                                    force,
                                    ctrl,
                                )
                            }
                            (None, ResolvedRecipientKey::Inline(pub_bytes)) => {
                                encrypt_workflow_with_inline_pubkey_with_control(
                                    &input_path,
                                    pub_bytes,
                                    Some(planned_out.as_path()),
                                    None,
                                    write_instr,
                                    force,
                                    ctrl,
                                )
                            }
                        };
                        BackgroundJobOutcome::EncryptExistingUnsigned {
                            result,
                            recipient_fp: rec_fp,
                            archive_summary,
                        }
                    },
                );
            }
        }
    }
}
