//! 模态弹窗确认后的加解密与新密钥对生成执行流

use super::super::{
    CompanionInstrStatus, ModalState, PasswordAction, StatusKind, SummaryKind, TuiApp,
};
use crate::tui::i18n::UiLang;
use std::path::PathBuf;
use yacrypt_core::{
    error::CryptError,
    file_ops::{
        decrypt_file_symmetric, encrypt_file_symmetric, preflight_validate_recipient_pubkey,
    },
    keystore::{
        generate_and_store_keys_with_label, load_signing_key_with_password, scan_keystore,
        validate_key_label, ResolvedRecipientKey,
    },
    utils::{
        companion_instructions_path, default_decrypt_output_path, default_pubenc_output_path,
        preflight_check_output_path, preflight_check_output_path_against,
    },
    workflow::{
        decrypt_workflow_with_password_in_dir, encrypt_workflow_with_existing_key_in_dir,
        encrypt_workflow_with_inline_pubkey, encrypt_workflow_with_new_keys_opts,
        verify_signer_pubkey_file,
    },
};
use zeroize::Zeroizing;

impl TuiApp {
    pub(super) fn submit_symmetric_encrypt<F>(&mut self, pre_heavy_op: &mut F)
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
                        format!("✅ Symmetrically encrypted (SGPGv3) -> {}", out_path.display())
                    }
                    UiLang::Zh => {
                        format!("✅ 纯口令对称加密完成 (SGPGv3) -> {}", out_path.display())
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

    pub(super) fn submit_new_keypair<F>(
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

    pub(super) fn execute_password_action<F>(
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
        let rec_target = match self.resolve_selected_recipient_key() {
            Ok(t) => t,
            Err(msg) => {
                self.modal = ModalState::None;
                self.set_status(StatusKind::Error, msg);
                return;
            }
        };
        if let ResolvedRecipientKey::File(ref x_pub) = rec_target {
            if let Err(e) = preflight_validate_recipient_pubkey(x_pub, Some(&self.keystore_dir)) {
                self.modal = ModalState::None;
                self.set_status(StatusKind::Error, format!("❌ {}", e));
                return;
            }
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
        let mut protected_paths: Vec<&std::path::Path> =
            vec![input_path.as_path(), ed_enc.as_path()];
        if let ResolvedRecipientKey::File(ref x_pub) = rec_target {
            protected_paths.push(x_pub.as_path());
        }
        if let Err(e) =
            preflight_check_output_path_against(&protected_paths, &planned_out, self.enc_force)
        {
            self.modal = ModalState::None;
            self.pending_encrypt_output = None;
            self.set_status(StatusKind::Error, format!("❌ {}", e));
            return;
        }
        if !self.enc_no_instructions && self.enc_force {
            let instr_path = companion_instructions_path(&planned_out);
            if let Err(e) = preflight_check_output_path(Some(&ed_enc), &instr_path, true) {
                self.modal = ModalState::None;
                self.pending_encrypt_output = None;
                self.set_status(StatusKind::Error, format!("❌ {}", e));
                return;
            }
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
        let enc_busy_msg = self.lang.pick(
            "⏳ Signing & encrypting file (SCFv3 STREAM)...",
            "⏳ 正在签名并流式加密文件（SCFv3）...",
        );
        let enc_res =
            self.run_with_busy_overlay(enc_busy_msg, pre_heavy_op, |_| match &rec_target {
                ResolvedRecipientKey::File(x_pub) => encrypt_workflow_with_existing_key_in_dir(
                    Some(&ks_dir),
                    &input_path,
                    x_pub,
                    out_opt.as_deref(),
                    Some(&sk),
                    write_instr,
                    force,
                ),
                ResolvedRecipientKey::Inline(pub_bytes) => encrypt_workflow_with_inline_pubkey(
                    &input_path,
                    pub_bytes,
                    out_opt.as_deref(),
                    Some(&sk),
                    write_instr,
                    force,
                ),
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
            let effective_out = out_opt
                .clone()
                .unwrap_or_else(|| default_decrypt_output_path(&input_path, "pubenc"));
            if let Err(e) =
                preflight_check_output_path(Some(ed_pub), &effective_out, self.dec_force)
            {
                self.modal = ModalState::None;
                self.set_status(StatusKind::Error, format!("❌ {}", e));
                return;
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
            Err(CryptError::PrivateKeyUnlockFailed(msg)) => {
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
