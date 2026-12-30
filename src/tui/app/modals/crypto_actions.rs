//! 模态弹窗确认后的加解密、新密钥对生成与密钥自检执行流（统一经后台/同步调度器派发）

use super::super::{
    worker::{BackgroundJobKind, BackgroundJobOutcome},
    ArchiveSummaryInfo, ModalState, PasswordAction, StatusKind, TuiApp,
};
use crate::tui::i18n::UiLang;
use std::path::PathBuf;
use yacrypt_core::{
    archive::ArchivePlan,
    file_ops::{
        decrypt_and_extract_symmetric_in_dir_with_control, decrypt_file_symmetric_with_control,
        encrypt_archive_symmetric_with_control, encrypt_file_symmetric_with_control,
        preflight_validate_recipient_pubkey,
    },
    keystore::{
        generate_and_store_keys_with_label_with_control,
        load_signing_key_with_password_with_control, scan_keystore, validate_key_label,
        PreparedKeyVerify, ResolvedRecipientKey,
    },
    password::generate_auto_password,
    progress::ProgressStage,
    utils::{
        companion_instructions_path, default_decrypt_output_path, default_pubenc_output_path,
        preflight_check_output_path, preflight_check_output_path_against,
    },
    workflow::{
        decrypt_and_extract_workflow_with_password_in_dir_with_control,
        decrypt_workflow_with_password_in_dir_with_control,
        encrypt_archive_workflow_with_existing_key_in_dir_with_control,
        encrypt_archive_workflow_with_inline_pubkey_with_control,
        encrypt_archive_workflow_with_new_keys_opts_with_control,
        encrypt_workflow_with_existing_key_in_dir_with_control,
        encrypt_workflow_with_inline_pubkey_with_control,
        encrypt_workflow_with_new_keys_opts_with_control, verify_signer_pubkey_file,
    },
};
use zeroize::Zeroizing;

fn archive_summary_from_plan(plan: &ArchivePlan) -> ArchiveSummaryInfo {
    let s = plan.stats();
    ArchiveSummaryInfo {
        file_count: s.file_count,
        dir_count: s.dir_count,
        hidden_file_count: s.hidden_file_count,
        total_bytes: s.total_file_bytes,
        skipped_special_count: s.skipped_special.len(),
        is_extract: false,
    }
}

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

        self.launch_symmetric_encrypt_job(pw, false, pre_heavy_op);
    }

    pub(super) fn submit_symmetric_encrypt_auto_password<F>(&mut self, pre_heavy_op: &mut F)
    where
        F: FnMut(&Self),
    {
        let pw = match generate_auto_password() {
            Ok(p) => p,
            Err(e) => {
                self.clear_secret_buffers();
                self.modal = ModalState::SymmetricPassword { focus_field: 3 };
                self.modal_error = Some(format!("❌ {}", e));
                self.set_status(StatusKind::Error, format!("❌ {}", e));
                return;
            }
        };

        self.launch_symmetric_encrypt_job(pw, true, pre_heavy_op);
    }

    fn launch_symmetric_encrypt_job<F>(
        &mut self,
        pw: Zeroizing<String>,
        auto_generated: bool,
        pre_heavy_op: &mut F,
    ) where
        F: FnMut(&Self),
    {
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
        let skip_special = self.enc_skip_special;
        let archive_plan = if ArchivePlan::is_archive_inputs(&[&input_path]) {
            match ArchivePlan::prepare(&[&input_path], skip_special) {
                Ok(p) => Some(p),
                Err(e) => {
                    self.set_status(StatusKind::Error, format!("❌ {}", e));
                    return;
                }
            }
        } else {
            None
        };
        let archive_summary = archive_plan.as_ref().map(archive_summary_from_plan);

        let busy_msg = if archive_plan.is_some() {
            self.lang.pick(
                "⏳ Deriving Argon2id key (64 MiB) & streaming directory archive (PAX -> SGPGv3)...",
                "⏳ 正在派生 Argon2id 密钥（64 MiB）并流式归档加密目录（PAX -> SGPGv3）...",
            )
        } else {
            self.lang.pick(
                "⏳ Deriving Argon2id key (64 MiB) & encrypting file...",
                "⏳ 正在派生 Argon2id 密钥（64 MiB）并加密文件...",
            )
        };
        self.dispatch_heavy_job(
            BackgroundJobKind::EncryptSymmetric,
            ProgressStage::DerivingKey,
            busy_msg,
            pre_heavy_op,
            move |ctrl| {
                let result = match archive_plan {
                    Some(plan) => encrypt_archive_symmetric_with_control(
                        plan,
                        &pw,
                        out_opt.as_deref(),
                        force,
                        ctrl,
                    ),
                    None => encrypt_file_symmetric_with_control(
                        &input_path,
                        &pw,
                        out_opt.as_deref(),
                        force,
                        ctrl,
                    ),
                };
                let auto_password = if auto_generated && result.is_ok() { Some(pw) } else { None };
                BackgroundJobOutcome::EncryptSymmetric { result, auto_password, archive_summary }
            },
        );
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
                        self.text_cursor_from_end = 0;
                        self.modal =
                            ModalState::NewKeypair { for_encrypt, auto_generate, focus_field: 3 };
                        self.modal_error = Some(format!("❌ {}", dup_err));
                        self.set_status(StatusKind::Error, dup_err);
                        return;
                    }
                    Some(clean)
                }
                Err(e) => {
                    self.text_cursor_from_end = 0;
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

        let ks_dir = self.keystore_dir.clone();
        if for_encrypt {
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
            let skip_special = self.enc_skip_special;
            let archive_plan = if ArchivePlan::is_archive_inputs(&[&input_path]) {
                match ArchivePlan::prepare(&[&input_path], skip_special) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        self.set_status(StatusKind::Error, format!("❌ {}", e));
                        return;
                    }
                }
            } else {
                None
            };
            let archive_summary = archive_plan.as_ref().map(archive_summary_from_plan);

            let busy_msg = if archive_plan.is_some() {
                self.lang.pick(
                    "⏳ Generating Ed25519+X25519 keys & streaming directory archive (PAX -> SCFv3)...",
                    "⏳ 正在生成 Ed25519+X25519 密钥对并流式归档加密目录（PAX -> SCFv3）...",
                )
            } else {
                self.lang.pick(
                    "⏳ Generating Ed25519+X25519 keys (Argon2id 2×64 MiB) & encrypting file...",
                    "⏳ 正在生成 Ed25519+X25519 密钥对（Argon2id 2×64 MiB）并加密文件...",
                )
            };
            self.dispatch_heavy_job(
                BackgroundJobKind::EncryptNewKeypair,
                ProgressStage::DerivingKey,
                busy_msg,
                pre_heavy_op,
                move |ctrl| {
                    let result = match &archive_plan {
                        Some(plan) => encrypt_archive_workflow_with_new_keys_opts_with_control(
                            &ks_dir,
                            plan,
                            user_pw.as_deref().map(|s| s.as_str()),
                            out_opt.as_deref(),
                            label_opt.as_deref(),
                            write_instr,
                            force,
                            ctrl,
                        ),
                        None => encrypt_workflow_with_new_keys_opts_with_control(
                            &ks_dir,
                            &input_path,
                            user_pw.as_deref().map(|s| s.as_str()),
                            out_opt.as_deref(),
                            label_opt.as_deref(),
                            write_instr,
                            force,
                            ctrl,
                        ),
                    };
                    BackgroundJobOutcome::EncryptNewKeypair { result, archive_summary }
                },
            );
        } else {
            let busy_msg = self.lang.pick(
                "⏳ Generating Ed25519+X25519 keypair & encrypting backups (Argon2id 2×64 MiB)...",
                "⏳ 正在生成 Ed25519+X25519 密钥对并加密私钥备份（Argon2id 2×64 MiB）...",
            );
            self.dispatch_heavy_job(
                BackgroundJobKind::GenerateKeypair,
                ProgressStage::DerivingKey,
                busy_msg,
                pre_heavy_op,
                move |ctrl| {
                    let result = generate_and_store_keys_with_label_with_control(
                        &ks_dir,
                        user_pw.as_deref().map(|s| s.as_str()),
                        label_opt.as_deref(),
                        ctrl,
                    );
                    BackgroundJobOutcome::GenerateKeypair { result }
                },
            );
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
                self.execute_decrypt_symmetric_file(title, password, pre_heavy_op);
            }
            PasswordAction::SignAndEncrypt => {
                self.execute_sign_and_encrypt(title, password, pre_heavy_op);
            }
            PasswordAction::DecryptFile => {
                self.execute_decrypt_pubenc_file(title, password, pre_heavy_op);
            }
            PasswordAction::VerifyKeypair => {
                self.execute_verify_keypair(title, password, pre_heavy_op);
            }
        }
    }

    fn execute_decrypt_symmetric_file<F>(
        &mut self,
        title: String,
        password: &str,
        pre_heavy_op: &mut F,
    ) where
        F: FnMut(&Self),
    {
        let ks_dir = self.keystore_dir.clone();
        let input_path = PathBuf::from(self.dec_input_path.trim());
        let out_opt = if self.dec_output_path.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(self.dec_output_path.trim()))
        };
        let force = self.dec_force;
        let extract_mode = self.dec_extract_archive;
        let pw = Zeroizing::new(password.to_owned());

        if extract_mode {
            let extract_dir =
                out_opt.unwrap_or_else(|| default_decrypt_output_path(&input_path, "enc"));
            let busy_msg = self.lang.pick(
                "⏳ Deriving Argon2id key, verifying CTX & safely extracting archive...",
                "⏳ 正在派生 Argon2id 密钥、校验 CTX 并安全解包归档...",
            );
            self.dispatch_heavy_job(
                BackgroundJobKind::DecryptSymmetricExtract,
                ProgressStage::DerivingKey,
                busy_msg,
                pre_heavy_op,
                move |ctrl| {
                    let result = decrypt_and_extract_symmetric_in_dir_with_control(
                        &ks_dir,
                        &input_path,
                        &pw,
                        &extract_dir,
                        force,
                        ctrl,
                    );
                    BackgroundJobOutcome::DecryptSymmetricExtract { result, retry_title: title }
                },
            );
            return;
        }

        let busy_msg = self.lang.pick(
            "⏳ Deriving Argon2id key (64 MiB) & decrypting file...",
            "⏳ 正在派生 Argon2id 密钥（64 MiB）并解密文件...",
        );
        self.dispatch_heavy_job(
            BackgroundJobKind::DecryptSymmetric,
            ProgressStage::DerivingKey,
            busy_msg,
            pre_heavy_op,
            move |ctrl| {
                let result = decrypt_file_symmetric_with_control(
                    &input_path,
                    &pw,
                    out_opt.as_deref(),
                    force,
                    ctrl,
                );
                BackgroundJobOutcome::DecryptSymmetric { result, retry_title: title }
            },
        );
    }

    fn execute_sign_and_encrypt<F>(&mut self, title: String, password: &str, pre_heavy_op: &mut F)
    where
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
        let archive_plan = if ArchivePlan::is_archive_inputs(&[&input_path]) {
            match ArchivePlan::prepare(&[&input_path], self.enc_skip_special) {
                Ok(p) => Some(p),
                Err(e) => {
                    self.modal = ModalState::None;
                    self.pending_encrypt_output = None;
                    self.set_status(StatusKind::Error, format!("❌ {}", e));
                    return;
                }
            }
        } else {
            None
        };
        let archive_summary = archive_plan.as_ref().map(archive_summary_from_plan);
        let planned_out = self.pending_encrypt_output.clone().unwrap_or_else(|| {
            if self.enc_output_path.trim().is_empty() {
                match &archive_plan {
                    Some(plan) => plan.default_output_path("pubenc"),
                    None => default_pubenc_output_path(&input_path),
                }
            } else {
                PathBuf::from(self.enc_output_path.trim())
            }
        });
        let mut extra_protected: Vec<&std::path::Path> = vec![ed_enc.as_path()];
        if let ResolvedRecipientKey::File(ref x_pub) = rec_target {
            extra_protected.push(x_pub.as_path());
        }
        let check_res = match &archive_plan {
            Some(plan) => plan.check_output_path(&planned_out, &extra_protected, self.enc_force),
            None => {
                let mut protected_paths = Vec::with_capacity(1 + extra_protected.len());
                protected_paths.push(input_path.as_path());
                protected_paths.extend_from_slice(&extra_protected);
                preflight_check_output_path_against(&protected_paths, &planned_out, self.enc_force)
            }
        };
        if let Err(e) = check_res {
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

        let ks_dir = self.keystore_dir.clone();
        let write_instr = !self.enc_no_instructions;
        let force = self.enc_force;
        let pw = Zeroizing::new(password.to_owned());
        let busy_msg = if archive_plan.is_some() {
            self.lang.pick(
                "⏳ Unlocking Ed25519 key, signing & streaming directory archive (PAX -> SCFv3)...",
                "⏳ 正在解锁 Ed25519 签名私钥并流式签名归档加密目录（PAX -> SCFv3）...",
            )
        } else {
            self.lang.pick(
                "⏳ Unlocking Ed25519 key (Argon2id 64 MiB), signing & encrypting (SCFv3)...",
                "⏳ 正在解锁 Ed25519 签名私钥（Argon2id 64 MiB）并流式签名加密（SCFv3）...",
            )
        };
        self.dispatch_heavy_job(
            BackgroundJobKind::EncryptPubenc,
            ProgressStage::DerivingKey,
            busy_msg,
            pre_heavy_op,
            move |ctrl| {
                let result = load_signing_key_with_password_with_control(&ed_enc, &pw, ctrl)
                    .and_then(|sk| match (&archive_plan, &rec_target) {
                        (Some(plan), ResolvedRecipientKey::File(x_pub)) => {
                            encrypt_archive_workflow_with_existing_key_in_dir_with_control(
                                Some(&ks_dir),
                                plan,
                                x_pub,
                                Some(planned_out.as_path()),
                                Some(&sk),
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
                                Some(&sk),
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
                                Some(&sk),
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
                                Some(&sk),
                                write_instr,
                                force,
                                ctrl,
                            )
                        }
                    });
                BackgroundJobOutcome::EncryptExistingSigned {
                    result,
                    recipient_fp: rec_fp,
                    retry_title: title,
                    archive_summary,
                }
            },
        );
    }

    fn execute_decrypt_pubenc_file<F>(
        &mut self,
        title: String,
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
            if !self.dec_extract_archive {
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
            }
            Some(ed_pub.to_str().map(str::to_string).unwrap_or(verified_fp))
        } else {
            None
        };
        let require_sig = self.dec_require_sig;
        let force = self.dec_force;
        let extract_mode = self.dec_extract_archive;
        let key_fp = entry.fingerprint;
        let pw = Zeroizing::new(password.to_owned());

        if extract_mode {
            let extract_dir =
                out_opt.unwrap_or_else(|| default_decrypt_output_path(&input_path, "pubenc"));
            let busy_msg = self.lang.pick(
                "⏳ Unlocking X25519 key, verifying Ed25519 & safely extracting archive...",
                "⏳ 正在解锁 X25519 私钥、验签并安全解包归档...",
            );
            self.dispatch_heavy_job(
                BackgroundJobKind::DecryptPubencExtract,
                ProgressStage::DerivingKey,
                busy_msg,
                pre_heavy_op,
                move |ctrl| {
                    let result = decrypt_and_extract_workflow_with_password_in_dir_with_control(
                        &ks_dir,
                        &input_path,
                        &x_enc_path,
                        &pw,
                        &extract_dir,
                        signer_owned.as_deref(),
                        require_sig,
                        force,
                        ctrl,
                    );
                    BackgroundJobOutcome::DecryptPubencExtract {
                        result,
                        key_fp,
                        retry_title: title,
                    }
                },
            );
            return;
        }

        let busy_msg = self.lang.pick(
            "⏳ Unlocking X25519 key (Argon2id 64 MiB), verifying & decrypting...",
            "⏳ 正在解锁 X25519 私钥（Argon2id 64 MiB）、验签并解密...",
        );
        self.dispatch_heavy_job(
            BackgroundJobKind::DecryptPubenc,
            ProgressStage::DerivingKey,
            busy_msg,
            pre_heavy_op,
            move |ctrl| {
                let result = decrypt_workflow_with_password_in_dir_with_control(
                    &ks_dir,
                    &input_path,
                    &x_enc_path,
                    &pw,
                    out_opt.as_deref(),
                    signer_owned.as_deref(),
                    require_sig,
                    force,
                    ctrl,
                );
                BackgroundJobOutcome::DecryptPubenc { result, key_fp, retry_title: title }
            },
        );
    }

    fn execute_verify_keypair<F>(&mut self, title: String, password: &str, pre_heavy_op: &mut F)
    where
        F: FnMut(&Self),
    {
        let Some(fp) = self.pending_verify_fp.clone() else {
            self.modal = ModalState::None;
            return;
        };
        let ks_dir = self.keystore_dir.clone();
        let pw = Zeroizing::new(password.to_owned());
        let busy_msg = self.lang.pick(
            "⏳ Verifying permissions & test-unlocking Ed25519 + X25519 keys in memory...",
            "⏳ 正在检查目录/文件权限并在内存中演练解锁 Ed25519 + X25519 双私钥...",
        );
        self.dispatch_heavy_job(
            BackgroundJobKind::VerifyKeypair,
            ProgressStage::DerivingKey,
            busy_msg,
            pre_heavy_op,
            move |ctrl| {
                ctrl.report(ProgressStage::DerivingKey, 0, 0);
                let result = ctrl.check_cancelled().and_then(|()| {
                    let prepared = PreparedKeyVerify::prepare(&ks_dir, &fp)?;
                    prepared.execute_with_control(&pw, ctrl)
                });
                BackgroundJobOutcome::VerifyKeypair { result, retry_title: title }
            },
        );
    }
}
