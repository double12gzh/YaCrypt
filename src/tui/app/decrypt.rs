use super::{
    text_edit::{apply_text_edit_key, TextEditResult},
    types::{is_backspace_key, is_clear_line_key, plain_char},
    FileBrowserTarget, ModalState, PasswordAction, StatusKind, TuiApp,
};
use crate::tui::i18n::UiLang;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::path::{Path, PathBuf};
use yacrypt_core::{
    archive::preflight_extract_dir,
    error::CryptError,
    utils::{
        default_decrypt_output_path, preflight_check_input_file, preflight_check_output_path,
        preflight_check_output_path_against,
    },
    workflow::{
        inspect_file, preflight_expect_key_backup_type, resolve_signer_fingerprint_and_path_in_dir,
        verify_signer_pubkey_file, InspectedFile,
    },
};

const DECRYPT_FOCUS_ORDER: [usize; 8] = [0, 1, 2, 3, 4, 5, 7, 6];

fn is_clear_or_back(key: KeyEvent) -> bool {
    is_clear_line_key(key) || is_backspace_key(key)
}

impl TuiApp {
    /// 当 `dec_input_path` 发生变化时立即清除旧的验签成功徽章并流式刷新头部透视（绝不自动篡改私钥或信任锚选择）
    pub fn update_decrypt_inspection(&mut self) {
        self.dec_last_verified_fp = None;
        let trimmed = self.dec_input_path.trim();
        if trimmed.is_empty() {
            self.dec_inspected = None;
            self.dec_inspect_is_not_found = false;
            self.dec_inspect_is_dir = false;
            return;
        }
        let path = Path::new(trimmed);
        match inspect_file(path) {
            Ok(info) => {
                self.dec_inspected = Some(Ok(info));
                self.dec_inspect_is_not_found = false;
                self.dec_inspect_is_dir = false;
                if !self.dec_editing && self.is_decrypt_field_na(self.dec_focus) {
                    self.dec_focus = 0;
                }
            }
            Err(e) => {
                self.dec_inspect_is_not_found = matches!(e, CryptError::NotFound(_));
                self.dec_inspect_is_dir = std::fs::metadata(path).is_ok_and(|m| m.is_dir());
                self.dec_inspected = Some(Err(e.to_string()));
            }
        }
    }

    pub(super) fn handle_decrypt_edit_key(&mut self, key: KeyEvent) {
        let maybe_browser_target = match self.dec_focus {
            0 => Some(FileBrowserTarget::DecryptInput),
            1 => Some(FileBrowserTarget::DecryptOutput),
            _ => None,
        };
        if let Some(bt) = maybe_browser_target {
            if key.modifiers.contains(KeyModifiers::CONTROL)
                && matches!(key.code, KeyCode::Char('o') | KeyCode::Char('O'))
            {
                self.open_file_browser(bt);
                return;
            }
            if key.code == KeyCode::Tab {
                self.handle_tab_completion_or_browser(bt);
                return;
            }
        }

        if matches!(key.code, KeyCode::Enter | KeyCode::Esc) {
            self.dec_editing = false;
            self.text_cursor_from_end = 0;
            if self.dec_focus == 0 {
                self.update_decrypt_inspection();
            } else if self.is_decrypt_field_na(self.dec_focus) {
                self.dec_focus = 5;
            }
            return;
        }

        let focus = self.dec_focus;
        let res = match focus {
            0 => apply_text_edit_key(&mut self.dec_input_path, &mut self.text_cursor_from_end, key),
            1 => {
                apply_text_edit_key(&mut self.dec_output_path, &mut self.text_cursor_from_end, key)
            }
            _ => {
                let had_choice = self.dec_signer_choice != 0;
                let r = apply_text_edit_key(
                    &mut self.dec_signer_arg,
                    &mut self.text_cursor_from_end,
                    key,
                );
                if matches!(r, TextEditResult::Modified) || (had_choice && is_clear_or_back(key)) {
                    self.dec_signer_choice = 0;
                }
                r
            }
        };
        if focus == 0 && res == TextEditResult::Modified {
            self.update_decrypt_inspection();
        }
    }

    fn step_decrypt_focus(&mut self, forward: bool) {
        let len = DECRYPT_FOCUS_ORDER.len();
        let mut pos = DECRYPT_FOCUS_ORDER.iter().position(|&f| f == self.dec_focus).unwrap_or(0);
        for _ in 0..len {
            pos = if forward { (pos + 1) % len } else { (pos + len - 1) % len };
            let next = DECRYPT_FOCUS_ORDER[pos];
            if !self.is_decrypt_field_na(next) {
                self.dec_focus = next;
                break;
            }
        }
    }

    pub(super) fn handle_decrypt_key(&mut self, key: KeyEvent) {
        let ch = plain_char(key);
        let own_dec_len = self.own_decrypt_keys().len();
        let signer_choices = self.verifiable_signer_keys().len() + 1;

        if (key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('o') | KeyCode::Char('O')))
            || ch == Some('f')
        {
            match self.dec_focus {
                0 => {
                    self.open_file_browser(FileBrowserTarget::DecryptInput);
                    return;
                }
                1 => {
                    self.open_file_browser(FileBrowserTarget::DecryptOutput);
                    return;
                }
                _ => {}
            }
        }

        if key.code == KeyCode::Up || ch == Some('k') {
            self.step_decrypt_focus(false);
            return;
        }
        if key.code == KeyCode::Down || ch == Some('j') {
            self.step_decrypt_focus(true);
            return;
        }
        if (key.code == KeyCode::Left || ch == Some('h'))
            && self.dec_focus == 2
            && !self.is_decrypt_field_na(2)
        {
            if own_dec_len > 0 {
                self.dec_key_idx = (self.dec_key_idx + own_dec_len - 1) % own_dec_len;
            }
            return;
        }
        if (key.code == KeyCode::Right || ch == Some('l'))
            && self.dec_focus == 2
            && !self.is_decrypt_field_na(2)
        {
            if own_dec_len > 0 {
                self.dec_key_idx = (self.dec_key_idx + 1) % own_dec_len;
            }
            return;
        }
        if (key.code == KeyCode::Left || ch == Some('h'))
            && self.dec_focus == 3
            && !self.is_decrypt_field_na(3)
        {
            self.dec_signer_arg.clear();
            self.dec_signer_choice = (self.dec_signer_choice + signer_choices - 1) % signer_choices;
            return;
        }
        if (key.code == KeyCode::Right || ch == Some('l'))
            && self.dec_focus == 3
            && !self.is_decrypt_field_na(3)
        {
            self.dec_signer_arg.clear();
            self.dec_signer_choice = (self.dec_signer_choice + 1) % signer_choices;
            return;
        }
        if ch == Some(' ') {
            match self.dec_focus {
                4 if !self.is_decrypt_field_na(4) => self.dec_require_sig = !self.dec_require_sig,
                5 => self.dec_force = !self.dec_force,
                7 => self.dec_extract_archive = !self.dec_extract_archive,
                _ => {}
            }
            return;
        }
        if key.code == KeyCode::Enter || ch == Some('e') {
            match self.dec_focus {
                0 | 1 => {
                    self.dec_editing = true;
                    self.text_cursor_from_end = 0;
                }
                3 if !self.is_decrypt_field_na(3) => {
                    self.dec_editing = true;
                    self.text_cursor_from_end = 0;
                }
                2 if !self.is_decrypt_field_na(2) => {
                    if own_dec_len > 0 {
                        self.dec_key_idx = (self.dec_key_idx + 1) % own_dec_len;
                    }
                }
                4 if !self.is_decrypt_field_na(4) => self.dec_require_sig = !self.dec_require_sig,
                5 => self.dec_force = !self.dec_force,
                7 => self.dec_extract_archive = !self.dec_extract_archive,
                6 => self.trigger_decrypt_action(),
                _ => {}
            }
        }
    }

    pub(super) fn trigger_decrypt_action(&mut self) {
        let input_trimmed = self.dec_input_path.trim();
        if input_trimmed.is_empty() {
            let msg = self.lang.pick(
                "Please enter an Encrypted File (.pubenc / .enc) path.",
                "请先输入或选择待解密文件（.pubenc / .enc）的路径。",
            );
            self.set_status(StatusKind::Error, msg);
            return;
        }
        let path = Path::new(input_trimmed);
        if let Err(e) = preflight_check_input_file(path, "Encrypted file not found") {
            self.set_status(StatusKind::Error, format!("❌ {}", e));
            return;
        }

        let inspected = match inspect_file(path) {
            Ok(info) => info,
            Err(e) => {
                self.set_status(StatusKind::Error, format!("❌ {}", e));
                return;
            }
        };

        // 免密检查 SGPG 子类型：仅允许 type=file 走对称文件解密，遇到私钥备份零口令直接给出精确指引
        if let InspectedFile::Sgpg(ref s) = inspected {
            match s.blob_type.as_deref() {
                Some("file") => {
                    if self.dec_signer_choice > 0 || !self.dec_signer_arg.trim().is_empty() {
                        let msg = match self.lang {
                            UiLang::En => format!(
                                "❌ Symmetric SGPGv{} (.enc) files carry no Ed25519 signature and cannot verify Expected Signer — reset Expected Signer to default or use a signed .pubenc file.",
                                s.format_version
                            ),
                            UiLang::Zh => format!(
                                "❌ 对称容器 SGPGv{} (.enc) 无内嵌 Ed25519 签名（no Ed25519 signature），无法验证 Expected Signer — 请将第 4 项重置为默认或改用已签名的 .pubenc 文件。",
                                s.format_version
                            ),
                        };
                        self.set_status(StatusKind::Error, msg);
                        return;
                    }
                    let planned_out = if self.dec_output_path.trim().is_empty() {
                        default_decrypt_output_path(path, "enc")
                    } else {
                        PathBuf::from(self.dec_output_path.trim())
                    };
                    let preflight_res = if self.dec_extract_archive {
                        preflight_extract_dir(&planned_out)
                    } else {
                        preflight_check_output_path(Some(path), &planned_out, self.dec_force)
                    };
                    if let Err(e) = preflight_res {
                        self.set_status(StatusKind::Error, format!("❌ {}", e));
                        return;
                    }
                    self.clear_secret_buffers();
                    self.modal_error = None;
                    let title = match self.lang {
                        UiLang::En => {
                            format!("Enter password for symmetric SGPGv{} file", s.format_version)
                        }
                        UiLang::Zh => {
                            format!(
                                "请输入纯口令对称加密文件 (.enc / SGPGv{}) 的解密口令",
                                s.format_version
                            )
                        }
                    };
                    self.modal = ModalState::PasswordPrompt {
                        title,
                        action: PasswordAction::DecryptSymmetricFile,
                    };
                    return;
                }
                Some("ed25519") => {
                    let msg = match self.lang {
                        UiLang::En => format!(
                            "'{}' is an Ed25519 signing private key backup (type=ed25519), not an encrypted data file. Use CLI 'yacrypt decrypt-private-key' if you need PKCS#8 DER.",
                            path.display()
                        ),
                        UiLang::Zh => format!(
                            "'{}' 是 Ed25519 签名私钥备份（type=ed25519），并非加密数据文件；如需导出 DER 请使用 CLI 'yacrypt decrypt-private-key'。",
                            path.display()
                        ),
                    };
                    self.set_status(StatusKind::Error, msg);
                    return;
                }
                Some("x25519") => {
                    let msg = match self.lang {
                        UiLang::En => format!(
                            "'{}' is an X25519 decryption private key backup (type=x25519), not an encrypted data file. Select a .pubenc file in field 1 instead.",
                            path.display()
                        ),
                        UiLang::Zh => format!(
                            "'{}' 是 X25519 解密私钥备份（type=x25519），并非加密数据文件；请在第 1 项选择 .pubenc 密文文件。",
                            path.display()
                        ),
                    };
                    self.set_status(StatusKind::Error, msg);
                    return;
                }
                other => {
                    let msg = match self.lang {
                        UiLang::En => format!(
                            "Refusing to decrypt SGPGv{} container with type={:?} as a regular file.",
                            s.format_version, other
                        ),
                        UiLang::Zh => format!(
                            "拒绝将 type={:?} 的 SGPGv{} 容器当作普通文件解密。",
                            other, s.format_version
                        ),
                    };
                    self.set_status(StatusKind::Error, msg);
                    return;
                }
            }
        }

        // SCFv3 将签名隐藏在末尾 AEAD 密文帧中，须在全部 STREAM 分块与 CTX 承诺验证后严格先验签后发布
        let Some(entry) = self.own_decrypt_keys().get(self.dec_key_idx).copied().cloned() else {
            let msg = self.lang.pick(
                "No own decryption keypair (with X25519 private key) in keystore — generate a keypair first.",
                "本地密钥环中暂无可用于解密的 X25519 私钥 — 请先生成或拷贝密钥备份。",
            );
            self.set_status(StatusKind::Error, msg);
            return;
        };
        let Some(ref x_enc) = entry.x25519_enc_path else {
            self.set_status(
                StatusKind::Error,
                format!("Missing X25519 private key backup for {}", entry.display_name()),
            );
            return;
        };
        if let Err(e) = preflight_expect_key_backup_type(x_enc, "x25519", "X25519 decryption key") {
            self.set_status(StatusKind::Error, format!("❌ {}", e));
            return;
        }

        let planned_out = if self.dec_output_path.trim().is_empty() {
            default_decrypt_output_path(path, "pubenc")
        } else {
            PathBuf::from(self.dec_output_path.trim())
        };
        let mut protected: Vec<&Path> = vec![path, x_enc.as_path()];

        let signer_pub_path_owned: Option<PathBuf> = if !self.dec_signer_arg.trim().is_empty() {
            match resolve_signer_fingerprint_and_path_in_dir(
                self.dec_signer_arg.trim(),
                &self.keystore_dir,
            ) {
                Ok((_, maybe_path)) => maybe_path,
                Err(e) => {
                    self.set_status(StatusKind::Error, format!("❌ {}", e));
                    return;
                }
            }
        } else if self.dec_signer_choice > 0 {
            let Some(signer_entry) =
                self.verifiable_signer_keys().get(self.dec_signer_choice - 1).copied().cloned()
            else {
                let msg = self.lang.pick(
                    "Selected Expected Signer key is no longer available — refresh keyring or reset Expected Signer.",
                    "所选期望签名方密钥已不可用 — 请刷新密钥环或重置第 4 项期望签名方。",
                );
                self.set_status(StatusKind::Error, msg);
                return;
            };
            let Some(ed_pub) = signer_entry.ed25519_pub_path else {
                let msg = match self.lang {
                    UiLang::En => format!(
                        "Selected Expected Signer ({}) is missing its Ed25519 public key (public_{}.asc).",
                        signer_entry.display_name(),
                        signer_entry.fingerprint
                    ),
                    UiLang::Zh => format!(
                        "所选期望签名方 ({}) 缺少 Ed25519 验签公钥文件 (public_{}.asc)。",
                        signer_entry.display_name(),
                        signer_entry.fingerprint
                    ),
                };
                self.set_status(StatusKind::Error, msg);
                return;
            };
            if let Err(e) = verify_signer_pubkey_file(
                &ed_pub,
                Some(&signer_entry.fingerprint),
                &self.keystore_dir,
            ) {
                self.set_status(StatusKind::Error, format!("❌ {}", e));
                return;
            }
            Some(ed_pub)
        } else {
            None
        };

        if let Some(ref sp) = signer_pub_path_owned {
            protected.push(sp.as_path());
        }
        let preflight_res = if self.dec_extract_archive {
            preflight_extract_dir(&planned_out)
        } else {
            preflight_check_output_path_against(&protected, &planned_out, self.dec_force)
        };
        if let Err(e) = preflight_res {
            self.set_status(StatusKind::Error, format!("❌ {}", e));
            return;
        }

        self.clear_secret_buffers();
        self.modal_error = None;
        let prompt_title = match self.lang {
            UiLang::En => {
                format!("Enter password for X25519 private key ({})", entry.display_name())
            }
            UiLang::Zh => {
                format!("请输入 X25519 解密私钥的解锁口令 ({})", entry.display_name())
            }
        };
        self.modal =
            ModalState::PasswordPrompt { title: prompt_title, action: PasswordAction::DecryptFile };
    }
}
