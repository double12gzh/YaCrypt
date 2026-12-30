use super::{types::plain_char, ActiveTab, ModalState, PasswordAction, StatusKind, TuiApp};
use crate::tui::i18n::UiLang;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use yacrypt_core::{
    constants::{MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH},
    keystore::{read_keyring_entry_public_keys, scan_keystore, PreparedKeyVerify},
    password::generate_strong_password,
    workflow::preflight_expect_key_backup_type,
};

impl TuiApp {
    pub fn refresh_keyring(&mut self) {
        enum PrevEncChoice {
            NewKeypair,
            Symmetric,
            Keyring(String),
            External,
        }

        let prev_selected_fp =
            self.keyring.get(self.selected_key_idx).map(|k| k.fingerprint.clone());
        let prev_enc_choice = {
            let rec_entries = self.recipient_keyring_entries();
            let ext_idx = rec_entries.len() + 2;
            match self.enc_key_choice {
                0 => PrevEncChoice::NewKeypair,
                1 => PrevEncChoice::Symmetric,
                c if c >= 2 && c < ext_idx => {
                    PrevEncChoice::Keyring(rec_entries[c - 2].fingerprint.clone())
                }
                _ => PrevEncChoice::External,
            }
        };
        let prev_sign_fp =
            self.own_signing_keys().get(self.enc_sign_key_idx).map(|k| k.fingerprint.clone());
        let prev_dec_fp =
            self.own_decrypt_keys().get(self.dec_key_idx).map(|k| k.fingerprint.clone());
        let prev_signer_fp = if self.dec_signer_choice > 0 {
            self.verifiable_signer_keys()
                .get(self.dec_signer_choice - 1)
                .map(|k| k.fingerprint.clone())
        } else {
            None
        };

        match scan_keystore(&self.keystore_dir) {
            Ok(list) => {
                self.keyring_bech32.clear();
                for entry in &list {
                    if let Ok(disp) = read_keyring_entry_public_keys(entry) {
                        self.keyring_bech32.insert(
                            entry.fingerprint.clone(),
                            (disp.x25519_bech32, disp.ed25519_bech32),
                        );
                    }
                }
                self.keyring = list;
                let prev_fp_for_scroll = prev_selected_fp.clone();
                if self.keyring.is_empty() {
                    self.selected_key_idx = 0;
                    self.keyring_detail_scroll = 0;
                } else if let Some(fp) = prev_selected_fp {
                    self.selected_key_idx = self
                        .keyring
                        .iter()
                        .position(|k| k.fingerprint == fp)
                        .unwrap_or_else(|| self.selected_key_idx.min(self.keyring.len() - 1));
                    if self.keyring.get(self.selected_key_idx).map(|k| k.fingerprint.as_str())
                        != prev_fp_for_scroll.as_deref()
                    {
                        self.keyring_detail_scroll = 0;
                    }
                } else if self.selected_key_idx >= self.keyring.len() {
                    self.selected_key_idx = self.keyring.len() - 1;
                    self.keyring_detail_scroll = 0;
                }
                self.clamp_keyring_detail_scroll();

                self.enc_key_choice = match prev_enc_choice {
                    PrevEncChoice::NewKeypair => 0,
                    PrevEncChoice::Symmetric => 1,
                    PrevEncChoice::Keyring(fp) => self
                        .recipient_keyring_entries()
                        .iter()
                        .position(|k| k.fingerprint == fp)
                        .map(|i| i + 2)
                        .unwrap_or(0),
                    PrevEncChoice::External => self.external_recipient_choice_idx(),
                };

                self.enc_sign_key_idx = prev_sign_fp
                    .and_then(|fp| self.own_signing_keys().iter().position(|k| k.fingerprint == fp))
                    .unwrap_or(0);

                self.dec_key_idx = prev_dec_fp
                    .and_then(|fp| self.own_decrypt_keys().iter().position(|k| k.fingerprint == fp))
                    .unwrap_or(0);

                self.dec_signer_choice = prev_signer_fp
                    .and_then(|fp| {
                        self.verifiable_signer_keys()
                            .iter()
                            .position(|k| k.fingerprint == fp)
                            .map(|i| i + 1)
                    })
                    .unwrap_or(0);
            }
            Err(e) => {
                self.set_status(StatusKind::Error, format!("Failed to scan keystore: {}", e));
            }
        }
    }

    fn select_keyring_idx(&mut self, next_idx: usize) {
        if next_idx != self.selected_key_idx {
            self.selected_key_idx = next_idx;
            self.keyring_detail_scroll = 0;
        }
    }

    fn scroll_keyring_details(&mut self, delta: i32) {
        let max_scroll = self.keyring_detail_max_scroll();
        let cur = self.keyring_detail_scroll.min(max_scroll);
        if delta < 0 {
            self.keyring_detail_scroll = cur.saturating_sub(delta.unsigned_abs() as u16);
        } else {
            self.keyring_detail_scroll = cur.saturating_add(delta as u16).min(max_scroll);
        }
    }

    fn assign_selected_key_for_decrypt(&mut self) {
        let Some(entry) = self.keyring.get(self.selected_key_idx).cloned() else {
            let msg = self.lang.pick(
                "No keypair selected to set as decryption private key.",
                "当前未选中任何密钥对，无法设为解密私钥。",
            );
            self.set_status(StatusKind::Warning, msg);
            return;
        };
        if self.select_key_for_decryption(&entry.fingerprint) {
            self.switch_tab(ActiveTab::Decrypt);
            let msg = match self.lang {
                UiLang::En => format!(
                    "Selected key ({}) as decryption private key & switched to [3] Decrypt.",
                    entry.display_name()
                ),
                UiLang::Zh => format!(
                    "已将密钥 ({}) 设为解密私钥并切换到 [3] 解密与验签。",
                    entry.display_name()
                ),
            };
            self.set_status(StatusKind::Info, msg);
        } else {
            let msg = match self.lang {
                UiLang::En => format!(
                    "⚠️ Key ({}) has no local X25519 private key — press 's' to pin it as Expected Signer instead.",
                    entry.display_name()
                ),
                UiLang::Zh => format!(
                    "⚠️ 密钥 ({}) 无本机 X25519 解密私钥（仅为对端公钥）— 可按 's' 将其设为期望签名方。",
                    entry.display_name()
                ),
            };
            self.set_status(StatusKind::Warning, msg);
        }
    }

    fn assign_selected_key_as_expected_signer(&mut self) {
        let Some(entry) = self.keyring.get(self.selected_key_idx).cloned() else {
            let msg = self.lang.pick(
                "No keypair selected to set as Expected Signer.",
                "当前未选中任何密钥对，无法设为期望签名方。",
            );
            self.set_status(StatusKind::Warning, msg);
            return;
        };
        if self.select_key_for_expected_signer(&entry.fingerprint) {
            self.switch_tab(ActiveTab::Decrypt);
            let msg = match self.lang {
                UiLang::En => format!(
                    "Pinned ({}) as Expected Signer & switched to [3] Decrypt.",
                    entry.display_name()
                ),
                UiLang::Zh => format!(
                    "已将 ({}) 固定为期望签名方并切换到 [3] 解密与验签。",
                    entry.display_name()
                ),
            };
            self.set_status(StatusKind::Info, msg);
        } else {
            let msg = match self.lang {
                UiLang::En => format!(
                    "⚠️ Key ({}) is missing public_<FP>.asc and cannot verify Ed25519 signatures.",
                    entry.display_name()
                ),
                UiLang::Zh => format!(
                    "⚠️ 密钥 ({}) 缺少 public_<FP>.asc 验签公钥，无法设为期望签名方。",
                    entry.display_name()
                ),
            };
            self.set_status(StatusKind::Warning, msg);
        }
    }

    pub(super) fn handle_keyring_key(&mut self, key: KeyEvent) {
        let ch = plain_char(key);
        match key.code {
            KeyCode::Up if !key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) => {
                self.select_keyring_idx(self.selected_key_idx.saturating_sub(1));
            }
            KeyCode::Down
                if !key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                if self.selected_key_idx + 1 < self.keyring.len() {
                    self.select_keyring_idx(self.selected_key_idx + 1);
                }
            }
            KeyCode::PageUp => self.scroll_keyring_details(-5),
            KeyCode::PageDown => self.scroll_keyring_details(5),
            KeyCode::Enter => {
                if let Some(entry) = self.keyring.get(self.selected_key_idx).cloned() {
                    if self.select_key_for_encryption(&entry.fingerprint) {
                        self.switch_tab(ActiveTab::Encrypt);
                        let msg = match self.lang {
                            UiLang::En => format!(
                                "Selected key ({}) as encryption recipient & switched to [2] Encrypt (press 'n' on Keyring for a new keypair).",
                                entry.display_name()
                            ),
                            UiLang::Zh => format!(
                                "已选用密钥 ({}) 作为加密接收方并切换到 [2] 加密（如需生成新密钥对请在密钥环按 'n'）。",
                                entry.display_name()
                            ),
                        };
                        self.set_status(StatusKind::Info, msg);
                    } else {
                        let msg = match self.lang {
                            UiLang::En => format!(
                                "⚠️ Key ({}) has no X25519 public key (.asc) for encryption; press 'n' to generate a new keypair.",
                                entry.display_name()
                            ),
                            UiLang::Zh => format!(
                                "⚠️ 密钥 ({}) 缺少可用于加密的 X25519 公钥（.asc）；按 'n' 可生成完整新密钥对。",
                                entry.display_name()
                            ),
                        };
                        self.set_status(StatusKind::Warning, msg);
                    }
                } else {
                    self.clear_secret_buffers();
                    self.label_input_buf.clear();
                    self.text_cursor_from_end = 0;
                    self.pending_encrypt_output = None;
                    self.modal_error = None;
                    self.modal = ModalState::NewKeypair {
                        for_encrypt: false,
                        auto_generate: true,
                        focus_field: 0,
                    };
                }
            }
            _ => match ch {
                Some('k') => {
                    self.select_keyring_idx(self.selected_key_idx.saturating_sub(1));
                }
                Some('j') => {
                    if self.selected_key_idx + 1 < self.keyring.len() {
                        self.select_keyring_idx(self.selected_key_idx + 1);
                    }
                }
                Some('K') | Some('[') => self.scroll_keyring_details(-1),
                Some('J') | Some(']') => self.scroll_keyring_details(1),
                Some('d') => self.assign_selected_key_for_decrypt(),
                Some('s') => self.assign_selected_key_as_expected_signer(),
                Some('r') => {
                    self.refresh_keyring();
                    let msg = match self.lang {
                        UiLang::En => {
                            format!("Refreshed keystore ({} keypairs found)", self.keyring.len())
                        }
                        UiLang::Zh => {
                            format!("已刷新本地密钥环（共发现 {} 组密钥条目）", self.keyring.len())
                        }
                    };
                    self.set_status(StatusKind::Info, msg);
                }
                Some('n') => {
                    self.clear_secret_buffers();
                    self.label_input_buf.clear();
                    self.text_cursor_from_end = 0;
                    self.pending_encrypt_output = None;
                    self.modal_error = None;
                    self.modal = ModalState::NewKeypair {
                        for_encrypt: false,
                        auto_generate: true,
                        focus_field: 0,
                    };
                }
                Some('e') => {
                    self.open_export_key_bundle_modal();
                }
                Some('y') => {
                    self.open_public_key_copy_view();
                }
                Some('v') => {
                    self.open_verify_keypair_prompt();
                }
                Some('i') => {
                    self.clear_secret_buffers();
                    self.text_cursor_from_end = 0;
                    self.pending_browser_return_modal = None;
                    self.modal_error = None;
                    self.modal = ModalState::ImportKeyBundle {
                        bundle_path: String::new(),
                        label: String::new(),
                        force: false,
                        focus_field: 0,
                    };
                }
                Some('l') => {
                    if let Some(entry) = self.keyring.get(self.selected_key_idx) {
                        self.label_input_buf = entry.label.clone().unwrap_or_default();
                        self.text_cursor_from_end = 0;
                        self.modal_error = None;
                        self.modal = ModalState::SetKeyLabel {
                            fingerprint: entry.fingerprint.clone(),
                            display_name: entry.display_name(),
                        };
                    } else {
                        let msg = self.lang.pick(
                            "No keypair selected to label.",
                            "当前未选中任何密钥对，无法设置别名。",
                        );
                        self.set_status(StatusKind::Warning, msg);
                    }
                }
                Some('p') => {
                    if let Some(entry) = self.keyring.get(self.selected_key_idx).cloned() {
                        let (Some(ref ed_enc), Some(ref x_enc)) =
                            (&entry.ed25519_enc_path, &entry.x25519_enc_path)
                        else {
                            let disp = entry.display_name();
                            let msg = match self.lang {
                                UiLang::En => format!(
                                    "Key {} only has public key(s) — no local private key password to rotate.",
                                    disp
                                ),
                                UiLang::Zh => format!(
                                    "密钥 {} 仅包含对端公钥，无本地加密私钥可轮换口令。",
                                    disp
                                ),
                            };
                            self.set_status(StatusKind::Error, msg);
                            return;
                        };
                        if let Err(e) = preflight_expect_key_backup_type(
                            ed_enc,
                            "ed25519",
                            "Ed25519 signing key",
                        )
                        .and_then(|()| {
                            preflight_expect_key_backup_type(
                                x_enc,
                                "x25519",
                                "X25519 decryption key",
                            )
                        }) {
                            self.set_status(StatusKind::Error, format!("❌ {}", e));
                            return;
                        }
                        self.clear_secret_buffers();
                        self.modal_error = None;
                        let disp = entry.display_name();
                        self.modal = ModalState::ChangeKeyPassword {
                            fingerprint: entry.fingerprint,
                            display_name: disp,
                            focus_field: 0,
                        };
                    } else {
                        let msg = self.lang.pick(
                            "No keypair selected to rotate password.",
                            "当前未选中任何密钥对，无法轮换口令。",
                        );
                        self.set_status(StatusKind::Warning, msg);
                    }
                }
                _ => {}
            },
        }
    }

    fn open_public_key_copy_view(&mut self) {
        let Some(entry) = self.keyring.get(self.selected_key_idx).cloned() else {
            let msg = self
                .lang
                .pick("No keypair selected to view/copy.", "当前未选中任何密钥对，无法查看公钥。");
            self.set_status(StatusKind::Warning, msg);
            return;
        };
        match read_keyring_entry_public_keys(&entry) {
            Ok(disp) => {
                if disp.x25519_bech32.is_none() && disp.ed25519_bech32.is_none() {
                    let msg = self.lang.pick(
                        "Selected keypair has no readable public key files (.asc).",
                        "所选密钥对缺少可读的公钥文件（.asc）。",
                    );
                    self.set_status(StatusKind::Warning, msg);
                    return;
                }
                self.keyring_bech32.insert(
                    entry.fingerprint.clone(),
                    (disp.x25519_bech32.clone(), disp.ed25519_bech32.clone()),
                );
                self.modal_error = None;
                self.modal = ModalState::PublicKeyCopyView {
                    fingerprint: disp.fingerprint,
                    display_name: entry.display_name(),
                    x25519_bech32: disp.x25519_bech32,
                    ed25519_bech32: disp.ed25519_bech32,
                };
            }
            Err(e) => {
                self.set_status(StatusKind::Error, format!("❌ {}", e));
            }
        }
    }

    fn open_verify_keypair_prompt(&mut self) {
        let Some(entry) = self.keyring.get(self.selected_key_idx).cloned() else {
            let msg = self
                .lang
                .pick("No keypair selected to verify.", "当前未选中任何密钥对，无法执行自检。");
            self.set_status(StatusKind::Warning, msg);
            return;
        };
        if entry.ed25519_enc_path.is_none() || entry.x25519_enc_path.is_none() {
            let ed_cand = self.keystore_dir.join(format!("private_{}.asc.enc", entry.fingerprint));
            let x_cand =
                self.keystore_dir.join(format!("x25519_private_{}.asc.enc", entry.fingerprint));
            // 若私钥备份被替换为符号链接/非普通文件，交由 PreparedKeyVerify::prepare 报出精确拒绝原因
            if std::fs::symlink_metadata(&ed_cand).is_err()
                && std::fs::symlink_metadata(&x_cand).is_err()
            {
                let disp = entry.display_name();
                let msg = match self.lang {
                    UiLang::En => format!(
                        "Key {} only has public key(s) — no local encrypted private keys to verify.",
                        disp
                    ),
                    UiLang::Zh => format!("密钥 {} 仅包含对端公钥，无本机加密私钥可供自检。", disp),
                };
                self.set_status(StatusKind::Error, msg);
                return;
            }
        }
        if let Err(e) = PreparedKeyVerify::prepare(&self.keystore_dir, &entry.fingerprint) {
            self.set_status(StatusKind::Error, format!("❌ {}", e));
            return;
        }
        self.clear_secret_buffers();
        self.pending_verify_fp = Some(entry.fingerprint.clone());
        self.modal_error = None;
        let prompt_title = match self.lang {
            UiLang::En => format!("Verify backup password ({})", entry.display_name()),
            UiLang::Zh => format!("请输入私钥备份口令以执行只读自检 ({})", entry.display_name()),
        };
        self.modal = ModalState::PasswordPrompt {
            title: prompt_title,
            action: PasswordAction::VerifyKeypair,
        };
    }

    fn open_export_key_bundle_modal(&mut self) {
        let Some(entry) = self.keyring.get(self.selected_key_idx).cloned() else {
            let msg = self
                .lang
                .pick("No keypair selected to export.", "当前未选中任何密钥对，无法导出公钥包。");
            self.set_status(StatusKind::Warning, msg);
            return;
        };
        let (Some(ref ed_enc), Some(_), Some(_)) =
            (&entry.ed25519_enc_path, &entry.ed25519_pub_path, &entry.x25519_pub_path)
        else {
            let disp = entry.display_name();
            let msg = match self.lang {
                UiLang::En => format!(
                    "Key {} cannot be exported as a self-signed bundle — requires own Ed25519 private key plus both public keys.",
                    disp
                ),
                UiLang::Zh => format!(
                    "密钥 {} 无法导出自签名公钥包（需要本机 Ed25519 私钥及双公钥齐全）。",
                    disp
                ),
            };
            self.set_status(StatusKind::Error, msg);
            return;
        };
        if let Err(e) = preflight_expect_key_backup_type(ed_enc, "ed25519", "Ed25519 signing key") {
            self.set_status(StatusKind::Error, format!("❌ {}", e));
            return;
        }
        self.clear_secret_buffers();
        self.text_cursor_from_end = 0;
        self.pending_browser_return_modal = None;
        self.modal_error = None;
        self.modal = ModalState::ExportKeyBundle {
            fingerprint: entry.fingerprint.clone(),
            display_name: entry.display_name(),
            output_path: String::new(),
            force: false,
            focus_field: 0,
        };
    }

    pub(super) fn handle_password_key(&mut self, key: KeyEvent) {
        let ch = plain_char(key);
        if key.code == KeyCode::Left || matches!(ch, Some('h') | Some('-')) {
            self.pw_length = self.pw_length.saturating_sub(1).max(MIN_PASSWORD_LENGTH);
            return;
        }
        if key.code == KeyCode::Right || matches!(ch, Some('l') | Some('+') | Some('=')) {
            self.pw_length = (self.pw_length + 1).min(MAX_PASSWORD_LENGTH);
            return;
        }
        if key.code == KeyCode::PageDown || ch == Some('[') {
            self.pw_length = self.pw_length.saturating_sub(16).max(MIN_PASSWORD_LENGTH);
            return;
        }
        if key.code == KeyCode::PageUp || ch == Some(']') {
            self.pw_length = (self.pw_length + 16).min(MAX_PASSWORD_LENGTH);
            return;
        }
        if ch == Some('v') {
            self.pw_reveal = !self.pw_reveal;
            return;
        }
        if matches!(ch, Some('p') | Some('P')) && self.generated_password.is_some() {
            self.pw_plain_copy_mode = !self.pw_plain_copy_mode;
            return;
        }
        if key.code == KeyCode::Enter || ch == Some('g') {
            match generate_strong_password(self.pw_length) {
                Ok(pw) => {
                    self.generated_password = Some(pw);
                    let msg = match self.lang {
                        UiLang::En => format!(
                            "Generated {}-char strong password (press 'v' to toggle visibility)",
                            self.pw_length
                        ),
                        UiLang::Zh => format!(
                            "已生成 {} 位高强度随机口令（按 'v' 切换显示/隐藏）",
                            self.pw_length
                        ),
                    };
                    self.set_status(StatusKind::Success, msg);
                }
                Err(e) => {
                    self.set_status(StatusKind::Error, format!("Password error: {}", e));
                }
            }
            return;
        }
        if ch == Some('c') {
            self.clear_generated_password();
            let msg = self
                .lang
                .pick("Cleared password buffer from memory.", "已从内存中擦除当前生成的口令。");
            self.set_status(StatusKind::Info, msg);
        }
    }
}
