//! 内置文件浏览器弹窗按键导航、目录前缀选定与符号链接拦截

use super::super::{
    types::{is_backspace_key, plain_char},
    FileBrowserEntry, FileBrowserTarget, ModalState, StatusKind, TuiApp,
};
use crate::tui::i18n::UiLang;
use crossterm::event::{KeyCode, KeyEvent};
use std::path::PathBuf;

impl TuiApp {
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

    pub(super) fn handle_file_browser_modal(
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
            self.modal_error = None;
            self.modal =
                ModalState::FileBrowser { target, current_dir, entries, selected_idx, show_hidden };
        } else if key.code == KeyCode::Down || ch == Some('j') {
            if selected_idx + 1 < entries.len() {
                selected_idx += 1;
            }
            self.modal_error = None;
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
}
