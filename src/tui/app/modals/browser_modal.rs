//! 内置文件浏览器弹窗按键导航、实时过滤（`/`）、主目录跳转（`~`）、翻页/首尾跳转与符号链接拦截

use super::super::{
    text_edit::{apply_text_edit_key, TextEditResult},
    types::{is_backspace_key, plain_char},
    FileBrowserEntry, FileBrowserTarget, ModalState, StatusKind, TuiApp,
};
use crate::tui::i18n::UiLang;
use crossterm::event::{KeyCode, KeyEvent};
use std::path::{Path, PathBuf};

impl TuiApp {
    fn file_browser_page_step(&self) -> usize {
        // 与 centered_rect(76, 72) 渲染高度对齐：减去弹窗上下边框（2）与头部信息行（3~4），
        // 下限为 1 以免在 80×12 等短终端中一次 PgDn 跳过未展示条目。
        let modal_h = (u32::from(self.viewport_size.1) * 72 / 100) as usize;
        modal_h.saturating_sub(6).max(1)
    }

    fn resolve_home_dir() -> Option<PathBuf> {
        std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
    }

    fn apply_file_browser_dir_prefix(&mut self, target: FileBrowserTarget, formatted: String) {
        self.reset_browser_filter();
        self.text_cursor_from_end = 0;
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

    fn apply_file_browser_selected_file(&mut self, target: FileBrowserTarget, formatted: String) {
        self.reset_browser_filter();
        self.text_cursor_from_end = 0;
        self.modal_error = None;
        self.modal = ModalState::None;
        match target {
            FileBrowserTarget::EncryptExternalPubKey => {
                self.enc_external_pub_path = formatted.clone();
                let msg = match self.lang {
                    UiLang::En => format!("Selected external recipient public key: {}", formatted),
                    UiLang::Zh => format!("已选择外部接收方公钥: {}", formatted),
                };
                self.set_status(StatusKind::Info, msg);
            }
            FileBrowserTarget::EncryptInput => {
                self.enc_input_path = formatted.clone();
                self.refresh_encrypt_preflight();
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

    fn handle_file_browser_space_dir(
        &mut self,
        target: FileBrowserTarget,
        current_dir: &Path,
        chosen_entry: Option<&FileBrowserEntry>,
    ) -> bool {
        let dir_path = chosen_entry
            .filter(|e| e.is_dir && !e.is_parent)
            .map(|e| e.path.as_path())
            .unwrap_or(current_dir);
        if target == FileBrowserTarget::EncryptInput {
            let formatted = Self::format_selected_path(dir_path);
            self.reset_browser_filter();
            self.text_cursor_from_end = 0;
            self.modal_error = None;
            self.modal = ModalState::None;
            self.enc_input_path = formatted.clone();
            self.refresh_encrypt_preflight();
            let msg = match self.lang {
                UiLang::En => format!("Selected directory to archive & encrypt: {}", formatted),
                UiLang::Zh => format!("已选择待归档加密目录: {}", formatted),
            };
            self.set_status(StatusKind::Info, msg);
            return true;
        }
        if target == FileBrowserTarget::DecryptOutput && self.dec_extract_archive {
            let (norm_dir, _) = yacrypt_core::archive::normalize_path_for_nofollow(dir_path);
            let is_symlink = chosen_entry.is_some_and(|e| e.is_dir && !e.is_parent && e.is_symlink)
                || std::fs::symlink_metadata(&norm_dir).is_ok_and(|m| m.file_type().is_symlink());
            if is_symlink {
                let msg = match self.lang {
                    UiLang::En => format!(
                        "❌ Refusing to select symlink as extract directory: {}",
                        dir_path.display()
                    ),
                    UiLang::Zh => format!(
                        "❌ 拒绝选择符号链接作为解包目标目录（O_NOFOLLOW 保护）：{}",
                        dir_path.display()
                    ),
                };
                self.modal_error = Some(msg.clone());
                self.set_status(StatusKind::Error, msg);
                return false;
            }
            let formatted = Self::format_selected_path(dir_path);
            self.reset_browser_filter();
            self.text_cursor_from_end = 0;
            self.modal_error = None;
            self.modal = ModalState::None;
            self.dec_output_path = formatted.clone();
            let msg = match self.lang {
                UiLang::En => format!("Selected extraction directory: {}", formatted),
                UiLang::Zh => format!("已选择安全解包目标目录: {}", formatted),
            };
            self.set_status(StatusKind::Info, msg);
            return true;
        }
        let mut formatted = Self::format_selected_path(dir_path);
        if !formatted.ends_with('/') {
            formatted.push('/');
        }
        self.apply_file_browser_dir_prefix(target, formatted);
        true
    }

    fn handle_file_browser_enter_file(
        &mut self,
        target: FileBrowserTarget,
        chosen: &FileBrowserEntry,
    ) -> bool {
        if target == FileBrowserTarget::DecryptOutput && self.dec_extract_archive {
            let msg = self.lang.pick(
                "❌ Extract mode (-x) requires a directory — press [Space] to select a directory.",
                "❌ 安全解包模式 (-x) 必须选择目标目录 — 请按 [Space] 选定目录（不能选普通文件）。",
            );
            self.modal_error = Some(msg.into());
            self.set_status(StatusKind::Error, msg);
            return false;
        }
        let is_output_target = matches!(
            target,
            FileBrowserTarget::EncryptOutput
                | FileBrowserTarget::DecryptOutput
                | FileBrowserTarget::KeyExportOutput
        );
        let is_symlink = chosen.is_symlink
            || std::fs::symlink_metadata(&chosen.path).is_ok_and(|m| m.file_type().is_symlink());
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
            return false;
        }
        let formatted = Self::format_selected_path(&chosen.path);
        self.apply_file_browser_selected_file(target, formatted);
        true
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
        if self.browser_filter_editing {
            self.handle_file_browser_filter_key(
                key,
                target,
                current_dir,
                entries,
                selected_idx,
                show_hidden,
            );
            return;
        }

        let visible_indices = self.browser_visible_indices(&entries);
        let visible_len = visible_indices.len();
        if visible_len == 0 {
            selected_idx = 0;
        } else if selected_idx >= visible_len {
            selected_idx = visible_len - 1;
        }
        let page_step = self.file_browser_page_step();
        let ch = plain_char(key);

        if key.code == KeyCode::Esc && !self.browser_filter.is_empty() {
            self.reset_browser_filter();
            self.modal_error = None;
            self.modal = ModalState::FileBrowser {
                target,
                current_dir,
                entries,
                selected_idx: 0,
                show_hidden,
            };
            return;
        }
        if ch == Some('/') {
            self.browser_filter_editing = true;
            self.browser_filter_cursor_from_end = 0;
            self.modal_error = None;
            self.modal =
                ModalState::FileBrowser { target, current_dir, entries, selected_idx, show_hidden };
            return;
        }
        if ch == Some('~') {
            if let Some(home_dir) = Self::resolve_home_dir() {
                self.open_file_browser_in_dir(target, home_dir, show_hidden);
                return;
            }
            let warn = self.lang.pick(
                "⚠️ Home directory ($HOME) is not set or inaccessible.",
                "⚠️ 未配置主目录环境变量（$HOME）或目录不可访问。",
            );
            self.modal_error = Some(warn.into());
            self.set_status(StatusKind::Warning, warn);
            self.modal =
                ModalState::FileBrowser { target, current_dir, entries, selected_idx, show_hidden };
            return;
        }

        if key.code == KeyCode::Up || ch == Some('k') {
            selected_idx = selected_idx.saturating_sub(1);
            self.modal_error = None;
        } else if key.code == KeyCode::Down || ch == Some('j') {
            if selected_idx + 1 < visible_len {
                selected_idx += 1;
            }
            self.modal_error = None;
        } else if key.code == KeyCode::PageUp {
            selected_idx = selected_idx.saturating_sub(page_step);
            self.modal_error = None;
        } else if key.code == KeyCode::PageDown {
            if visible_len > 0 {
                selected_idx = selected_idx.saturating_add(page_step).min(visible_len - 1);
            }
            self.modal_error = None;
        } else if key.code == KeyCode::Home || ch == Some('g') {
            selected_idx = 0;
            self.modal_error = None;
        } else if key.code == KeyCode::End || ch == Some('G') {
            selected_idx = visible_len.saturating_sub(1);
            self.modal_error = None;
        } else if ch == Some('.') {
            show_hidden = !show_hidden;
            self.open_file_browser_in_dir(target, current_dir, show_hidden);
            return;
        } else if is_backspace_key(key) || key.code == KeyCode::Left || ch == Some('h') {
            if let Some(parent) = current_dir.parent() {
                let parent_buf = parent.to_path_buf();
                self.open_file_browser_in_dir(target, parent_buf, show_hidden);
                return;
            }
        } else if ch == Some(' ')
            && matches!(
                target,
                FileBrowserTarget::EncryptInput
                    | FileBrowserTarget::EncryptOutput
                    | FileBrowserTarget::DecryptOutput
                    | FileBrowserTarget::KeyExportOutput
            )
        {
            let chosen_entry = visible_indices.get(selected_idx).and_then(|&idx| entries.get(idx));
            if self.handle_file_browser_space_dir(target, &current_dir, chosen_entry) {
                return;
            }
        } else if matches!(key.code, KeyCode::Enter | KeyCode::Right) || ch == Some('l') {
            if let Some(chosen) =
                visible_indices.get(selected_idx).and_then(|&idx| entries.get(idx))
            {
                if chosen.is_dir {
                    let next_dir = chosen.path.clone();
                    self.open_file_browser_in_dir(target, next_dir, show_hidden);
                    return;
                } else if key.code == KeyCode::Enter
                    && self.handle_file_browser_enter_file(target, chosen)
                {
                    return;
                }
            }
        }
        self.modal =
            ModalState::FileBrowser { target, current_dir, entries, selected_idx, show_hidden };
    }

    fn handle_file_browser_filter_key(
        &mut self,
        key: KeyEvent,
        target: FileBrowserTarget,
        current_dir: PathBuf,
        entries: Vec<FileBrowserEntry>,
        mut selected_idx: usize,
        show_hidden: bool,
    ) {
        let visible_len = self.browser_visible_indices(&entries).len();
        let page_step = self.file_browser_page_step();

        if key.code == KeyCode::Esc {
            self.reset_browser_filter();
            selected_idx = 0;
        } else if key.code == KeyCode::Enter {
            self.browser_filter_editing = false;
            self.browser_filter_cursor_from_end = 0;
            if visible_len == 0 {
                selected_idx = 0;
            } else if selected_idx >= visible_len {
                selected_idx = visible_len - 1;
            }
        } else if key.code == KeyCode::Up {
            selected_idx = selected_idx.saturating_sub(1);
        } else if key.code == KeyCode::Down {
            if selected_idx + 1 < visible_len {
                selected_idx += 1;
            }
        } else if key.code == KeyCode::PageUp {
            selected_idx = selected_idx.saturating_sub(page_step);
        } else if key.code == KeyCode::PageDown {
            if visible_len > 0 {
                selected_idx = selected_idx.saturating_add(page_step).min(visible_len - 1);
            }
        } else if apply_text_edit_key(
            &mut self.browser_filter,
            &mut self.browser_filter_cursor_from_end,
            key,
        ) == TextEditResult::Modified
        {
            selected_idx = 0;
            self.modal_error = None;
        }

        self.modal =
            ModalState::FileBrowser { target, current_dir, entries, selected_idx, show_hidden };
    }
}
