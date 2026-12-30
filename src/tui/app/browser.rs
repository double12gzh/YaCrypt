use super::{FileBrowserEntry, FileBrowserTarget, ModalState, StatusKind, TuiApp};
use crate::tui::i18n::UiLang;
use std::path::{Path, PathBuf};

impl TuiApp {
    pub fn open_file_browser(&mut self, target: FileBrowserTarget) {
        let current_val = match target {
            FileBrowserTarget::EncryptInput => self.enc_input_path.trim(),
            FileBrowserTarget::EncryptOutput => self.enc_output_path.trim(),
            FileBrowserTarget::EncryptExternalPubKey => self.enc_external_pub_path.trim(),
            FileBrowserTarget::DecryptInput => self.dec_input_path.trim(),
            FileBrowserTarget::DecryptOutput => self.dec_output_path.trim(),
            FileBrowserTarget::KeyExportOutput => {
                match self.pending_browser_return_modal.as_ref().unwrap_or(&self.modal) {
                    ModalState::ExportKeyBundle { output_path, .. } => output_path.trim(),
                    _ => "",
                }
            }
            FileBrowserTarget::KeyImportBundle => {
                match self.pending_browser_return_modal.as_ref().unwrap_or(&self.modal) {
                    ModalState::ImportKeyBundle { bundle_path, .. } => bundle_path.trim(),
                    _ => "",
                }
            }
        };
        let initial_dir =
            Self::initial_browser_dir_from_value(current_val, self.last_browser_dir.as_deref());
        self.open_file_browser_in_dir(target, initial_dir, false);
    }

    pub(super) fn open_recipient_pubkey_browser(&mut self) {
        self.open_file_browser(FileBrowserTarget::EncryptExternalPubKey);
    }

    fn initial_browser_dir_from_value(current_val: &str, last_dir: Option<&Path>) -> PathBuf {
        let fallback = || {
            last_dir
                .filter(|d| d.is_dir())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
        };
        if !current_val.is_empty() {
            let p = Path::new(current_val);
            if p.is_dir() {
                p.to_path_buf()
            } else if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() && parent.is_dir() {
                    parent.to_path_buf()
                } else {
                    fallback()
                }
            } else {
                fallback()
            }
        } else {
            fallback()
        }
    }

    pub fn open_file_browser_in_dir(
        &mut self,
        target: FileBrowserTarget,
        dir: PathBuf,
        show_hidden: bool,
    ) {
        let canon_dir = dir.canonicalize().unwrap_or(dir);
        let read_err = std::fs::read_dir(&canon_dir).err();
        let entries = Self::load_directory_entries(&canon_dir, show_hidden);
        let was_enc_editing = self.enc_editing;
        self.enc_editing = false;
        self.dec_editing = false;
        self.text_cursor_from_end = 0;
        self.reset_browser_filter();
        if was_enc_editing {
            self.refresh_encrypt_preflight();
        }
        if let Some(e) = read_err {
            let warn = match self.lang {
                UiLang::En => {
                    format!("⚠️ Cannot read directory '{}': {}", canon_dir.display(), e)
                }
                UiLang::Zh => {
                    format!("⚠️ 无法读取目录 '{}': {}", canon_dir.display(), e)
                }
            };
            self.modal_error = Some(warn.clone());
            self.set_status(StatusKind::Warning, warn);
        } else {
            self.last_browser_dir = Some(canon_dir.clone());
            self.modal_error = None;
        }
        self.modal = ModalState::FileBrowser {
            target,
            current_dir: canon_dir,
            entries,
            selected_idx: 0,
            show_hidden,
        };
    }

    fn classify_entry_kind(path: &Path, ft: std::fs::FileType) -> Option<(bool, bool, u64)> {
        if ft.is_dir() {
            Some((true, false, 0))
        } else if ft.is_file() {
            let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            Some((false, false, size))
        } else if ft.is_symlink() {
            let meta = std::fs::metadata(path).ok()?;
            if meta.is_dir() {
                Some((true, true, 0))
            } else if meta.is_file() {
                Some((false, true, meta.len()))
            } else {
                None
            }
        } else {
            None
        }
    }

    pub fn load_directory_entries(dir: &Path, show_hidden: bool) -> Vec<FileBrowserEntry> {
        let mut entries = Vec::new();
        if let Some(parent) = dir.parent() {
            entries.push(FileBrowserEntry {
                name: ".. (Parent Directory)".into(),
                path: parent.to_path_buf(),
                is_dir: true,
                is_parent: true,
                is_symlink: false,
                size: 0,
            });
        }

        let mut dirs = Vec::new();
        let mut files = Vec::new();

        if let Ok(rd) = std::fs::read_dir(dir) {
            for item in rd.flatten() {
                let name = item.file_name().to_string_lossy().to_string();
                if !show_hidden && name.starts_with('.') {
                    continue;
                }
                let path = item.path();
                let Ok(ft) = item.file_type() else {
                    continue;
                };
                if let Some((is_dir, is_symlink, size)) = Self::classify_entry_kind(&path, ft) {
                    if is_dir {
                        dirs.push(FileBrowserEntry {
                            name,
                            path,
                            is_dir: true,
                            is_parent: false,
                            is_symlink,
                            size: 0,
                        });
                    } else {
                        files.push(FileBrowserEntry {
                            name,
                            path,
                            is_dir: false,
                            is_parent: false,
                            is_symlink,
                            size,
                        });
                    }
                }
            }
        }

        dirs.sort_by_key(|a| a.name.to_lowercase());
        files.sort_by_key(|a| a.name.to_lowercase());
        entries.extend(dirs);
        entries.extend(files);
        entries
    }

    /// 格式化选定路径为相对当前工作目录（若在其下）或规范化绝对路径。
    /// 安全红线：仅规范化 `path.parent()` 再 `join(file_name)`，绝不对叶节点调用 `canonicalize()`，
    /// 防止工作目录内符号链接被静默解引用为目标普通文件并绕过 `O_NOFOLLOW` 拒写保护。
    pub(super) fn format_selected_path(path: &Path) -> String {
        let normalized = match (path.parent(), path.file_name()) {
            (Some(parent), Some(fname)) if !parent.as_os_str().is_empty() => {
                parent.canonicalize().unwrap_or_else(|_| parent.to_path_buf()).join(fname)
            }
            (Some(_), Some(fname)) => std::env::current_dir()
                .and_then(|c| c.canonicalize())
                .map(|c| c.join(fname))
                .unwrap_or_else(|_| path.to_path_buf()),
            _ => path.canonicalize().unwrap_or_else(|_| path.to_path_buf()),
        };
        if let Ok(cwd) = std::env::current_dir() {
            let canon_cwd = cwd.canonicalize().unwrap_or(cwd);
            if let Ok(rel) = normalized.strip_prefix(&canon_cwd) {
                if !rel.as_os_str().is_empty() {
                    return rel.to_string_lossy().to_string();
                }
            }
        }
        normalized.to_string_lossy().to_string()
    }

    pub fn complete_path_prefix(current: &str) -> Option<(String, usize)> {
        let trimmed = current.trim();
        if trimmed.is_empty() {
            return None;
        }
        let (dir_prefix, search_dir, file_prefix) = if trimmed.ends_with('/') {
            (trimmed.to_string(), PathBuf::from(trimmed), String::new())
        } else {
            let p = Path::new(trimmed);
            let fname = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
            match p.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => {
                    let mut dp = parent.to_string_lossy().to_string();
                    if !dp.ends_with('/') {
                        dp.push('/');
                    }
                    (dp, parent.to_path_buf(), fname)
                }
                _ => (String::new(), PathBuf::from("."), fname),
            }
        };

        let show_hidden = file_prefix.starts_with('.');
        let Ok(rd) = std::fs::read_dir(&search_dir) else {
            return None;
        };

        let mut matches: Vec<(String, bool)> = Vec::new();
        for item in rd.flatten() {
            let name = item.file_name().to_string_lossy().to_string();
            if !show_hidden && name.starts_with('.') {
                continue;
            }
            if name.starts_with(&file_prefix) {
                let path = item.path();
                if let Ok(ft) = item.file_type() {
                    if let Some((is_dir, _, _)) = Self::classify_entry_kind(&path, ft) {
                        matches.push((name, is_dir));
                    }
                }
            }
        }

        if matches.is_empty() {
            return None;
        }
        matches.sort_by(|a, b| a.0.cmp(&b.0));

        if matches.len() == 1 {
            let (ref name, is_dir) = matches[0];
            let completed = format!("{}{}{}", dir_prefix, name, if is_dir { "/" } else { "" });
            return Some((completed, 1));
        }

        let first = &matches[0].0;
        let mut lcp_len = first.len();
        for (other, _) in &matches[1..] {
            lcp_len = first
                .char_indices()
                .zip(other.chars())
                .take_while(|((_, c1), c2)| *c1 == *c2)
                .last()
                .map(|((idx, c), _)| idx + c.len_utf8())
                .unwrap_or(0)
                .min(lcp_len);
        }
        let completed = format!("{}{}", dir_prefix, &first[..lcp_len]);
        Some((completed, matches.len()))
    }

    pub(super) fn handle_tab_completion_or_browser(&mut self, target: FileBrowserTarget) {
        let current = match target {
            FileBrowserTarget::EncryptInput => self.enc_input_path.clone(),
            FileBrowserTarget::EncryptOutput => self.enc_output_path.clone(),
            FileBrowserTarget::EncryptExternalPubKey => self.enc_external_pub_path.clone(),
            FileBrowserTarget::DecryptInput => self.dec_input_path.clone(),
            FileBrowserTarget::DecryptOutput => self.dec_output_path.clone(),
            FileBrowserTarget::KeyExportOutput | FileBrowserTarget::KeyImportBundle => {
                String::new()
            }
        };

        if current.trim().is_empty() {
            self.open_file_browser(target);
            return;
        }

        if let Some((completed, count)) = Self::complete_path_prefix(&current) {
            if completed != current {
                self.text_cursor_from_end = 0;
                match target {
                    FileBrowserTarget::EncryptInput => {
                        self.enc_input_path = completed;
                        if !self.enc_editing {
                            self.refresh_encrypt_preflight();
                        }
                    }
                    FileBrowserTarget::EncryptOutput => self.enc_output_path = completed,
                    FileBrowserTarget::EncryptExternalPubKey => {
                        self.enc_external_pub_path = completed
                    }
                    FileBrowserTarget::DecryptInput => {
                        self.dec_input_path = completed;
                        self.update_decrypt_inspection();
                    }
                    FileBrowserTarget::DecryptOutput => self.dec_output_path = completed,
                    FileBrowserTarget::KeyExportOutput | FileBrowserTarget::KeyImportBundle => {}
                }
                if count > 1 {
                    let msg = match self.lang {
                        UiLang::En => {
                            format!(
                                "{} matching paths — press Tab again to open File Browser",
                                count
                            )
                        }
                        UiLang::Zh => {
                            format!("找到 {} 个匹配路径 — 再按一次 Tab 打开文件浏览器", count)
                        }
                    };
                    self.set_status(StatusKind::Info, msg);
                }
                return;
            }
        }

        self.open_file_browser(target);
    }

    pub(super) fn handle_recipient_key_tab_completion(&mut self) {
        let current = self.enc_external_pub_path.clone();
        if current.trim().is_empty() {
            self.open_recipient_pubkey_browser();
            return;
        }
        if let Some((completed, count)) = Self::complete_path_prefix(&current) {
            if completed != current {
                self.text_cursor_from_end = 0;
                self.enc_external_pub_path = completed;
                if count > 1 {
                    let msg = match self.lang {
                        UiLang::En => {
                            format!(
                                "{} matching paths — press Tab again to open File Browser",
                                count
                            )
                        }
                        UiLang::Zh => {
                            format!("找到 {} 个匹配路径 — 再按一次 Tab 打开文件浏览器", count)
                        }
                    };
                    self.set_status(StatusKind::Info, msg);
                }
                return;
            }
        }
        self.open_recipient_pubkey_browser();
    }
}
