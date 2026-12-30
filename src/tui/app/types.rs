use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::path::PathBuf;
use yacrypt_core::{
    constants::MAX_PASSWORD_LENGTH, keystore::KeyVerifyReport, utils::is_terminal_unsafe_char,
};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Keyring,
    Encrypt,
    Decrypt,
    Password,
}

impl ActiveTab {
    pub fn next(self) -> Self {
        match self {
            ActiveTab::Keyring => ActiveTab::Encrypt,
            ActiveTab::Encrypt => ActiveTab::Decrypt,
            ActiveTab::Decrypt => ActiveTab::Password,
            ActiveTab::Password => ActiveTab::Keyring,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            ActiveTab::Keyring => ActiveTab::Password,
            ActiveTab::Encrypt => ActiveTab::Keyring,
            ActiveTab::Decrypt => ActiveTab::Encrypt,
            ActiveTab::Password => ActiveTab::Decrypt,
        }
    }

    pub fn index(self) -> usize {
        match self {
            ActiveTab::Keyring => 0,
            ActiveTab::Encrypt => 1,
            ActiveTab::Decrypt => 2,
            ActiveTab::Password => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordAction {
    SignAndEncrypt,
    DecryptFile,
    DecryptSymmetricFile,
    VerifyKeypair,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileBrowserTarget {
    EncryptInput,
    EncryptOutput,
    EncryptExternalPubKey,
    DecryptInput,
    DecryptOutput,
    KeyExportOutput,
    KeyImportBundle,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileBrowserEntry {
    pub name: String,
    pub path: PathBuf,
    pub is_dir: bool,
    pub is_parent: bool,
    pub is_symlink: bool,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveSummaryInfo {
    pub file_count: usize,
    pub dir_count: usize,
    pub hidden_file_count: usize,
    pub total_bytes: u64,
    pub skipped_special_count: usize,
    pub is_extract: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SummaryKind {
    EncryptNewKeypair,
    EncryptExistingSigned,
    EncryptExistingUnsigned,
    EncryptSymmetric,
    DecryptPubenc,
    DecryptSymmetric,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompanionInstrStatus {
    None,
    Written(PathBuf),
    Skipped,
    NotWritten { path: PathBuf, reason: Option<String> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModalState {
    None,
    /// 生成新密钥对（或在新密钥加密流程中设置备份口令与可选本机别名）
    NewKeypair {
        for_encrypt: bool,
        auto_generate: bool,
        focus_field: usize, // 0: auto_generate toggle, 1: password, 2: confirm, 3: optional label, 4: submit
    },
    /// 纯口令对称加密双框确认弹窗（含字段 3 / Ctrl+G 一键生成 64 字符高熵口令）
    SymmetricPassword {
        focus_field: usize, // 0: password, 1: confirm, 2: submit manual, 3: auto-generate strong password
    },
    /// 单次口令输入弹窗（用于解锁自有签名私钥、解密对称文件或解密 .pubenc 文件）
    PasswordPrompt {
        title: String,
        action: PasswordAction,
    },
    /// 密钥环私钥备份口令轮换弹窗
    ChangeKeyPassword {
        fingerprint: String,
        display_name: String,
        focus_field: usize, // 0: old password, 1: new password, 2: confirm new password, 3: submit
    },
    /// 本地 `0600` 密钥别名（Petname）编辑弹窗
    SetKeyLabel {
        fingerprint: String,
        display_name: String,
    },
    /// 导出自签名合并公钥包弹窗（`e` 键触发）
    ExportKeyBundle {
        fingerprint: String,
        display_name: String,
        output_path: String,
        force: bool,
        focus_field: usize, // 0: output_path, 1: ed25519 password, 2: force toggle, 3: submit
    },
    /// 验证自签名并导入对端合并公钥包弹窗（`i` 键触发）
    ImportKeyBundle {
        bundle_path: String,
        label: String,
        force: bool,
        focus_field: usize, // 0: bundle_path, 1: optional label, 2: force toggle, 3: submit
    },
    /// 一次性展示自动生成的备份口令（含已保存复选确认锁与无边框纯文本复制模式）
    GeneratedPasswordDisplay {
        fingerprint: String,
        confirmed_saved: bool,
        plain_copy_mode: bool,
    },
    /// 加解密完成后的居中结果与安全处置摘要弹窗
    OperationSummary {
        kind: SummaryKind,
        output_path: PathBuf,
        key_fingerprint: Option<String>,
        verified_signer_fp: Option<String>,
        companion_instr: CompanionInstrStatus,
    },
    /// `[1] Keyring` 无边框纯文本 Bech32m 公钥复制视图（`y` 键触发，支持鼠标三击/划选完整复制）
    PublicKeyCopyView {
        fingerprint: String,
        display_name: String,
        x25519_bech32: Option<String>,
        ed25519_bech32: Option<String>,
    },
    /// `[1] Keyring` 只读备份完好性与口令演练自检结果弹窗（`v` 键触发）
    KeyVerifyResult {
        report: KeyVerifyReport,
    },
    /// `[?] / [F1]` 交互式文件说明、用途与保密级别参考手册弹窗
    HelpGuide {
        scroll: u16,
    },
    /// 内置交互式文件浏览器弹窗（Ctrl+O / f 触发）
    FileBrowser {
        target: FileBrowserTarget,
        current_dir: PathBuf,
        entries: Vec<FileBrowserEntry>,
        selected_idx: usize,
        show_hidden: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatusKind {
    Info,
    Success,
    Warning,
    Error,
}

pub(super) fn plain_char(key: KeyEvent) -> Option<char> {
    if key.modifiers.intersects(
        KeyModifiers::CONTROL | KeyModifiers::ALT | KeyModifiers::SUPER | KeyModifiers::META,
    ) {
        return None;
    }
    match key.code {
        KeyCode::Char(c) => Some(c),
        _ => None,
    }
}

pub(super) fn is_backspace_key(key: KeyEvent) -> bool {
    key.code == KeyCode::Backspace
        || (key.modifiers.contains(KeyModifiers::CONTROL)
            && !key
                .modifiers
                .intersects(KeyModifiers::ALT | KeyModifiers::SUPER | KeyModifiers::META)
            && matches!(key.code, KeyCode::Char('h') | KeyCode::Char('H')))
}

pub(super) fn is_clear_line_key(key: KeyEvent) -> bool {
    key.modifiers.contains(KeyModifiers::CONTROL)
        && !key.modifiers.intersects(KeyModifiers::ALT | KeyModifiers::SUPER | KeyModifiers::META)
        && matches!(key.code, KeyCode::Char('u') | KeyCode::Char('U'))
}

pub(super) fn is_toggle_reveal_key(key: KeyEvent) -> bool {
    key.modifiers.contains(KeyModifiers::CONTROL)
        && !key.modifiers.intersects(KeyModifiers::ALT | KeyModifiers::SUPER | KeyModifiers::META)
        && matches!(key.code, KeyCode::Char('r') | KeyCode::Char('R'))
}

pub(super) fn new_secret_buffer() -> Zeroizing<String> {
    Zeroizing::new(String::with_capacity(MAX_PASSWORD_LENGTH))
}

pub(super) fn reset_secret_buffer(buf: &mut Zeroizing<String>) {
    buf.zeroize();
    let cur_cap = buf.capacity();
    if cur_cap < MAX_PASSWORD_LENGTH {
        buf.reserve(MAX_PASSWORD_LENGTH - cur_cap);
    }
}

pub(super) fn push_secret_char(buf: &mut Zeroizing<String>, c: char) {
    if is_terminal_unsafe_char(c) {
        return;
    }
    if buf.len().saturating_add(c.len_utf8()) <= MAX_PASSWORD_LENGTH {
        buf.push(c);
    }
}

pub(super) fn pop_secret_char(buf: &mut Zeroizing<String>) {
    let Some(last_ch) = buf.chars().next_back() else {
        return;
    };
    let new_len = buf.len() - last_ch.len_utf8();
    let mut bytes = std::mem::take(&mut **buf).into_bytes();
    bytes[new_len..].zeroize();
    bytes.truncate(new_len);
    match String::from_utf8(bytes) {
        Ok(s) => **buf = s,
        Err(e) => {
            let mut raw = e.into_bytes();
            raw.zeroize();
            reset_secret_buffer(buf);
        }
    }
}
