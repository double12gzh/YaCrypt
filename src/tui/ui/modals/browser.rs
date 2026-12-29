//! 内置文件浏览器弹窗渲染

use crate::tui::app::{FileBrowserEntry, FileBrowserTarget, TuiApp};
use crate::tui::i18n::UiLang;
use crate::tui::ui::{centered_rect, file_browser_single_line, format_bytes};
use ratatui::{
    layout::Rect,
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, List, ListItem, Paragraph},
    Frame,
};
use std::path::Path;

fn file_browser_title(
    browser_for_recipient_key: bool,
    target: &FileBrowserTarget,
    lang: UiLang,
) -> &'static str {
    if browser_for_recipient_key {
        return lang.pick(
            "Select Recipient X25519 Public Key (.asc)",
            "选择外部接收方 X25519 公钥 (.asc)",
        );
    }
    match (target, lang) {
        (FileBrowserTarget::EncryptInput, UiLang::En) => "Select File to Encrypt",
        (FileBrowserTarget::EncryptInput, UiLang::Zh) => "选择待加密原文件",
        (FileBrowserTarget::EncryptOutput, UiLang::En) => "Select Encryption Output Path",
        (FileBrowserTarget::EncryptOutput, UiLang::Zh) => "选择加密输出路径",
        (FileBrowserTarget::DecryptInput, UiLang::En) => "Select Encrypted File (.pubenc / .enc)",
        (FileBrowserTarget::DecryptInput, UiLang::Zh) => "选择待解密密文 (.pubenc / .enc)",
        (FileBrowserTarget::DecryptOutput, UiLang::En) => "Select Decryption Output Path",
        (FileBrowserTarget::DecryptOutput, UiLang::Zh) => "选择解密输出路径",
        (FileBrowserTarget::KeyExportOutput, UiLang::En) => "Select Public Key Bundle Output Path",
        (FileBrowserTarget::KeyExportOutput, UiLang::Zh) => "选择公钥包导出路径",
        (FileBrowserTarget::KeyImportBundle, UiLang::En) => "Select Peer Public Key Bundle (.asc)",
        (FileBrowserTarget::KeyImportBundle, UiLang::Zh) => "选择待导入的对端公钥包 (.asc)",
    }
}

fn build_file_browser_items(
    entries: &[FileBrowserEntry],
    selected_idx: usize,
    list_area: Rect,
    lang: UiLang,
) -> Vec<ListItem<'static>> {
    let visible_count = usize::from(list_area.height);
    let available_width = usize::from(list_area.width);
    let start = selected_idx.saturating_add(1).saturating_sub(visible_count);
    let end = start.saturating_add(visible_count).min(entries.len());

    if entries.is_empty() {
        return vec![ListItem::new(lang.pick("    (Empty directory)", "    (空目录)"))];
    }

    entries
        .iter()
        .enumerate()
        .take(end)
        .skip(start)
        .map(|(i, entry)| {
            let is_sel = i == selected_idx;
            let cursor = if is_sel { "▶ " } else { "  " };
            let icon = if entry.is_parent {
                "⬆️ "
            } else if entry.is_symlink {
                "🔗 "
            } else if entry.is_dir {
                "📁 "
            } else if entry.name.ends_with(".pubenc") {
                "🔒 "
            } else if entry.name.ends_with(".enc") {
                "🔐 "
            } else {
                "📄 "
            };
            let suffix = if entry.is_dir && !entry.is_parent {
                if entry.is_symlink {
                    "/  (symlink)".to_string()
                } else {
                    "/".to_string()
                }
            } else if !entry.is_dir {
                if entry.is_symlink {
                    format!("  ({}, symlink)", format_bytes(entry.size))
                } else {
                    format!("  ({})", format_bytes(entry.size))
                }
            } else {
                String::new()
            };
            let style = if is_sel {
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
            } else if entry.is_dir {
                Style::default().fg(Color::Cyan)
            } else {
                Style::default()
            };
            let raw_name = if lang == UiLang::Zh && entry.is_parent {
                ".. (上级目录)"
            } else {
                entry.name.as_str()
            };
            let name = file_browser_single_line(raw_name);
            let full_prefix = format!("  {}{}", cursor, icon);
            let name_width = Line::from(name.as_str()).width();
            let prefix_width = Line::from(full_prefix.as_str()).width();
            let prefix = if prefix_width.saturating_add(name_width) <= available_width {
                full_prefix
            } else if list_area.width >= 4 {
                cursor.to_string()
            } else {
                String::new()
            };
            ListItem::new(Line::from(Span::styled(format!("{}{}{}", prefix, name, suffix), style)))
        })
        .collect()
}

pub(super) fn render_file_browser_modal(
    frame: &mut Frame,
    app: &TuiApp,
    target: &FileBrowserTarget,
    current_dir: &Path,
    entries: &[FileBrowserEntry],
    selected_idx: usize,
    show_hidden: bool,
) {
    let fb_area = centered_rect(76, 72, frame.area());
    frame.render_widget(Clear, fb_area);

    let title_label = file_browser_title(app.browser_for_recipient_key, target, app.lang);
    let items_word = app.lang.pick("items", "项");
    let block = Block::default()
        .borders(Borders::ALL)
        .style(Style::default().fg(Color::Cyan))
        .title(format!(" 🗂️  {} ({} {}) ", title_label, entries.len(), items_word));
    let inner_area = block.inner(fb_area);
    frame.render_widget(block, fb_area);
    if inner_area.width == 0 || inner_area.height == 0 {
        return;
    }

    let hidden_label =
        if show_hidden { app.lang.pick("ON", "开启") } else { app.lang.pick("OFF", "关闭") };
    let allow_dir_space = !app.browser_for_recipient_key
        && matches!(
            target,
            FileBrowserTarget::EncryptOutput
                | FileBrowserTarget::DecryptOutput
                | FileBrowserTarget::KeyExportOutput
        );
    let mut header_lines = vec![
        Line::from(Span::styled(
            format!(
                "  📂 {} {}",
                app.lang.pick("Directory:", "当前目录:"),
                file_browser_single_line(&current_dir.to_string_lossy())
            ),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::from(match (app.lang, allow_dir_space) {
            (UiLang::En, true) => format!(
                "  [↑/↓] Move [Enter] Open [Space] Use Dir [←] Up [.] Hidden: {} [Esc]",
                hidden_label
            ),
            (UiLang::Zh, true) => format!(
                "  [↑/↓] 移动 [Enter] 打开 [空格] 选目录 [←] 上级 [.] 隐藏: {} [Esc] 取消",
                hidden_label
            ),
            (UiLang::En, false) => format!(
                "  [↑/↓] Move  [Enter] Open/Select  [Backspace/←] Parent  [.] Hidden: {}  [Esc] Cancel",
                hidden_label
            ),
            (UiLang::Zh, false) => format!(
                "  [↑/↓] 移动  [Enter] 打开/选定  [退格/←] 上级目录  [.] 隐藏文件: {}  [Esc] 取消",
                hidden_label
            ),
        }),
    ];
    if let Some(ref err) = app.modal_error {
        header_lines.push(Line::from(Span::styled(
            format!("  {}", file_browser_single_line(err)),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )));
    }
    header_lines.push(Line::from(""));

    // Clip headers instead of wrapping them, and give up header rows before
    // the last entry row. The list's capacity is its actual inner viewport.
    let desired_header = header_lines.len().min(u16::MAX as usize) as u16;
    let header_height = inner_area.height.saturating_sub(1).min(desired_header);
    let header_area = Rect { height: header_height, ..inner_area };
    let list_area = Rect {
        y: inner_area.y + header_height,
        height: inner_area.height - header_height,
        ..inner_area
    };
    frame.render_widget(Paragraph::new(header_lines), header_area);

    let items = build_file_browser_items(entries, selected_idx, list_area, app.lang);
    frame.render_widget(List::new(items), list_area);
}
