//! 内置文件浏览器弹窗渲染

use crate::tui::app::{FileBrowserEntry, FileBrowserTarget, TuiApp};
use crate::tui::i18n::UiLang;
use crate::tui::ui::{centered_rect, editable_text_spans, file_browser_single_line, format_bytes};
use ratatui::{
    layout::Rect,
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, List, ListItem, Paragraph},
    Frame,
};
use std::path::Path;

fn file_browser_title(
    target: &FileBrowserTarget,
    extract_mode: bool,
    lang: UiLang,
) -> &'static str {
    match (target, lang) {
        (FileBrowserTarget::EncryptExternalPubKey, UiLang::En) => {
            "Select Recipient X25519 Public Key (.asc)"
        }
        (FileBrowserTarget::EncryptExternalPubKey, UiLang::Zh) => {
            "选择外部接收方 X25519 公钥 (.asc)"
        }
        (FileBrowserTarget::EncryptInput, UiLang::En) => "Select File or Directory to Encrypt",
        (FileBrowserTarget::EncryptInput, UiLang::Zh) => "选择待加密文件或目录",
        (FileBrowserTarget::EncryptOutput, UiLang::En) => "Select Encryption Output Path",
        (FileBrowserTarget::EncryptOutput, UiLang::Zh) => "选择加密输出路径",
        (FileBrowserTarget::DecryptInput, UiLang::En) => "Select Encrypted File (.pubenc / .enc)",
        (FileBrowserTarget::DecryptInput, UiLang::Zh) => "选择待解密密文 (.pubenc / .enc)",
        (FileBrowserTarget::DecryptOutput, UiLang::En) if extract_mode => {
            "Select Safe Extraction Directory"
        }
        (FileBrowserTarget::DecryptOutput, UiLang::Zh) if extract_mode => "选择安全解包目标目录",
        (FileBrowserTarget::DecryptOutput, UiLang::En) => "Select Decryption Output Path",
        (FileBrowserTarget::DecryptOutput, UiLang::Zh) => "选择解密输出路径",
        (FileBrowserTarget::KeyExportOutput, UiLang::En) => "Select Public Key Bundle Output Path",
        (FileBrowserTarget::KeyExportOutput, UiLang::Zh) => "选择公钥包导出路径",
        (FileBrowserTarget::KeyImportBundle, UiLang::En) => "Select Peer Public Key Bundle (.asc)",
        (FileBrowserTarget::KeyImportBundle, UiLang::Zh) => "选择待导入的对端公钥包 (.asc)",
    }
}

fn is_highlighted_for_target(target: &FileBrowserTarget, entry: &FileBrowserEntry) -> bool {
    if entry.is_dir || entry.is_parent {
        return false;
    }
    let lower = entry.name.to_ascii_lowercase();
    match target {
        FileBrowserTarget::DecryptInput => {
            lower.ends_with(".pubenc") || (lower.ends_with(".enc") && !lower.ends_with(".asc.enc"))
        }
        FileBrowserTarget::KeyImportBundle | FileBrowserTarget::EncryptExternalPubKey => {
            lower.ends_with(".asc") && !lower.ends_with(".asc.enc")
        }
        _ => false,
    }
}

fn build_file_browser_items(
    target: &FileBrowserTarget,
    entries: &[FileBrowserEntry],
    visible_indices: &[usize],
    selected_idx: usize,
    filter_active: bool,
    list_area: Rect,
    lang: UiLang,
) -> Vec<ListItem<'static>> {
    let visible_count = usize::from(list_area.height);
    let available_width = usize::from(list_area.width);
    let clamped_sel =
        if visible_indices.is_empty() { 0 } else { selected_idx.min(visible_indices.len() - 1) };
    let start = clamped_sel.saturating_add(1).saturating_sub(visible_count);
    let end = start.saturating_add(visible_count).min(visible_indices.len());

    if visible_indices.is_empty() {
        let empty_msg = if filter_active {
            lang.pick(
                "    (No files match filter — press Esc to clear)",
                "    (无匹配文件 — 按 Esc 清除过滤条件)",
            )
        } else {
            lang.pick("    (Empty directory)", "    (空目录)")
        };
        return vec![ListItem::new(empty_msg)];
    }

    visible_indices
        .iter()
        .enumerate()
        .take(end)
        .skip(start)
        .map(|(vis_i, &entry_idx)| {
            let entry = &entries[entry_idx];
            let is_sel = vis_i == clamped_sel;
            let cursor = if is_sel { "▶ " } else { "  " };
            let lower = entry.name.to_ascii_lowercase();
            let highlighted = is_highlighted_for_target(target, entry);
            let icon = if entry.is_parent {
                "⬆️ "
            } else if entry.is_symlink {
                "🔗 "
            } else if entry.is_dir {
                "📁 "
            } else if lower.ends_with(".pubenc") {
                "🔒 "
            } else if lower.ends_with(".enc") {
                "🔐 "
            } else if lower.ends_with(".asc") {
                "🔑 "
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
            } else if highlighted {
                Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)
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

    let visible_indices = app.browser_visible_indices(entries);
    let filter_active = !app.browser_filter.trim().is_empty();
    let title_label = file_browser_title(target, app.dec_extract_archive, app.lang);
    let items_word = app.lang.pick("items", "项");
    let count_str = if filter_active {
        format!("{}/{} {}", visible_indices.len(), entries.len(), items_word)
    } else {
        format!("{} {}", entries.len(), items_word)
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .style(Style::default().fg(Color::Cyan))
        .title(format!(" 🗂️  {} ({}) ", title_label, count_str));
    let inner_area = block.inner(fb_area);
    frame.render_widget(block, fb_area);
    if inner_area.width == 0 || inner_area.height == 0 {
        return;
    }

    let hidden_label =
        if show_hidden { app.lang.pick("ON", "开启") } else { app.lang.pick("OFF", "关闭") };
    let allow_dir_space = matches!(
        target,
        FileBrowserTarget::EncryptInput
            | FileBrowserTarget::EncryptOutput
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
                "  [↑/↓/Pg] Move [Enter] Open [Space] Dir [/] Filter [~] Home [.] Hidden:{}",
                hidden_label
            ),
            (UiLang::Zh, true) => format!(
                "  [↑/↓/翻页] 移动 [空格] 选目录 [/] 过滤 [~] 主目录 [.] 隐藏:{}",
                hidden_label
            ),
            (UiLang::En, false) => format!(
                "  [↑/↓/Pg/Home/End] Move [Enter] Open [/] Filter [~] Home [.] Hidden:{} [Esc]",
                hidden_label
            ),
            (UiLang::Zh, false) => format!(
                "  [↑/↓/翻页/首尾] 移动 [Enter] 打开 [/] 过滤 [~] 主目录 [.] 隐藏:{} [Esc]",
                hidden_label
            ),
        }),
    ];
    if app.browser_filter_editing || !app.browser_filter.is_empty() {
        let mut filter_spans = vec![Span::styled(
            format!("  🔎 {} /", app.lang.pick("Filter:", "过滤:")),
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
        )];
        if app.browser_filter_editing {
            filter_spans.extend(editable_text_spans(
                &app.browser_filter,
                app.browser_filter_cursor_from_end,
                Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
            ));
            filter_spans.push(Span::styled(
                app.lang.pick("  (Enter: Apply | Esc: Clear)", "  (Enter 确认 | Esc 清空)"),
                Style::default().fg(Color::DarkGray),
            ));
        } else {
            filter_spans.push(Span::styled(
                file_browser_single_line(&app.browser_filter),
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
            ));
            filter_spans.push(Span::styled(
                app.lang.pick("  (/ Edit | Esc Clear)", "  (/ 编辑 | Esc 清除)"),
                Style::default().fg(Color::DarkGray),
            ));
        }
        header_lines.push(Line::from(filter_spans));
    }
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

    let items = build_file_browser_items(
        target,
        entries,
        &visible_indices,
        selected_idx,
        filter_active,
        list_area,
        app.lang,
    );
    frame.render_widget(List::new(items), list_area);
}
