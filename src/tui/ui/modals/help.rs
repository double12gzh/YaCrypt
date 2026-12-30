//! 内置文件指南弹窗渲染与精确折行滚动上限计算

use crate::tui::app::TuiApp;
use crate::tui::i18n::{help_guide_lines, UiLang};
use crate::tui::ui::centered_rect_min;
use ratatui::{
    layout::Rect,
    style::{Color, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph, Wrap},
    Frame,
};
use std::{collections::VecDeque, path::Path};

fn is_wrap_whitespace(symbol: &str) -> bool {
    symbol == "\u{200b}" || (symbol.chars().all(char::is_whitespace) && symbol != "\u{00a0}")
}

/// 精确计算 `Paragraph::wrap(Wrap { trim: false })` 在指定内框宽度下对单行折行后的可见行数
pub(crate) fn wrapped_line_count_untrimmed(line: &Line<'_>, max_width: u16) -> usize {
    if max_width == 0 {
        return 0;
    }
    let mut emitted = 0usize;
    let mut pending_line_non_empty = false;
    let mut line_width: u16 = 0;
    let mut pending_ws: VecDeque<u16> = VecDeque::new();
    let mut ws_width: u16 = 0;
    let mut pending_word_non_empty = false;
    let mut word_width: u16 = 0;
    let mut non_ws_prev = false;

    for g in line.spans.iter().flat_map(|s| s.styled_graphemes(Style::default())) {
        let is_ws = is_wrap_whitespace(g.symbol);
        let sym_w = Span::raw(g.symbol).width() as u16;
        if sym_w > max_width {
            continue;
        }
        let word_found = non_ws_prev && is_ws;
        let untrimmed_overflow =
            !pending_line_non_empty && word_width + ws_width + sym_w > max_width;

        if word_found || untrimmed_overflow {
            if !pending_ws.is_empty() {
                pending_line_non_empty = true;
                line_width += ws_width;
                pending_ws.clear();
                ws_width = 0;
            }
            if pending_word_non_empty {
                pending_line_non_empty = true;
                line_width += word_width;
                pending_word_non_empty = false;
                word_width = 0;
            }
        }

        let line_full = line_width >= max_width;
        let pending_word_overflow = sym_w > 0 && line_width + ws_width + word_width >= max_width;
        if line_full || pending_word_overflow {
            let mut rem = max_width.saturating_sub(line_width);
            emitted += 1;
            pending_line_non_empty = false;
            line_width = 0;

            while let Some(&w) = pending_ws.front() {
                if w > rem {
                    break;
                }
                ws_width -= w;
                rem -= w;
                pending_ws.pop_front();
            }
            if is_ws && pending_ws.is_empty() {
                continue;
            }
        }

        if is_ws {
            ws_width += sym_w;
            pending_ws.push_back(sym_w);
        } else {
            word_width += sym_w;
            pending_word_non_empty = true;
        }
        non_ws_prev = !is_ws;
    }

    if !pending_line_non_empty && !pending_word_non_empty && !pending_ws.is_empty() {
        emitted += 1;
    }
    if pending_line_non_empty || !pending_ws.is_empty() || pending_word_non_empty {
        emitted += 1;
    }
    emitted.max(1)
}

fn help_guide_max_scroll_for_area(lines: &[Line<'_>], help_area: Rect) -> u16 {
    let inner_w = help_area.width.saturating_sub(2).max(1);
    let inner_h = usize::from(help_area.height.saturating_sub(2).max(1));
    let visual_lines: usize = lines.iter().map(|l| wrapped_line_count_untrimmed(l, inner_w)).sum();
    visual_lines.saturating_sub(inner_h).min(u16::MAX as usize) as u16
}

/// 基于实际渲染视口尺寸计算 `HelpGuide` 的精确最大滚动行偏移（与渲染路径共用同一折行模型）
pub(crate) fn help_guide_max_scroll(
    lang: UiLang,
    keystore_dir: &Path,
    viewport_w: u16,
    viewport_h: u16,
) -> u16 {
    let help_area = centered_rect_min(86, 84, 72, 18, Rect::new(0, 0, viewport_w, viewport_h));
    let lines = help_guide_lines(lang, keystore_dir);
    help_guide_max_scroll_for_area(&lines, help_area)
}

pub(super) fn render_help_guide_modal(frame: &mut Frame, app: &TuiApp, scroll: u16) {
    let help_area = centered_rect_min(86, 84, 72, 18, frame.area());
    frame.render_widget(Clear, help_area);

    let lines = help_guide_lines(app.lang, &app.keystore_dir);
    let max_scroll = help_guide_max_scroll_for_area(&lines, help_area);
    let clamped_scroll = scroll.min(max_scroll);

    let guide = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).style(Style::default().fg(Color::Cyan)).title(
            app.lang.pick(
                " 📖 YaCrypt File Guide — Roles, Secrecy & Cross-Machine (↑/↓/PgDn | Shift+L: 中文 | Esc: Close) ",
                " 📖 YaCrypt 文件全解 — 含义/受众/保密与跨电脑指南 (↑/↓/PgDn | Shift+L: EN | Esc: 关闭) ",
            ),
        ))
        .wrap(Wrap { trim: false })
        .scroll((clamped_scroll, 0));
    frame.render_widget(guide, help_area);
}
