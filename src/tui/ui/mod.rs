//! Ratatui 界面渲染模块（主入口、无边框复制视图、顶栏/底栏与通用布局工具）

mod modals;
mod tabs;

pub(crate) use modals::help_guide_max_scroll;

#[cfg(test)]
mod tests;

use crate::tui::app::{ActiveTab, ModalState, StatusKind, TuiApp};
use crate::tui::i18n::UiLang;
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph, Tabs, Wrap},
    Frame,
};
use yacrypt_core::utils::{is_bidi_control, is_zero_width_or_invisible, sanitize_for_terminal};

pub fn render(frame: &mut Frame, app: &TuiApp) {
    // 无边框纯文本复制视图：整屏清空且不绘制任何 `│` 边框字符，杜绝窄屏复制混入边框符
    if let ModalState::GeneratedPasswordDisplay {
        ref fingerprint,
        confirmed_saved,
        plain_copy_mode: true,
    } = app.modal
    {
        render_plain_copy_backup_password(frame, app, fingerprint, confirmed_saved);
        return;
    }

    if app.active_tab == ActiveTab::Password
        && app.pw_plain_copy_mode
        && app.modal == ModalState::None
    {
        if let Some(ref pw) = app.generated_password {
            render_plain_copy_generated_password(frame, app, pw.as_str());
            return;
        }
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(12), Constraint::Length(3)])
        .split(frame.area());

    render_header(frame, app, chunks[0]);

    match app.active_tab {
        ActiveTab::Keyring => tabs::render_keyring_tab(frame, app, chunks[1]),
        ActiveTab::Encrypt => tabs::render_encrypt_tab(frame, app, chunks[1]),
        ActiveTab::Decrypt => tabs::render_decrypt_tab(frame, app, chunks[1]),
        ActiveTab::Password => tabs::render_password_tab(frame, app, chunks[1]),
    }

    render_footer(frame, app, chunks[2]);

    if app.modal != ModalState::None {
        modals::render_modal(frame, app);
    }

    if let Some(ref busy_msg) = app.busy_message {
        render_busy_overlay(frame, app.lang, busy_msg);
    }
}

fn render_plain_copy_backup_password(
    frame: &mut Frame,
    app: &TuiApp,
    fingerprint: &str,
    confirmed_saved: bool,
) {
    let area = frame.area();
    frame.render_widget(Clear, area);
    let pw_str = app.one_time_backup_pass.as_ref().map(|s| s.as_str()).unwrap_or("");
    let mut lines = vec![
        Line::from(Span::styled(
            app.lang.pick(
                "PLAIN-TEXT COPY VIEW (Borderless — select/drag or triple-click the password line below):",
                "纯文本无边框复制视图（鼠标划选或三击下方口令行即可完整复制）：",
            ),
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(
            pw_str,
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(format!(
            "{} {}",
            app.lang.pick("Key Fingerprint:", "密钥指纹:"),
            fingerprint
        )),
        Line::from(""),
        Line::from(format!(
            "{} {}",
            if confirmed_saved { "[x]" } else { "[ ]" },
            app.lang.pick(
                "Saved confirmation checkbox (press [Space] to toggle)",
                "已保存确认勾选框（按 [空格] 切换）",
            ),
        )),
        Line::from(app.lang.pick(
            "Press [p] or [Esc] to return to bordered dialog, or [Enter] (once checked) to wipe & close.",
            "按 [p] 或 [Esc] 返回带边框弹窗；勾选后按 [Enter] 清零内存并关闭。",
        )),
    ];
    if let Some(ref enc_file) = app.backup_modal_encrypted_file {
        lines.push(Line::from(format!(
            "{} {}",
            app.lang.pick("Encrypted Output:", "加密输出文件:"),
            sanitize_for_terminal(&enc_file.display().to_string())
        )));
    }
    if let Some(ref err) = app.modal_error {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            sanitize_for_terminal(err),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )));
    }
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

fn render_plain_copy_generated_password(frame: &mut Frame, app: &TuiApp, pw_str: &str) {
    let area = frame.area();
    frame.render_widget(Clear, area);
    let lines = vec![
        Line::from(Span::styled(
            app.lang.pick(
                "PLAIN-TEXT COPY VIEW (Borderless — select/drag or triple-click the password line below):",
                "纯文本无边框复制视图（鼠标划选或三击下方口令行即可完整复制，无 │ 边框干扰）：",
            ),
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(
            pw_str,
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(app.lang.pick(
            "Press [p], [Enter], or [Esc] to return to bordered view, or [c] to wipe password from memory.",
            "按 [p]、[Enter] 或 [Esc] 返回常规视图，或按 [c] 立即从内存擦除口令。",
        )),
    ];
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

fn render_busy_overlay(frame: &mut Frame, lang: UiLang, msg: &str) {
    let area = centered_rect(64, 24, frame.area());
    frame.render_widget(Clear, area);
    let lines = vec![
        Line::from(""),
        Line::from(Span::styled(
            format!("  {}", sanitize_for_terminal(msg)),
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(lang.pick(
            "  Memory-hard Argon2id KDF in progress — queued keystrokes will be safely drained.",
            "  正在执行高内存耗时 Argon2id 密钥派生，期间按键输入将被安全排空。",
        )),
    ];
    let block = Paragraph::new(lines)
        .block(
            Block::default().borders(Borders::ALL).style(Style::default().fg(Color::Yellow)).title(
                lang.pick(" ⏳ Cryptographic Operation In Progress ", " ⏳ 正在执行密码学运算 "),
            ),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(block, area);
}

fn render_header(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let raw_titles = match app.lang {
        UiLang::En => {
            ["[1] 🔑 Keyring", "[2] 🔒 Encrypt", "[3] 🔓 Decrypt & Verify", "[4] 🎲 Password Gen"]
        }
        UiLang::Zh => {
            ["[1] 🔑 密钥环", "[2] 🔒 文件加密", "[3] 🔓 解密与验签", "[4] 🎲 强口令生成"]
        }
    };
    let titles = raw_titles
        .iter()
        .map(|t| Line::from(Span::styled(*t, Style::default().fg(Color::Cyan))))
        .collect::<Vec<_>>();

    let tabs = Tabs::new(titles)
        .block(Block::default().borders(Borders::ALL).title(app.lang.pick(
            " YaCrypt Security Workbench (Tab/1-4 | ?: Guide | Shift+L: 中文 | q: Quit) ",
            " YaCrypt 安全工作台 (Tab/1-4 | ?: 文件说明 | Shift+L: EN | q: 退出) ",
        )))
        .select(app.active_tab.index())
        .highlight_style(
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        );

    frame.render_widget(tabs, area);
}

fn render_footer(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let color = match app.status_kind {
        StatusKind::Info => Color::Cyan,
        StatusKind::Success => Color::Green,
        StatusKind::Warning => Color::Yellow,
        StatusKind::Error => Color::Red,
    };

    let status = Paragraph::new(Line::from(Span::styled(
        format!(" {}", sanitize_for_terminal(&app.status_msg)),
        Style::default().fg(color).add_modifier(Modifier::BOLD),
    )))
    .block(Block::default().borders(Borders::ALL).title(app.lang.pick(" Status ", " 状态 ")));
    frame.render_widget(status, area);
}

pub(super) fn pad_display_width(text: &str, target_cols: usize) -> String {
    let w = Line::from(text).width();
    if w >= target_cols {
        text.to_string()
    } else {
        format!("{}{}", text, " ".repeat(target_cols - w))
    }
}

pub(super) fn push_modal_error(lines: &mut Vec<Line<'static>>, modal_error: &Option<String>) {
    if let Some(ref err) = modal_error {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("  {}", sanitize_for_terminal(err)),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )));
    }
}

/// 将单行展示文本清洗为终端安全形式：控制字符折叠为空格，BiDi 与非 ZWJ 零宽欺骗符显式转义，
/// 同时保留 Emoji ZWJ（U+200D）避免破坏组合表情文件名显示。
pub(super) fn file_browser_single_line(text: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_control() {
            out.push(' ');
        } else if is_bidi_control(ch) || (is_zero_width_or_invisible(ch) && ch != '\u{200D}') {
            let _ = write!(out, "\\u{{{:04x}}}", ch as u32);
        } else {
            out.push(ch);
        }
    }
    out
}

pub(super) fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{} B", bytes)
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

pub(super) fn centered_rect_min(
    percent_x: u16,
    percent_y: u16,
    min_w: u16,
    min_h: u16,
    r: Rect,
) -> Rect {
    let target_w =
        ((u32::from(r.width) * u32::from(percent_x) / 100) as u16).max(min_w).min(r.width);
    let target_h =
        ((u32::from(r.height) * u32::from(percent_y) / 100) as u16).max(min_h).min(r.height);
    let x = r.x + r.width.saturating_sub(target_w) / 2;
    let y = r.y + r.height.saturating_sub(target_h) / 2;
    Rect { x, y, width: target_w, height: target_h }
}

pub(super) fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}
