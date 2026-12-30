//! Ratatui 界面渲染模块（主入口、无边框复制视图、顶栏/底栏与通用布局工具）

mod modals;
mod tabs;

pub(crate) use modals::help_guide_max_scroll;
pub(crate) use tabs::keyring_detail_max_scroll;

#[cfg(test)]
mod tests;

use crate::tui::app::{
    split_text_at_cursor, ActiveJobView, ActiveTab, BackgroundJobKind, ModalState, StatusKind,
    TuiApp,
};
use crate::tui::i18n::UiLang;
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph, Tabs, Wrap},
    Frame,
};
use yacrypt_core::{
    progress::ProgressStage,
    utils::{is_bidi_control, is_zero_width_or_invisible, sanitize_for_terminal},
};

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

    if let ModalState::PublicKeyCopyView {
        ref fingerprint,
        ref display_name,
        ref x25519_bech32,
        ref ed25519_bech32,
    } = app.modal
    {
        render_plain_copy_public_keys(
            frame,
            app.lang,
            fingerprint,
            display_name,
            x25519_bech32.as_deref(),
            ed25519_bech32.as_deref(),
        );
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

    if let Some(view) = app.active_job_view() {
        render_live_progress_overlay(frame, app.lang, &view);
    } else if let Some(ref busy_msg) = app.busy_message {
        render_busy_overlay(frame, app.lang, busy_msg);
    }
}

fn render_plain_copy_public_keys(
    frame: &mut Frame,
    lang: UiLang,
    fingerprint: &str,
    display_name: &str,
    x25519_bech32: Option<&str>,
    ed25519_bech32: Option<&str>,
) {
    let area = frame.area();
    frame.render_widget(Clear, area);
    let mut lines = vec![
        Line::from(Span::styled(
            lang.pick(
                "PLAIN-TEXT PUBLIC KEY COPY VIEW (Borderless — triple-click or drag any standalone key line below):",
                "纯文本无边框公钥复制视图（鼠标三击或划选下方独立公钥行即可完整复制，无 │ 边框干扰）：",
            ),
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(format!(
            "{} {}",
            lang.pick("Keypair:", "密钥对:"),
            sanitize_for_terminal(display_name)
        )),
        Line::from(""),
        Line::from(Span::styled(
            lang.pick(
                "X25519 Encryption Public Key (share with senders to encrypt files to you):",
                "X25519 加密公钥（发给他人用于向你加密 .pubenc 文件）：",
            ),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            x25519_bech32.unwrap_or(lang.pick("<Missing>", "<缺失>")),
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(
            lang.pick(
                "Ed25519 Verifying Public Key (share with recipients to verify your signatures):",
                "Ed25519 验签公钥（发给接收方用于验证你的数字签名）：",
            ),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            ed25519_bech32.unwrap_or(lang.pick("<Missing>", "<缺失>")),
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(
            lang.pick("SHA-256 Identity Fingerprint:", "SHA-256 身份指纹:"),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::from(fingerprint.to_string()),
        Line::from(""),
        Line::from(lang.pick(
            "Press [y], [Enter], or [Esc] to return to [1] Keyring.",
            "按 [y]、[Enter] 或 [Esc] 返回 [1] 密钥环。",
        )),
    ];
    let _ = &mut lines;
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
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
    ];
    if !fingerprint.is_empty() {
        lines.push(Line::from(format!(
            "{} {}",
            app.lang.pick("Key Fingerprint:", "密钥指纹:"),
            fingerprint
        )));
        lines.push(Line::from(""));
    }
    lines.extend([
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
    ]);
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

fn stage_pipeline_for_job(
    kind: BackgroundJobKind,
) -> &'static [(ProgressStage, &'static str, &'static str)] {
    match kind {
        BackgroundJobKind::DecryptPubenc => &[
            (ProgressStage::DerivingKey, "Argon2id Unlock", "Argon2id 解锁"),
            (ProgressStage::Decrypting, "Stream Decrypt", "流式解密"),
            (ProgressStage::Verifying, "Verify CTX & Ed25519", "校验 CTX 与 Ed25519 签名"),
            (ProgressStage::Committing, "Atomic Publish", "原子发布"),
        ],
        BackgroundJobKind::DecryptPubencExtract => &[
            (ProgressStage::DerivingKey, "Argon2id Unlock", "Argon2id 解锁"),
            (ProgressStage::Decrypting, "Stream Decrypt", "流式解密"),
            (ProgressStage::Verifying, "Verify CTX & Ed25519", "校验 CTX 与 Ed25519 签名"),
            (ProgressStage::Extracting, "Safe Extract", "安全解包"),
        ],
        BackgroundJobKind::DecryptSymmetric => &[
            (ProgressStage::DerivingKey, "Argon2id KDF", "Argon2id 派生"),
            (ProgressStage::Decrypting, "Stream Decrypt", "流式解密"),
            (ProgressStage::Verifying, "Verify CTX", "校验 CTX 承诺"),
            (ProgressStage::Committing, "Atomic Publish", "原子发布"),
        ],
        BackgroundJobKind::DecryptSymmetricExtract => &[
            (ProgressStage::DerivingKey, "Argon2id KDF", "Argon2id 派生"),
            (ProgressStage::Decrypting, "Stream Decrypt", "流式解密"),
            (ProgressStage::Verifying, "Verify CTX", "校验 CTX 承诺"),
            (ProgressStage::Extracting, "Safe Extract", "安全解包"),
        ],
        BackgroundJobKind::EncryptSymmetric | BackgroundJobKind::EncryptNewKeypair => &[
            (ProgressStage::DerivingKey, "Argon2id KDF", "Argon2id 派生"),
            (ProgressStage::Encrypting, "Stream Encrypt", "流式加密"),
            (ProgressStage::Padding, "Padme Padding", "长度混淆填充"),
            (ProgressStage::Committing, "Sync Output", "落盘同步"),
        ],
        BackgroundJobKind::EncryptPubenc => &[
            (ProgressStage::DerivingKey, "Key Prep", "密钥准备"),
            (ProgressStage::Encrypting, "Stream Encrypt", "流式加密"),
            (ProgressStage::Padding, "Padme Padding", "长度混淆填充"),
            (ProgressStage::Committing, "Sync Output", "落盘同步"),
        ],
        BackgroundJobKind::GenerateKeypair
        | BackgroundJobKind::KeyExport
        | BackgroundJobKind::ChangeKeyPassword
        | BackgroundJobKind::VerifyKeypair => {
            &[(ProgressStage::DerivingKey, "Argon2id KDF & Key Check", "Argon2id 密钥派生与核验")]
        }
    }
}

fn render_live_progress_overlay(frame: &mut Frame, lang: UiLang, view: &ActiveJobView) {
    let area = centered_rect_min(92, 60, 78, 14, frame.area());
    frame.render_widget(Clear, area);
    let inner_w = area.width.saturating_sub(2) as usize;
    let inner_h = area.height.saturating_sub(2);

    let pipeline = stage_pipeline_for_job(view.kind);
    let active_idx = pipeline.iter().position(|(s, _, _)| *s == view.progress.stage).unwrap_or(0);
    let mut stage_spans: Vec<Span<'static>> = vec![Span::raw("  ")];
    for (idx, (_, en, zh)) in pipeline.iter().enumerate() {
        if idx > 0 {
            stage_spans.push(Span::styled(" → ", Style::default().fg(Color::DarkGray)));
        }
        let label = match lang {
            UiLang::En => *en,
            UiLang::Zh => *zh,
        };
        let style = if idx < active_idx {
            Style::default().fg(Color::Green)
        } else if idx == active_idx {
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::DarkGray)
        };
        stage_spans.push(Span::styled(label, style));
    }

    let progress_line = if view.progress.total_bytes > 0
        && matches!(
            view.progress.stage,
            ProgressStage::Encrypting | ProgressStage::Decrypting | ProgressStage::Extracting
        ) {
        let clamped = view.progress.processed_bytes.min(view.progress.total_bytes);
        let pct = ((clamped as u128 * 100) / view.progress.total_bytes as u128) as usize;
        let secs = view.transfer_elapsed.as_secs_f64();
        let rate = if secs >= 0.05 && clamped > 0 {
            format!("  {}/s", format_bytes((clamped as f64 / secs) as u64))
        } else {
            String::new()
        };
        let stats_suffix = format!(
            " {:>3}% ({} / {}){}",
            pct,
            format_bytes(clamped),
            format_bytes(view.progress.total_bytes),
            rate
        );
        // 按视口内宽动态缩放进度条宽度，确保 80×24 终端下单行完整展示且不折行挤出底部取消提示
        let bar_width = inner_w.saturating_sub(4 + stats_suffix.len()).clamp(10, 24);
        let filled = (pct * bar_width) / 100;
        let bar = format!("{}{}", "█".repeat(filled), "░".repeat(bar_width - filled));
        Line::from(Span::styled(
            format!("  [{}]{}", bar, stats_suffix),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        ))
    } else {
        Line::from(Span::styled(
            format!(
                "  {} ({:.1}s)",
                lang.pick(
                    "Running memory-hard KDF / cryptographic verification...",
                    "正在执行高内存 KDF 或密码学完整性校验...",
                ),
                view.elapsed.as_secs_f64()
            ),
            Style::default().fg(Color::Cyan),
        ))
    };

    let cancel_line = if view.cancel_requested {
        Line::from(Span::styled(
            lang.pick(
                "  ⏳ Cancelling safely — cleaning temporary files & zeroizing secrets...",
                "  ⏳ 正在安全取消 — 清理暂存文件并擦除敏感内存...",
            ),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        ))
    } else {
        Line::from(lang.pick(
            "  Press [Esc] to safely cancel (temp files cleaned & keys zeroized).",
            "  按 [Esc] 可随时安全取消（自动清理暂存文件并擦除敏感内存）。",
        ))
    };

    let compact = inner_h <= 12;
    let mut lines = Vec::with_capacity(8);
    if !compact {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled(
        format!("  {}", sanitize_for_terminal(&view.message)),
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(""));
    lines.push(Line::from(stage_spans));
    if !compact {
        lines.push(Line::from(""));
    }
    lines.push(progress_line);
    lines.push(Line::from(""));
    lines.push(cancel_line);

    let block = Paragraph::new(lines)
        .block(
            Block::default().borders(Borders::ALL).style(Style::default().fg(Color::Yellow)).title(
                lang.pick(" ⏳ Cryptographic Operation In Progress ", " ⏳ 正在执行密码学运算 "),
            ),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(block, area);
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

/// 将处于编辑态的单行文本按光标拆分为终端安全 `Span` 列表，并以反色高亮光标所在字符（不插入伪字符污染正文）
pub(super) fn editable_text_spans(
    text: &str,
    cursor_from_end: usize,
    base_style: Style,
) -> Vec<Span<'static>> {
    let (before, at_cursor, after) = split_text_at_cursor(text, cursor_from_end);
    let cursor_style = base_style.add_modifier(Modifier::REVERSED);
    let mut spans = Vec::with_capacity(3);
    if !before.is_empty() {
        spans.push(Span::styled(sanitize_for_terminal(before), base_style));
    }
    match at_cursor {
        Some(ch) => {
            let mut buf = [0u8; 4];
            let s = ch.encode_utf8(&mut buf);
            spans.push(Span::styled(sanitize_for_terminal(s), cursor_style));
        }
        None => {
            spans.push(Span::styled(" ".to_string(), cursor_style));
        }
    }
    if !after.is_empty() {
        spans.push(Span::styled(sanitize_for_terminal(after), base_style));
    }
    spans
}

pub(super) fn push_modal_error<'a>(lines: &mut Vec<Line<'a>>, modal_error: &Option<String>) {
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
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{} B", bytes)
    } else if b < MIB {
        format!("{:.1} KiB", b / KIB)
    } else if b < GIB {
        format!("{:.2} MiB", b / MIB)
    } else {
        format!("{:.2} GiB", b / GIB)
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
