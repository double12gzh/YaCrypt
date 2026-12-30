//! 表单与口令类模态弹窗渲染

use super::focus_style;
use crate::tui::app::TuiApp;
use crate::tui::i18n::UiLang;
use crate::tui::ui::{
    centered_rect, centered_rect_min, editable_text_spans, pad_display_width, push_modal_error,
};
use ratatui::{
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph, Wrap},
    Frame,
};
use yacrypt_core::{
    constants::MIN_PASSWORD_LENGTH, keystore::default_bundle_output_path,
    utils::sanitize_for_terminal,
};

fn password_length_badge(char_len: usize, lang: UiLang) -> Span<'static> {
    if char_len == 0 {
        Span::styled(
            match lang {
                UiLang::En => format!("0/{} chars", MIN_PASSWORD_LENGTH),
                UiLang::Zh => format!("0/{} 字符", MIN_PASSWORD_LENGTH),
            },
            Style::default().fg(Color::DarkGray),
        )
    } else if char_len < MIN_PASSWORD_LENGTH {
        Span::styled(
            match lang {
                UiLang::En => format!("{}/{} chars", char_len, MIN_PASSWORD_LENGTH),
                UiLang::Zh => format!("{}/{} 字符", char_len, MIN_PASSWORD_LENGTH),
            },
            Style::default().fg(Color::Yellow),
        )
    } else {
        Span::styled(
            match lang {
                UiLang::En => format!("{} chars ✓", char_len),
                UiLang::Zh => format!("{} 字符 ✓", char_len),
            },
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
        )
    }
}

fn confirm_password_badge(
    primary: &str,
    confirm: &str,
    cf_chars: usize,
    lang: UiLang,
) -> Span<'static> {
    if cf_chars == 0 {
        return password_length_badge(0, lang);
    }
    if cf_chars >= MIN_PASSWORD_LENGTH && confirm == primary {
        Span::styled(
            match lang {
                UiLang::En => format!("{} chars ✓", cf_chars),
                UiLang::Zh => format!("{} 字符 ✓", cf_chars),
            },
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
        )
    } else if cf_chars < MIN_PASSWORD_LENGTH {
        Span::styled(
            match lang {
                UiLang::En => format!("{}/{} chars", cf_chars, MIN_PASSWORD_LENGTH),
                UiLang::Zh => format!("{}/{} 字符", cf_chars, MIN_PASSWORD_LENGTH),
            },
            Style::default().fg(Color::Yellow),
        )
    } else {
        Span::styled(
            match lang {
                UiLang::En => format!("{} chars ≠", cf_chars),
                UiLang::Zh => format!("{} 字符 ≠", cf_chars),
            },
            Style::default().fg(Color::Yellow),
        )
    }
}

/// 构造口令输入行：显隐态直接借用 `Zeroizing<String>` 切片，绝不在堆上拷贝未清零明文副本
#[allow(clippy::too_many_arguments)]
fn password_input_line<'a>(
    focus_field: usize,
    idx: usize,
    label: &str,
    label_width: usize,
    secret: &'a str,
    reveal: bool,
    badge: Option<Span<'static>>,
) -> Line<'a> {
    let style = focus_style(focus_field, idx);
    let mut spans = vec![Span::styled(
        format!(
            "  {} {} ",
            if focus_field == idx { "▶" } else { " " },
            pad_display_width(label, label_width),
        ),
        style,
    )];
    if reveal {
        spans.push(Span::styled(secret, style));
    } else {
        spans.push(Span::styled("*".repeat(secret.chars().count()), style));
    }
    if let Some(b) = badge {
        spans.push(Span::raw("  "));
        spans.push(b);
    }
    Line::from(spans)
}

fn editable_modal_field_line(
    focus_field: usize,
    idx: usize,
    label: &str,
    label_width: usize,
    value: &str,
    placeholder: String,
    cursor_from_end: usize,
) -> Line<'static> {
    let active = focus_field == idx;
    let style = focus_style(focus_field, idx);
    let mut spans = vec![Span::styled(
        format!("  {} {} ", if active { "▶" } else { " " }, pad_display_width(label, label_width)),
        style,
    )];
    if active {
        if value.is_empty() {
            spans.push(Span::styled(" ".to_string(), style.add_modifier(Modifier::REVERSED)));
            spans.push(Span::styled(
                format!(" {}", placeholder),
                Style::default().fg(Color::DarkGray),
            ));
        } else {
            spans.extend(editable_text_spans(value, cursor_from_end, style));
        }
    } else if value.is_empty() {
        spans.push(Span::styled(placeholder, style));
    } else {
        spans.push(Span::styled(sanitize_for_terminal(value), style));
    }
    Line::from(spans)
}

pub(super) fn render_password_prompt_modal(frame: &mut Frame, app: &TuiApp, title: &str) {
    let area = centered_rect(68, 56, frame.area());
    frame.render_widget(Clear, area);
    let masked = "*".repeat(app.password_buf.chars().count());
    let mut lines = vec![
        Line::from(""),
        Line::from(app.lang.pick(
            "  Enter password (Zeroizing buffer; Ctrl+U clears, Esc cancels):",
            "  请输入口令（Zeroizing 安全缓冲；Ctrl+U 清空，Esc 取消）：",
        )),
        Line::from(""),
        Line::from(Span::styled(
            format!("  > {}_", masked),
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(app.lang.pick(
            "  Press [Enter] to confirm, [Ctrl+U] to wipe input, or [Esc] to cancel.",
            "  按 [Enter] 确认，[Ctrl+U] 清空输入，[Esc] 取消操作。",
        )),
    ];
    push_modal_error(&mut lines, &app.modal_error);
    let block = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .style(Style::default().fg(Color::Cyan))
                .title(format!(" 🔐 {} ", sanitize_for_terminal(title))),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(block, area);
}

pub(super) fn render_symmetric_password_modal(frame: &mut Frame, app: &TuiApp, focus_field: usize) {
    let area = centered_rect_min(74, 62, 68, 15, frame.area());
    frame.render_widget(Clear, area);
    let pw_chars = app.password_buf.chars().count();
    let cf_chars = app.confirm_buf.chars().count();
    let reveal_tag = if app.modal_password_reveal {
        app.lang.pick(" [👁️ Shown]", " [👁️ 明文可见]")
    } else {
        ""
    };
    let mut lines = vec![
        Line::from(format!(
            "{}{}",
            app.lang.pick(
                "  Symmetric SGPGv3 (↑/↓: Move | Ctrl+R: Show/Hide | Ctrl+G: Auto-Gen | Esc)",
                "  纯口令对称 SGPGv3（↑/↓ 切换 | Ctrl+R 显隐 | Ctrl+G 一键强口令 | Esc）",
            ),
            reveal_tag
        )),
        Line::from(""),
        password_input_line(
            focus_field,
            0,
            app.lang.pick("Encryption Password (>=12 chars):", "加密口令（至少 12 位字符）:"),
            34,
            app.password_buf.as_str(),
            app.modal_password_reveal,
            Some(password_length_badge(pw_chars, app.lang)),
        ),
        password_input_line(
            focus_field,
            1,
            app.lang.pick("Confirm Password:", "确认加密口令:"),
            34,
            app.confirm_buf.as_str(),
            app.modal_password_reveal,
            Some(confirm_password_badge(
                app.password_buf.as_str(),
                app.confirm_buf.as_str(),
                cf_chars,
                app.lang,
            )),
        ),
        Line::from(""),
        Line::from(Span::styled(
            format!(
                "  {} {}",
                if focus_field == 2 { "▶" } else { " " },
                app.lang.pick(
                    "[ 🔐 Derive Argon2id Key & Encrypt (.enc) ]",
                    "[ 🔐 派生 Argon2id 密钥并执行对称加密 (.enc) ]",
                ),
            ),
            focus_style(focus_field, 2),
        )),
        Line::from(Span::styled(
            format!(
                "  {} {}",
                if focus_field == 3 { "▶" } else { " " },
                app.lang.pick(
                    "[ 🎲 Auto-Generate 64-Char Strong Password & Encrypt (Ctrl+G) ]",
                    "[ 🎲 一键生成 64 位高熵强口令并加密 (.enc) (Ctrl+G) ]",
                ),
            ),
            focus_style(focus_field, 3),
        )),
    ];
    push_modal_error(&mut lines, &app.modal_error);
    let block = Paragraph::new(lines)
        .block(
            Block::default().borders(Borders::ALL).style(Style::default().fg(Color::Cyan)).title(
                app.lang.pick(
                    " 🔐 Confirm Symmetric Encryption Password ",
                    " 🔐 设置纯口令对称加密口令 ",
                ),
            ),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(block, area);
}

pub(super) fn render_new_keypair_modal(
    frame: &mut Frame,
    app: &TuiApp,
    for_encrypt: bool,
    auto_generate: bool,
    focus_field: usize,
) {
    let area = centered_rect_min(72, 60, 68, 16, frame.area());
    frame.render_widget(Clear, area);
    let title = if for_encrypt {
        app.lang.pick("Generate Keypair & Encrypt File", "生成新密钥对并加密文件")
    } else {
        app.lang.pick(
            "Generate New Protected Keypair (Ed25519 + X25519)",
            "新建受口令保护的密钥对 (Ed25519 + X25519)",
        )
    };
    let pw_chars = app.password_buf.chars().count();
    let cf_chars = app.confirm_buf.chars().count();
    let auto_placeholder = app.lang.pick("<auto-generated>", "<自动高熵生成>");
    let reveal_tag = if !auto_generate && app.modal_password_reveal {
        app.lang.pick(" [👁️ Shown]", " [👁️ 明文可见]")
    } else {
        ""
    };
    let pw_line = if auto_generate {
        Line::from(Span::styled(
            format!(
                "  {} {} {}",
                if focus_field == 1 { "▶" } else { " " },
                pad_display_width(
                    app.lang.pick("Backup Password (>=12 chars):", "私钥备份口令（>=12 字符）:"),
                    31
                ),
                auto_placeholder
            ),
            Style::default().fg(Color::DarkGray),
        ))
    } else {
        password_input_line(
            focus_field,
            1,
            app.lang.pick("Backup Password (>=12 chars):", "私钥备份口令（>=12 字符）:"),
            31,
            app.password_buf.as_str(),
            app.modal_password_reveal,
            Some(password_length_badge(pw_chars, app.lang)),
        )
    };
    let cf_line = if auto_generate {
        Line::from(Span::styled(
            format!(
                "  {} {} {}",
                if focus_field == 2 { "▶" } else { " " },
                pad_display_width(app.lang.pick("Confirm Password:", "确认备份口令:"), 31),
                auto_placeholder
            ),
            Style::default().fg(Color::DarkGray),
        ))
    } else {
        password_input_line(
            focus_field,
            2,
            app.lang.pick("Confirm Password:", "确认备份口令:"),
            31,
            app.confirm_buf.as_str(),
            app.modal_password_reveal,
            Some(confirm_password_badge(
                app.password_buf.as_str(),
                app.confirm_buf.as_str(),
                cf_chars,
                app.lang,
            )),
        )
    };
    let mut lines = vec![
        Line::from(format!(
            "{}{}",
            app.lang.pick(
                "  ↑/↓/Tab: Move | Space: Auto-Gen | Ctrl+R: Show/Hide | Ctrl+U: Clear | Esc",
                "  ↑/↓/Tab 切换 | 空格 切换自动强口令 | Ctrl+R 显隐 | Ctrl+U 清空 | Esc",
            ),
            reveal_tag
        )),
        Line::from(""),
        Line::from(Span::styled(
            format!(
                "  {} {}: {}",
                if focus_field == 0 { "▶" } else { " " },
                app.lang.pick(
                    "Auto-generate 48-byte random backup password",
                    "自动生成 48 字节高熵随机私钥备份口令",
                ),
                if auto_generate {
                    app.lang.pick("[x] Yes", "[x] 是（推荐）")
                } else {
                    app.lang.pick("[ ] No (User-defined password)", "[ ] 否（手动输入口令）")
                }
            ),
            focus_style(focus_field, 0),
        )),
        pw_line,
        cf_line,
        editable_modal_field_line(
            focus_field,
            3,
            app.lang.pick("Local Label (optional):", "本机别名（可选，仅本地）:"),
            31,
            &app.label_input_buf,
            app.lang
                .pick("<none — stored only in 0600 labels.tsv>", "<留空 — 仅存本机 0600 索引>")
                .to_string(),
            app.text_cursor_from_end,
        ),
        Line::from(""),
        Line::from(Span::styled(
            format!(
                "  {} {}",
                if focus_field == 4 { "▶" } else { " " },
                app.lang.pick(
                    "[ 🔐 Generate & Encrypt Keys (Argon2id 64 MiB) ]",
                    "[ 🔐 生成并加密存储密钥对 (Argon2id 64 MiB) ]",
                ),
            ),
            focus_style(focus_field, 4),
        )),
    ];
    push_modal_error(&mut lines, &app.modal_error);

    let block = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .style(Style::default().fg(Color::Cyan))
                .title(format!(" {} ", title)),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(block, area);
}

pub(super) fn render_change_key_password_modal(
    frame: &mut Frame,
    app: &TuiApp,
    display_name: &str,
    focus_field: usize,
) {
    let area = centered_rect_min(72, 60, 68, 16, frame.area());
    frame.render_widget(Clear, area);
    let new_chars = app.password_buf.chars().count();
    let cf_chars = app.confirm_buf.chars().count();
    let safe_disp = sanitize_for_terminal(display_name);
    let reveal_tag = if app.modal_password_reveal {
        app.lang.pick(" [👁️ Shown]", " [👁️ 明文可见]")
    } else {
        ""
    };
    let mut lines = vec![
        Line::from(match app.lang {
            UiLang::En => {
                format!("  Rotate Ed25519 + X25519 Backup Password for {}:", safe_disp)
            }
            UiLang::Zh => {
                format!("  同步轮换 {} 的 Ed25519 + X25519 私钥备份口令：", safe_disp)
            }
        }),
        Line::from(format!(
            "{}{}",
            app.lang.pick(
                "  ↑/↓/Tab: Move | Ctrl+R: Show/Hide | Ctrl+U: Clear | Esc: Cancel",
                "  ↑/↓/Tab 切换 | Ctrl+R 切换明文显隐 | Ctrl+U 清空 | Esc 取消",
            ),
            reveal_tag
        )),
        Line::from(""),
        password_input_line(
            focus_field,
            0,
            app.lang.pick("Current Password:", "当前备份口令:"),
            30,
            app.old_password_buf.as_str(),
            app.modal_password_reveal,
            None,
        ),
        password_input_line(
            focus_field,
            1,
            app.lang.pick("New Password (>=12 chars):", "新口令（至少 12 位）:"),
            30,
            app.password_buf.as_str(),
            app.modal_password_reveal,
            Some(password_length_badge(new_chars, app.lang)),
        ),
        password_input_line(
            focus_field,
            2,
            app.lang.pick("Confirm New Password:", "确认新口令:"),
            30,
            app.confirm_buf.as_str(),
            app.modal_password_reveal,
            Some(confirm_password_badge(
                app.password_buf.as_str(),
                app.confirm_buf.as_str(),
                cf_chars,
                app.lang,
            )),
        ),
        Line::from(""),
        Line::from(Span::styled(
            format!(
                "  {} {}",
                if focus_field == 3 { "▶" } else { " " },
                app.lang.pick("[ 🔄 Re-Encrypt Both Private Keys ]", "[ 🔄 重新加密两份私钥备份 ]"),
            ),
            focus_style(focus_field, 3),
        )),
    ];
    push_modal_error(&mut lines, &app.modal_error);
    let block = Paragraph::new(lines)
        .block(
            Block::default().borders(Borders::ALL).style(Style::default().fg(Color::Cyan)).title(
                app.lang.pick(" 🔄 Rotate Keypair Backup Password ", " 🔄 轮换私钥备份口令 "),
            ),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(block, area);
}

pub(super) fn render_set_key_label_modal(frame: &mut Frame, app: &TuiApp, display_name: &str) {
    let area = centered_rect(68, 56, frame.area());
    frame.render_widget(Clear, area);
    let safe_disp = sanitize_for_terminal(display_name);
    let edit_style = Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD);
    let mut input_spans = vec![Span::styled("  > ", edit_style)];
    input_spans.extend(editable_text_spans(
        &app.label_input_buf,
        app.text_cursor_from_end,
        edit_style,
    ));
    let mut lines = vec![
        Line::from(match app.lang {
            UiLang::En => format!("  Assign local petname/alias for {}:", safe_disp),
            UiLang::Zh => format!("  为密钥 {} 设置本机识别别名：", safe_disp),
        }),
        Line::from(app.lang.pick(
            "  (Stored ONLY in local 0600 labels.tsv — never written to ciphertexts)",
            "  (仅保存在本机 0600 labels.tsv 中 — 绝不写入任何加密密文)",
        )),
        Line::from(""),
        Line::from(input_spans),
        Line::from(""),
        Line::from(app.lang.pick(
            "  ←/→/Home/End/Del/Ctrl+W/Ctrl+U | Empty+Enter clears label | Esc cancels.",
            "  ←/→/Home/End/Del/Ctrl+W/Ctrl+U 编辑 | 留空按 Enter 清除别名 | Esc 取消。",
        )),
    ];
    push_modal_error(&mut lines, &app.modal_error);
    let block = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .style(Style::default().fg(Color::Cyan))
                .title(app.lang.pick(" 🏷️  Local Key Label ", " 🏷️  本机密钥别名 ")),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(block, area);
}

pub(super) fn render_export_key_bundle_modal(
    frame: &mut Frame,
    app: &TuiApp,
    fingerprint: &str,
    display_name: &str,
    output_path: &str,
    force: bool,
    focus_field: usize,
) {
    let area = centered_rect_min(74, 62, 66, 15, frame.area());
    frame.render_widget(Clear, area);
    let pw_mask = "*".repeat(app.password_buf.chars().count());
    let default_name = default_bundle_output_path(fingerprint);
    let default_placeholder = match app.lang {
        UiLang::En => format!("<default: ./{}>", default_name.display()),
        UiLang::Zh => format!("<默认: ./{}>", default_name.display()),
    };
    let safe_disp = sanitize_for_terminal(display_name);
    let mut lines = vec![
        Line::from(match app.lang {
            UiLang::En => {
                format!("  Export Ed25519 self-signed public key bundle for {}:", safe_disp)
            }
            UiLang::Zh => {
                format!("  导出 {} 的 Ed25519 自签名合并公钥包（含双公钥，不含私钥）：", safe_disp)
            }
        }),
        Line::from(app.lang.pick(
            "  ↑/↓/Tab: Move | Ctrl+O: Browse Output | Space: Toggle Overwrite | Esc: Cancel",
            "  ↑/↓/Tab 切换 | Ctrl+O 浏览输出路径 | 空格 切换覆盖 | Ctrl+U 清空 | Esc 取消",
        )),
        Line::from(""),
        editable_modal_field_line(
            focus_field,
            0,
            app.lang.pick("Output File (opt):", "输出路径（可选）:"),
            26,
            output_path,
            default_placeholder,
            app.text_cursor_from_end,
        ),
        Line::from(Span::styled(
            format!(
                "  {} {} {}",
                if focus_field == 1 { "▶" } else { " " },
                pad_display_width(app.lang.pick("Ed25519 Key Password:", "Ed25519 私钥口令:"), 26),
                pw_mask
            ),
            focus_style(focus_field, 1),
        )),
        Line::from(Span::styled(
            format!(
                "  {} {} {}",
                if focus_field == 2 { "▶" } else { " " },
                pad_display_width(app.lang.pick("Overwrite (--force):", "覆盖已有输出:"), 26),
                if force {
                    app.lang.pick("[x] Yes", "[x] 允许覆盖")
                } else {
                    app.lang.pick("[ ] No (Safe create_new)", "[ ] 否（安全禁止覆盖）")
                }
            ),
            focus_style(focus_field, 2),
        )),
        Line::from(""),
        Line::from(Span::styled(
            format!(
                "  {} {}",
                if focus_field == 3 { "▶" } else { " " },
                app.lang.pick(
                    "[ 📤 Sign & Export Public Key Bundle (.asc) ]",
                    "[ 📤 签名并导出合并公钥包 (.asc) ]",
                ),
            ),
            focus_style(focus_field, 3),
        )),
    ];
    push_modal_error(&mut lines, &app.modal_error);
    let block = Paragraph::new(lines)
        .block(
            Block::default().borders(Borders::ALL).style(Style::default().fg(Color::Cyan)).title(
                app.lang.pick(" 📤 Export Signed Public Key Bundle ", " 📤 导出自签名公钥包 "),
            ),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(block, area);
}

pub(super) fn render_import_key_bundle_modal(
    frame: &mut Frame,
    app: &TuiApp,
    bundle_path: &str,
    label: &str,
    force: bool,
    focus_field: usize,
) {
    let area = centered_rect_min(74, 62, 66, 15, frame.area());
    frame.render_widget(Clear, area);
    let mut lines = vec![
        Line::from(app.lang.pick(
            "  Verify Ed25519 self-signature & L-1 curve check, then import peer public keys:",
            "  验证对端 Ed25519 自签名绑定与 L-1 低阶点检查后导入本机密钥环：",
        )),
        Line::from(app.lang.pick(
            "  ↑/↓/Tab: Move | Ctrl+O: Browse Bundle | Space: Toggle Overwrite | Esc: Cancel",
            "  ↑/↓/Tab 切换 | Ctrl+O 浏览公钥包 | 空格 切换覆盖 | Ctrl+U 清空 | Esc 取消",
        )),
        Line::from(""),
        editable_modal_field_line(
            focus_field,
            0,
            app.lang.pick("Bundle File (.asc):", "公钥包文件 (.asc):"),
            26,
            bundle_path,
            app.lang
                .pick(
                    "<type path or press Ctrl+O: yacrypt_pubkey_*.asc>",
                    "<输入路径或按 Ctrl+O 浏览 yacrypt_pubkey_*.asc>",
                )
                .to_string(),
            app.text_cursor_from_end,
        ),
        editable_modal_field_line(
            focus_field,
            1,
            app.lang.pick("Local Label (opt):", "本机别名（可选）:"),
            26,
            label,
            app.lang
                .pick(
                    "<optional local alias in 0600 labels.tsv>",
                    "<可选本机别名，仅存 0600 labels.tsv>",
                )
                .to_string(),
            app.text_cursor_from_end,
        ),
        Line::from(Span::styled(
            format!(
                "  {} {} {}",
                if focus_field == 2 { "▶" } else { " " },
                pad_display_width(app.lang.pick("Overwrite (--force):", "覆盖已有公钥:"), 26),
                if force {
                    app.lang.pick("[x] Yes", "[x] 允许覆盖")
                } else {
                    app.lang.pick("[ ] No", "[ ] 否")
                }
            ),
            focus_style(focus_field, 2),
        )),
        Line::from(""),
        Line::from(Span::styled(
            format!(
                "  {} {}",
                if focus_field == 3 { "▶" } else { " " },
                app.lang.pick(
                    "[ 📥 Verify Self-Signature & Import Peer Bundle ]",
                    "[ 📥 验签并导入对端合并公钥包 ]",
                ),
            ),
            focus_style(focus_field, 3),
        )),
    ];
    push_modal_error(&mut lines, &app.modal_error);
    let block = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .style(Style::default().fg(Color::Cyan))
                .title(app.lang.pick(" 📥 Import Peer Public Key Bundle ", " 📥 导入对端公钥包 ")),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(block, area);
}

pub(super) fn render_generated_password_modal(
    frame: &mut Frame,
    app: &TuiApp,
    fingerprint: &str,
    confirmed_saved: bool,
) {
    let pw_area = centered_rect_min(82, 78, 68, 18, frame.area());
    frame.render_widget(Clear, pw_area);
    let pw_str = app.one_time_backup_pass.as_ref().map(|s| s.as_str()).unwrap_or("");
    let is_symmetric = fingerprint.is_empty();
    let mut lines = vec![
        Line::from(Span::styled(
            if is_symmetric {
                app.lang.pick(
                    "⚠️ SAVE THIS ENCRYPTION PASSWORD NOW! It wipes on close:",
                    "⚠️ 请立即保存此对称加密口令！关闭弹窗后将立即清零：",
                )
            } else {
                app.lang.pick(
                    "⚠️ SAVE THIS BACKUP PASSWORD NOW! It wipes on close:",
                    "⚠️ 请立即保存此备份口令！关闭弹窗后将立即清零：",
                )
            },
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            if is_symmetric {
                app.lang.pick(
                    "Purpose: Decrypts this symmetric .enc file later (cannot be recovered if lost)",
                    "用途：用于解密刚生成的 .enc 对称加密文件（遗失将永久无法解密）",
                )
            } else {
                app.lang.pick(
                    "Purpose: Unlocks your new .asc.enc private key to decrypt later",
                    "用途：用于解锁刚生成的 .asc.enc 私钥，日后解密文件必须凭此口令",
                )
            },
            Style::default().fg(Color::Cyan),
        )),
    ];
    if !is_symmetric {
        lines.push(Line::from(format!(
            "{} {}",
            app.lang.pick("Key Fingerprint:", "密钥指纹:"),
            fingerprint
        )));
    }
    if let Some(ref enc_file) = app.backup_modal_encrypted_file {
        lines.push(Line::from(Span::styled(
            format!(
                "{} {}",
                app.lang.pick("✅ Encrypted Output:", "✅ 加密完成，输出文件:"),
                sanitize_for_terminal(&enc_file.display().to_string())
            ),
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
        )));
    }
    lines.extend([
        Line::from(if is_symmetric {
            app.lang.pick(
                "Encryption Password (standalone line below):",
                "对称加密口令（下方独立整行，便于复制）：",
            )
        } else {
            app.lang.pick(
                "Backup Password (standalone line below):",
                "私钥备份口令（下方独立整行，便于复制）：",
            )
        }),
        Line::from(Span::styled(
            pw_str,
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(
            format!(
                "{} {}",
                if confirmed_saved { "[x]" } else { "[ ]" },
                if is_symmetric {
                    app.lang.pick(
                        "I have saved this encryption password securely ([Space] to check)",
                        "我已安全抄录/保存该加密口令（按 [空格] 勾选确认）",
                    )
                } else {
                    app.lang.pick(
                        "I have saved this backup password securely ([Space] to check)",
                        "我已安全抄录/保存该备份口令（按 [空格] 勾选确认）",
                    )
                },
            ),
            Style::default()
                .fg(if confirmed_saved { Color::Green } else { Color::Yellow })
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(if app.pending_post_backup_summary.is_some() {
            app.lang.pick(
                "[p] Plain Copy View (no borders) | [Enter] Wipe & View Summary",
                "[p] 纯文本无边框复制视图 | [Enter] 清零并查看加密结果",
            )
        } else {
            app.lang.pick(
                "[p] Plain Copy View (no borders) | [Enter] Wipe & Close",
                "[p] 纯文本无边框复制视图 | [Enter] 清零并关闭",
            )
        }),
    ]);
    push_modal_error(&mut lines, &app.modal_error);
    let block = Paragraph::new(lines)
        .block(
            Block::default().borders(Borders::ALL).style(Style::default().fg(Color::Yellow)).title(
                if is_symmetric {
                    app.lang.pick(
                        " 🔐 One-Time Encryption Password (Confirmation Lock Active) ",
                        " 🔐 一次性对称加密口令（防误关锁定中） ",
                    )
                } else {
                    app.lang.pick(
                        " 🔐 One-Time Backup Password (Confirmation Lock Active) ",
                        " 🔐 一次性私钥备份口令（防误关锁定中） ",
                    )
                },
            ),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(block, pw_area);
}
