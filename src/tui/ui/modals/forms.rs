//! 表单与口令类模态弹窗渲染

use super::focus_style;
use crate::tui::app::TuiApp;
use crate::tui::i18n::UiLang;
use crate::tui::ui::{centered_rect, centered_rect_min, pad_display_width, push_modal_error};
use ratatui::{
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph, Wrap},
    Frame,
};
use yacrypt_core::{keystore::default_bundle_output_path, utils::sanitize_for_terminal};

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
    let area = centered_rect_min(72, 60, 66, 15, frame.area());
    frame.render_widget(Clear, area);
    let pw_mask = "*".repeat(app.password_buf.chars().count());
    let cf_mask = "*".repeat(app.confirm_buf.chars().count());
    let mut lines = vec![
        Line::from(app.lang.pick(
            "  Symmetric SGPGv3 (↑/↓/Tab: Move | Ctrl+G: Auto-Gen Strong Password | Esc: Cancel):",
            "  纯口令对称加密 SGPGv3（↑/↓/Tab 切换 | Ctrl+G 一键生成高熵口令 | Esc 取消）：",
        )),
        Line::from(""),
        Line::from(Span::styled(
            format!(
                "  {} {} {}",
                if focus_field == 0 { "▶" } else { " " },
                pad_display_width(
                    app.lang
                        .pick("Encryption Password (>=12 chars):", "加密口令（至少 12 位字符）:"),
                    34
                ),
                pw_mask
            ),
            focus_style(focus_field, 0),
        )),
        Line::from(Span::styled(
            format!(
                "  {} {} {}",
                if focus_field == 1 { "▶" } else { " " },
                pad_display_width(app.lang.pick("Confirm Password:", "确认加密口令:"), 34),
                cf_mask
            ),
            focus_style(focus_field, 1),
        )),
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
    let area = centered_rect(68, 56, frame.area());
    frame.render_widget(Clear, area);
    let title = if for_encrypt {
        app.lang.pick("Generate Keypair & Encrypt File", "生成新密钥对并加密文件")
    } else {
        app.lang.pick(
            "Generate New Protected Keypair (Ed25519 + X25519)",
            "新建受口令保护的密钥对 (Ed25519 + X25519)",
        )
    };
    let pw_mask = "*".repeat(app.password_buf.chars().count());
    let cf_mask = "*".repeat(app.confirm_buf.chars().count());
    let auto_placeholder = app.lang.pick("<auto-generated>", "<自动高熵生成>");
    let mut lines = vec![
        Line::from(app.lang.pick(
            "  ↑/↓/Tab: Move | Space: Toggle Auto-Gen | Ctrl+U: Clear | Esc: Cancel",
            "  ↑/↓/Tab 切换 | 空格 切换自动生成强口令 | Ctrl+U 清空 | Esc 取消",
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
        Line::from(Span::styled(
            format!(
                "  {} {} {}",
                if focus_field == 1 { "▶" } else { " " },
                pad_display_width(
                    app.lang.pick("Backup Password (>=12 chars):", "私钥备份口令（>=12 字符）:"),
                    31
                ),
                if auto_generate { auto_placeholder } else { &pw_mask }
            ),
            focus_style(focus_field, 1),
        )),
        Line::from(Span::styled(
            format!(
                "  {} {} {}",
                if focus_field == 2 { "▶" } else { " " },
                pad_display_width(app.lang.pick("Confirm Password:", "确认备份口令:"), 31),
                if auto_generate { auto_placeholder } else { &cf_mask }
            ),
            focus_style(focus_field, 2),
        )),
        Line::from(Span::styled(
            format!(
                "  {} {} {}",
                if focus_field == 3 { "▶" } else { " " },
                pad_display_width(
                    app.lang.pick("Local Label (optional):", "本机别名（可选，仅本地）:"),
                    31
                ),
                if app.label_input_buf.is_empty() {
                    app.lang
                        .pick(
                            "<none — stored only in 0600 labels.tsv>",
                            "<留空 — 仅存本机 0600 索引>",
                        )
                        .to_string()
                } else {
                    sanitize_for_terminal(&app.label_input_buf)
                }
            ),
            focus_style(focus_field, 3),
        )),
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
    let area = centered_rect(68, 56, frame.area());
    frame.render_widget(Clear, area);
    let old_mask = "*".repeat(app.old_password_buf.chars().count());
    let new_mask = "*".repeat(app.password_buf.chars().count());
    let cf_mask = "*".repeat(app.confirm_buf.chars().count());
    let safe_disp = sanitize_for_terminal(display_name);
    let mut lines = vec![
        Line::from(match app.lang {
            UiLang::En => {
                format!("  Rotate Ed25519 + X25519 Backup Password for {}:", safe_disp)
            }
            UiLang::Zh => {
                format!("  同步轮换 {} 的 Ed25519 + X25519 私钥备份口令：", safe_disp)
            }
        }),
        Line::from(""),
        Line::from(Span::styled(
            format!(
                "  {} {} {}",
                if focus_field == 0 { "▶" } else { " " },
                pad_display_width(app.lang.pick("Current Password:", "当前备份口令:"), 30),
                old_mask
            ),
            focus_style(focus_field, 0),
        )),
        Line::from(Span::styled(
            format!(
                "  {} {} {}",
                if focus_field == 1 { "▶" } else { " " },
                pad_display_width(
                    app.lang.pick("New Password (>=12 chars):", "新口令（至少 12 位）:"),
                    30
                ),
                new_mask
            ),
            focus_style(focus_field, 1),
        )),
        Line::from(Span::styled(
            format!(
                "  {} {} {}",
                if focus_field == 2 { "▶" } else { " " },
                pad_display_width(app.lang.pick("Confirm New Password:", "确认新口令:"), 30),
                cf_mask
            ),
            focus_style(focus_field, 2),
        )),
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
        Line::from(Span::styled(
            format!("  > {}_", sanitize_for_terminal(&app.label_input_buf)),
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(app.lang.pick(
            "  Leave empty and press [Enter] to clear label, or [Esc] to cancel.",
            "  留空按 [Enter] 可清除现有别名，按 [Esc] 取消。",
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
    let path_display = if output_path.is_empty() {
        match app.lang {
            UiLang::En => format!("<default: ./{}>", default_name.display()),
            UiLang::Zh => format!("<默认: ./{}>", default_name.display()),
        }
    } else {
        sanitize_for_terminal(output_path)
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
        Line::from(Span::styled(
            format!(
                "  {} {} {}",
                if focus_field == 0 { "▶" } else { " " },
                pad_display_width(app.lang.pick("Output File (opt):", "输出路径（可选）:"), 26),
                path_display
            ),
            focus_style(focus_field, 0),
        )),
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
    let path_display = if bundle_path.is_empty() {
        app.lang
            .pick(
                "<type path or press Ctrl+O: yacrypt_pubkey_*.asc>",
                "<输入路径或按 Ctrl+O 浏览 yacrypt_pubkey_*.asc>",
            )
            .to_string()
    } else {
        sanitize_for_terminal(bundle_path)
    };
    let label_display = if label.is_empty() {
        app.lang
            .pick(
                "<optional local alias in 0600 labels.tsv>",
                "<可选本机别名，仅存 0600 labels.tsv>",
            )
            .to_string()
    } else {
        sanitize_for_terminal(label)
    };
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
        Line::from(Span::styled(
            format!(
                "  {} {} {}",
                if focus_field == 0 { "▶" } else { " " },
                pad_display_width(app.lang.pick("Bundle File (.asc):", "公钥包文件 (.asc):"), 26),
                path_display
            ),
            focus_style(focus_field, 0),
        )),
        Line::from(Span::styled(
            format!(
                "  {} {} {}",
                if focus_field == 1 { "▶" } else { " " },
                pad_display_width(app.lang.pick("Local Label (opt):", "本机别名（可选）:"), 26),
                label_display
            ),
            focus_style(focus_field, 1),
        )),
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
