//! 模态弹窗渲染（口令输入、新建密钥、改密、别名、一次性备份口令、结果摘要、帮助指南与文件浏览器）

use super::{
    centered_rect, centered_rect_min, file_browser_single_line, format_bytes, pad_display_width,
    push_modal_error,
};
use crate::tui::app::{
    CompanionInstrStatus, FileBrowserEntry, FileBrowserTarget, ModalState, SummaryKind, TuiApp,
};
use crate::tui::i18n::{help_guide_lines, UiLang};
use ratatui::{
    layout::Rect,
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Wrap},
    Frame,
};
use std::{collections::VecDeque, path::Path};
use yacrypt_core::{keystore::default_bundle_output_path, utils::sanitize_for_terminal};

pub(super) fn render_modal(frame: &mut Frame, app: &TuiApp) {
    match &app.modal {
        ModalState::None => {}
        ModalState::PasswordPrompt { title, .. } => render_password_prompt_modal(frame, app, title),
        ModalState::SymmetricPassword { focus_field } => {
            render_symmetric_password_modal(frame, app, *focus_field)
        }
        ModalState::NewKeypair { for_encrypt, auto_generate, focus_field } => {
            render_new_keypair_modal(frame, app, *for_encrypt, *auto_generate, *focus_field)
        }
        ModalState::ChangeKeyPassword { display_name, focus_field, .. } => {
            render_change_key_password_modal(frame, app, display_name, *focus_field)
        }
        ModalState::SetKeyLabel { display_name, .. } => {
            render_set_key_label_modal(frame, app, display_name)
        }
        ModalState::ExportKeyBundle {
            fingerprint,
            display_name,
            output_path,
            force,
            focus_field,
        } => render_export_key_bundle_modal(
            frame,
            app,
            fingerprint,
            display_name,
            output_path,
            *force,
            *focus_field,
        ),
        ModalState::ImportKeyBundle { bundle_path, label, force, focus_field } => {
            render_import_key_bundle_modal(frame, app, bundle_path, label, *force, *focus_field)
        }
        ModalState::GeneratedPasswordDisplay { fingerprint, confirmed_saved, .. } => {
            render_generated_password_modal(frame, app, fingerprint, *confirmed_saved)
        }
        ModalState::OperationSummary {
            kind,
            output_path,
            key_fingerprint,
            verified_signer_fp,
            companion_instr,
        } => render_operation_summary_modal(
            frame,
            app,
            kind,
            output_path,
            key_fingerprint.as_deref(),
            verified_signer_fp.as_deref(),
            companion_instr,
        ),
        ModalState::HelpGuide { scroll } => render_help_guide_modal(frame, app, *scroll),
        ModalState::FileBrowser { target, current_dir, entries, selected_idx, show_hidden } => {
            render_file_browser_modal(
                frame,
                app,
                target,
                current_dir,
                entries,
                *selected_idx,
                *show_hidden,
            )
        }
    }
}

fn focus_style(focus_field: usize, idx: usize) -> Style {
    if focus_field == idx {
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
    } else {
        Style::default()
    }
}

fn render_password_prompt_modal(frame: &mut Frame, app: &TuiApp, title: &str) {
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

fn render_symmetric_password_modal(frame: &mut Frame, app: &TuiApp, focus_field: usize) {
    let area = centered_rect(68, 56, frame.area());
    frame.render_widget(Clear, area);
    let pw_mask = "*".repeat(app.password_buf.chars().count());
    let cf_mask = "*".repeat(app.confirm_buf.chars().count());
    let mut lines = vec![
        Line::from(app.lang.pick(
            "  Symmetric SGPGv2 Encryption (↑/↓/Tab to move, Ctrl+U to clear, Esc to cancel):",
            "  纯口令对称加密 SGPGv2（↑/↓/Tab 切换，Ctrl+U 清空，Esc 取消）：",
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

fn render_new_keypair_modal(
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

fn render_change_key_password_modal(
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

fn render_set_key_label_modal(frame: &mut Frame, app: &TuiApp, display_name: &str) {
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

fn render_export_key_bundle_modal(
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

fn render_import_key_bundle_modal(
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

fn render_generated_password_modal(
    frame: &mut Frame,
    app: &TuiApp,
    fingerprint: &str,
    confirmed_saved: bool,
) {
    let pw_area = centered_rect_min(82, 78, 68, 18, frame.area());
    frame.render_widget(Clear, pw_area);
    let pw_str = app.one_time_backup_pass.as_ref().map(|s| s.as_str()).unwrap_or("");
    let mut lines = vec![
        Line::from(Span::styled(
            app.lang.pick(
                "⚠️ SAVE THIS BACKUP PASSWORD NOW! It wipes on close:",
                "⚠️ 请立即保存此备份口令！关闭弹窗后将立即清零：",
            ),
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            app.lang.pick(
                "Purpose: Unlocks your new .asc.enc private key to decrypt later",
                "用途：用于解锁刚生成的 .asc.enc 私钥，日后解密文件必须凭此口令",
            ),
            Style::default().fg(Color::Cyan),
        )),
        Line::from(format!("{} {}", app.lang.pick("Key Fingerprint:", "密钥指纹:"), fingerprint)),
    ];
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
        Line::from(app.lang.pick(
            "Backup Password (standalone line below):",
            "私钥备份口令（下方独立整行，便于复制）：",
        )),
        Line::from(Span::styled(
            pw_str.to_string(),
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(
            format!(
                "{} {}",
                if confirmed_saved { "[x]" } else { "[ ]" },
                app.lang.pick(
                    "I have saved this backup password securely ([Space] to check)",
                    "我已安全抄录/保存该备份口令（按 [空格] 勾选确认）",
                ),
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
                app.lang.pick(
                    " 🔐 One-Time Backup Password (Confirmation Lock Active) ",
                    " 🔐 一次性私钥备份口令（防误关锁定中） ",
                ),
            ),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(block, pw_area);
}

fn summary_title_and_mode(kind: &SummaryKind, lang: UiLang) -> (&'static str, &'static str) {
    match (kind, lang) {
        (SummaryKind::EncryptNewKeypair, UiLang::En) => {
            (" ✅ Encryption Completed ", "Hybrid Public-Key + Ed25519 Signature (Fresh Keypair)")
        }
        (SummaryKind::EncryptNewKeypair, UiLang::Zh) => {
            (" ✅ 加密已完成 ", "SCFv2 非对称公钥混合加密 + 内层加密 Ed25519 签名（新建密钥对）")
        }
        (SummaryKind::EncryptExistingSigned, UiLang::En) => {
            (" ✅ Encryption Completed ", "Hybrid Public-Key + Encrypted Ed25519 Signature (SCFv2)")
        }
        (SummaryKind::EncryptExistingSigned, UiLang::Zh) => {
            (" ✅ 加密已完成 ", "SCFv2 非对称公钥混合加密 + 内层加密 Ed25519 签名")
        }
        (SummaryKind::EncryptExistingUnsigned, UiLang::En) => {
            (" ✅ Encryption Completed ", "Hybrid Public-Key Only — Unsigned (SCFv2)")
        }
        (SummaryKind::EncryptExistingUnsigned, UiLang::Zh) => {
            (" ✅ 加密已完成 ", "SCFv2 非对称公钥混合加密（无签名，长度混淆填充）")
        }
        (SummaryKind::EncryptSymmetric, UiLang::En) => {
            (" ✅ Encryption Completed ", "Symmetric Password-Only Encryption (SGPGv2)")
        }
        (SummaryKind::EncryptSymmetric, UiLang::Zh) => {
            (" ✅ 加密已完成 ", "SGPGv2 纯口令对称加密（无需私钥，含长度混淆填充）")
        }
        (SummaryKind::DecryptPubenc, UiLang::En) => (
            " ✅ Decryption & Verification Completed ",
            "Hybrid Public-Key Decryption (SCFv2, Verified Before Write)",
        ),
        (SummaryKind::DecryptPubenc, UiLang::Zh) => {
            (" ✅ 解密与验签已完成 ", "SCFv2 非对称公钥解密（已先验签后落盘）")
        }
        (SummaryKind::DecryptSymmetric, UiLang::En) => {
            (" ✅ Decryption Completed ", "Symmetric Password-Only Decryption (SGPGv2)")
        }
        (SummaryKind::DecryptSymmetric, UiLang::Zh) => (" ✅ 解密已完成 ", "SGPGv2 纯口令对称解密"),
    }
}

fn summary_signature_line(
    kind: &SummaryKind,
    verified_signer_fp: Option<&str>,
    lang: UiLang,
) -> Option<Line<'static>> {
    match (kind, verified_signer_fp, lang) {
        (SummaryKind::EncryptNewKeypair, _, UiLang::En)
        | (SummaryKind::EncryptExistingSigned, _, UiLang::En) => {
            Some(Line::from("  Signature:          ✅ Embedded Ed25519 signature"))
        }
        (SummaryKind::EncryptNewKeypair, _, UiLang::Zh)
        | (SummaryKind::EncryptExistingSigned, _, UiLang::Zh) => {
            Some(Line::from("  数字签名：          ✅ 已内嵌 Ed25519 防篡改签名"))
        }
        (SummaryKind::EncryptExistingUnsigned, _, UiLang::En) => Some(Line::from(Span::styled(
            "  Signature:          ⚠️ Unsigned (confidentiality only)",
            Style::default().fg(Color::Yellow),
        ))),
        (SummaryKind::EncryptExistingUnsigned, _, UiLang::Zh) => Some(Line::from(Span::styled(
            "  数字签名：          ⚠️ 无签名（仅保密加密）",
            Style::default().fg(Color::Yellow),
        ))),
        (SummaryKind::DecryptPubenc, Some(fp), UiLang::En) => Some(Line::from(Span::styled(
            format!("  Verified Signer:    ✅ {}", fp),
            Style::default().fg(Color::Green),
        ))),
        (SummaryKind::DecryptPubenc, Some(fp), UiLang::Zh) => Some(Line::from(Span::styled(
            format!("  已验证签名方：      ✅ {}", fp),
            Style::default().fg(Color::Green),
        ))),
        (SummaryKind::DecryptPubenc, None, UiLang::En) => Some(Line::from(Span::styled(
            "  Signature Status:   ⚠️ No Ed25519 signature present (unsigned accepted)",
            Style::default().fg(Color::Yellow),
        ))),
        (SummaryKind::DecryptPubenc, None, UiLang::Zh) => Some(Line::from(Span::styled(
            "  签名状态：          ⚠️ 原密文无 Ed25519 签名（已按设置允许无签名解密）",
            Style::default().fg(Color::Yellow),
        ))),
        (SummaryKind::EncryptSymmetric | SummaryKind::DecryptSymmetric, _, _) => None,
    }
}

fn push_summary_companion_line(
    lines: &mut Vec<Line<'static>>,
    companion_instr: &CompanionInstrStatus,
    lang: UiLang,
) {
    match (companion_instr, lang) {
        (CompanionInstrStatus::Written(p), UiLang::En) => {
            lines.push(Line::from(format!(
                "  Companion Guide:    {} (filename-only note)",
                sanitize_for_terminal(&p.display().to_string())
            )));
        }
        (CompanionInstrStatus::Written(p), UiLang::Zh) => {
            lines.push(Line::from(format!(
                "  伴随解密指引：      {}（仅文件名参考，不含密码）",
                sanitize_for_terminal(&p.display().to_string())
            )));
        }
        (CompanionInstrStatus::Skipped, UiLang::En) => {
            lines.push(Line::from("  Companion Guide:    Skipped (privacy default)"));
        }
        (CompanionInstrStatus::Skipped, UiLang::Zh) => {
            lines.push(Line::from("  伴随解密指引：      已跳过生成（默认防泄密）"));
        }
        (CompanionInstrStatus::NotWritten { path, reason }, UiLang::En) => {
            lines.push(Line::from(format!(
                "  Companion Guide:    Not written ({}: {})",
                sanitize_for_terminal(&path.display().to_string()),
                sanitize_for_terminal(
                    reason.as_deref().unwrap_or("already exists; not overwritten")
                )
            )));
        }
        (CompanionInstrStatus::NotWritten { path, reason }, UiLang::Zh) => {
            lines.push(Line::from(format!(
                "  伴随解密指引：      未写入 ({}：{})",
                sanitize_for_terminal(&path.display().to_string()),
                sanitize_for_terminal(reason.as_deref().unwrap_or("已存在未覆盖"))
            )));
        }
        (CompanionInstrStatus::None, _) => {}
    }
}

fn push_summary_guidance_lines(lines: &mut Vec<Line<'static>>, kind: &SummaryKind, lang: UiLang) {
    match (kind, lang) {
        (SummaryKind::EncryptSymmetric, UiLang::En) => {
            lines.push(Line::from(
                "  • Safe to cloud/USB: .enc is strongly encrypted; original plaintext was NOT deleted.",
            ));
            lines.push(Line::from(
                "  • Cross-Machine: Carry ONLY this .enc file + your password (no keystore files needed).",
            ));
        }
        (SummaryKind::EncryptSymmetric, UiLang::Zh) => {
            lines.push(Line::from(
                "  • 文件安全：.enc 已强加密可网盘保存/拷走；原明文未删除，涉密请清理。",
            ));
            lines.push(Line::from(
                "  • 跨电脑解密：只需携带这一个 .enc 文件 + 您刚才设置的口令，无需本机密钥文件！",
            ));
        }
        (
            SummaryKind::EncryptNewKeypair
            | SummaryKind::EncryptExistingSigned
            | SummaryKind::EncryptExistingUnsigned,
            UiLang::En,
        ) => {
            lines.push(Line::from(
                "  • Safe to cloud/email: .pubenc is encrypted; original plaintext was NOT deleted.",
            ));
            lines.push(Line::from(
                "  • Cross-Machine: Needs .pubenc + recipient x25519_private_*.asc.enc + backup password.",
            ));
            lines.push(Line::from(Span::styled(
                "  • WARNING: Keep .asc.enc private files SEPARATE from .pubenc on cloud storage!",
                Style::default().fg(Color::Yellow),
            )));
        }
        (
            SummaryKind::EncryptNewKeypair
            | SummaryKind::EncryptExistingSigned
            | SummaryKind::EncryptExistingUnsigned,
            UiLang::Zh,
        ) => {
            lines.push(Line::from(
                "  • 文件安全：.pubenc 已强加密可网盘保存/发送；原明文未删除，涉密请清理。",
            ));
            lines.push(Line::from(
                "  • 跨电脑解密：需携带 .pubenc + 接收方 x25519_private_*.asc.enc + 私钥口令。",
            ));
            lines.push(Line::from(Span::styled(
                "  • 保密红线：严禁把 .asc.enc 私钥备份和 .pubenc 密文一起打包上传网盘！",
                Style::default().fg(Color::Yellow),
            )));
        }
        (SummaryKind::DecryptPubenc | SummaryKind::DecryptSymmetric, UiLang::En) => {
            lines.push(Line::from(
                "  • Plaintext written with strict 0600 permissions; protect or wipe after reading.",
            ));
        }
        (SummaryKind::DecryptPubenc | SummaryKind::DecryptSymmetric, UiLang::Zh) => {
            lines.push(Line::from(
                "  • 明文已按严格 0600 权限落盘；阅后如需继续保密请勿遗留未加密明文在公共目录。",
            ));
        }
    }
}

fn render_operation_summary_modal(
    frame: &mut Frame,
    app: &TuiApp,
    kind: &SummaryKind,
    output_path: &Path,
    key_fingerprint: Option<&str>,
    verified_signer_fp: Option<&str>,
    companion_instr: &CompanionInstrStatus,
) {
    let sum_area = centered_rect_min(78, 72, 68, 17, frame.area());
    frame.render_widget(Clear, sum_area);

    let (title, mode_desc) = summary_title_and_mode(kind, app.lang);
    let mut lines = vec![
        Line::from(Span::styled(
            format!("  {} {}", app.lang.pick("Mode:  ", "模式："), mode_desc),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            format!(
                "  {} {}",
                app.lang.pick("Output:", "产物："),
                sanitize_for_terminal(&output_path.display().to_string())
            ),
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
        )),
    ];

    if let Some(fp) = key_fingerprint {
        let lbl = match (kind, app.lang) {
            (SummaryKind::DecryptPubenc, UiLang::En) => "Decryption Key FP:",
            (SummaryKind::DecryptPubenc, UiLang::Zh) => "解密密钥指纹：",
            (_, UiLang::En) => "Key Fingerprint:  ",
            (_, UiLang::Zh) => "加密密钥指纹：",
        };
        lines.push(Line::from(format!("  {} {}", lbl, fp)));
    }

    if let Some(sig_line) = summary_signature_line(kind, verified_signer_fp, app.lang) {
        lines.push(sig_line);
    }

    push_summary_companion_line(&mut lines, companion_instr, app.lang);
    lines.push(Line::from(""));
    push_summary_guidance_lines(&mut lines, kind, app.lang);
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        app.lang.pick(
            "  [Enter / Esc] Close  |  [?] Full File & Secrecy Guide  |  [Shift+L] 中文",
            "  [Enter / Esc] 关闭  |  [?] 打开完整文件与保密说明手册  |  [Shift+L] EN",
        ),
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
    )));

    let block = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .style(Style::default().fg(Color::Green))
                .title(title),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(block, sum_area);
}

fn is_wrap_whitespace(symbol: &str) -> bool {
    symbol == "\u{200b}" || (symbol.chars().all(char::is_whitespace) && symbol != "\u{00a0}")
}

/// 精确计算 `Paragraph::wrap(Wrap { trim: false })` 在指定内框宽度下对单行折行后的可见行数
fn wrapped_line_count_untrimmed(line: &Line<'_>, max_width: u16) -> usize {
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

fn render_help_guide_modal(frame: &mut Frame, app: &TuiApp, scroll: u16) {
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

fn render_file_browser_modal(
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
