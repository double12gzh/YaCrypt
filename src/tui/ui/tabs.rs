//! 四大主标签页渲染（Keyring / Encrypt / Decrypt & Verify / Password Gen）

use super::{
    editable_text_spans, file_browser_single_line, format_bytes,
    modals::wrapped_line_count_untrimmed, pad_display_width,
};
use crate::tui::app::TuiApp;
use crate::tui::i18n::UiLang;
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, Paragraph, Wrap},
    Frame,
};
use std::path::Path;
use yacrypt_core::{
    archive::{normalize_path_for_nofollow, preflight_extract_dir, ArchivePlan},
    constants::DECRYPT_IN_MEMORY_THRESHOLD_BYTES,
    file_ops::preflight_validate_recipient_pubkey,
    keystore::KeyringEntry,
    pubkey::{decode_x25519_pubkey_str, is_inline_bech32_pubkey},
    utils::{default_decrypt_output_path, preflight_check_output_path, sanitize_for_terminal},
    workflow::{InspectedFile, PubencInfo, SgpgInfo},
};

pub(super) fn render_keyring_tab(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(44), Constraint::Percentage(56)])
        .split(area);
    let sel_idx = app.selected_key_idx.min(app.keyring.len().saturating_sub(1));

    render_keyring_list(frame, app, cols[0], sel_idx);
    render_keyring_details(frame, app, cols[1], sel_idx);
}

fn truncate_display_width(text: &str, max_cols: usize) -> String {
    if max_cols == 0 || Line::from(text).width() <= max_cols {
        return text.to_string();
    }
    let mut out = String::new();
    let mut used = 0usize;
    let limit = max_cols.saturating_sub(1);
    for ch in text.chars() {
        let mut buf = [0u8; 4];
        let s: &str = ch.encode_utf8(&mut buf);
        let w = Line::from(s).width();
        if used + w > limit {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push('…');
    out
}

fn keyring_shortcut_footer_lines(lang: UiLang, inner_w: u16) -> Option<(Vec<Line<'static>>, u16)> {
    let style = Style::default().fg(Color::DarkGray);
    if inner_w >= 32 {
        let lines = match lang {
            UiLang::En => vec![
                Line::from(Span::styled("Enter:Use d:Dec s:Sig n:New", style)),
                Line::from(Span::styled("y:Copy v:Verify e:Exp i:Imp", style)),
                Line::from(Span::styled("l:Lbl p:Pw r:Ref PgUp/Dn:Scr", style)),
            ],
            UiLang::Zh => vec![
                Line::from(Span::styled("Enter:用 d:解密 s:签名方 n:新建", style)),
                Line::from(Span::styled("y:复制 v:自检 e:导出 i:导入", style)),
                Line::from(Span::styled("l:别名 p:改密 r:刷 J/K:滚详情", style)),
            ],
        };
        Some((lines, 4))
    } else if inner_w >= 18 {
        let lines = match lang {
            UiLang::En => vec![
                Line::from(Span::styled("Enter:Use d/s n:New", style)),
                Line::from(Span::styled("y:Copy v:Verify", style)),
                Line::from(Span::styled("e:Exp i:Imp l/p/r", style)),
            ],
            UiLang::Zh => vec![
                Line::from(Span::styled("Enter:用 d/s n:新建", style)),
                Line::from(Span::styled("y:复制 v:自检", style)),
                Line::from(Span::styled("e:导 i:入 l/p/r", style)),
            ],
        };
        Some((lines, 4))
    } else {
        None
    }
}

fn render_keyring_list(frame: &mut Frame, app: &TuiApp, area: Rect, sel_idx: usize) {
    let list_title = match app.lang {
        UiLang::En => format!(" Keyring ({}) · ↑/↓ ", app.keyring.len()),
        UiLang::Zh => format!(" 密钥环 ({}) · ↑/↓ ", app.keyring.len()),
    };
    let list_block = Block::default().borders(Borders::ALL).title(list_title);
    let inner_area = list_block.inner(area);
    frame.render_widget(list_block, area);

    if inner_area.width == 0 || inner_area.height == 0 {
        return;
    }

    let (list_area, footer_spec) = match keyring_shortcut_footer_lines(app.lang, inner_area.width) {
        Some((lines, footer_h)) if inner_area.height >= footer_h + 3 => {
            let parts = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(3), Constraint::Length(footer_h)])
                .split(inner_area);
            (parts[0], Some((parts[1], lines)))
        }
        _ => (inner_area, None),
    };

    let visible_count = usize::from(list_area.height);
    let available_width = usize::from(list_area.width);
    let start = sel_idx.saturating_add(1).saturating_sub(visible_count);
    let end = start.saturating_add(visible_count).min(app.keyring.len());

    let items: Vec<ListItem> = if app.keyring.is_empty() {
        let single_line = app.lang.pick(
            "  (No keypairs in keystore — press 'n' to generate)",
            "  (本地密钥库暂无密钥 — 按 'n' 生成新密钥对)",
        );
        if available_width >= Line::from(single_line).width() || list_area.height < 2 {
            vec![ListItem::new(single_line)]
        } else {
            vec![
                ListItem::new(
                    app.lang.pick("  (No keypairs in keystore)", "  (本地密钥库暂无密钥)"),
                ),
                ListItem::new(
                    app.lang
                        .pick("  Press 'n' or Enter to create", "  按 'n' 或 Enter 生成新密钥对"),
                ),
            ]
        }
    } else {
        app.keyring
            .iter()
            .enumerate()
            .take(end)
            .skip(start)
            .map(|(i, k)| {
                let is_sel = i == sel_idx;
                let cursor = if is_sel { "▶ " } else { "  " };
                let role_icon = if k.x25519_enc_path.is_some() { "🔑 " } else { "👤 " };
                let label_text = file_browser_single_line(&k.display_name());
                let full_prefix = format!("{}{}", cursor, role_icon);
                let prefix = if Line::from(full_prefix.as_str())
                    .width()
                    .saturating_add(Line::from(label_text.as_str()).width())
                    <= available_width
                {
                    full_prefix
                } else if list_area.width >= 4 {
                    cursor.to_string()
                } else {
                    String::new()
                };
                let style = if is_sel {
                    Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };
                ListItem::new(Line::from(Span::styled(format!("{}{}", prefix, label_text), style)))
            })
            .collect()
    };
    frame.render_widget(List::new(items), list_area);

    if let Some((footer_area, lines)) = footer_spec {
        let footer = Paragraph::new(lines).block(
            Block::default()
                .borders(Borders::TOP)
                .border_style(Style::default().fg(Color::DarkGray)),
        );
        frame.render_widget(footer, footer_area);
    }
}

fn push_aligned_bech32_lines(
    lines: &mut Vec<Line<'static>>,
    prefix: &'static str,
    value: Option<&str>,
    missing_text: &str,
    inner_w: usize,
) {
    let prefix_style = Style::default().fg(Color::Cyan);
    let key_style = Style::default().fg(Color::Green);
    let Some(raw) = value else {
        lines.push(Line::from(vec![
            Span::styled(prefix, prefix_style),
            Span::raw(missing_text.to_string()),
        ]));
        return;
    };
    let prefix_w = Line::from(prefix).width();
    if inner_w == 0 || inner_w >= prefix_w + raw.len() || inner_w <= prefix_w + 8 {
        lines.push(Line::from(vec![
            Span::styled(prefix, prefix_style),
            Span::styled(raw.to_string(), key_style),
        ]));
        return;
    }
    let chunk_chars = inner_w - prefix_w;
    let indent = " ".repeat(prefix_w);
    let chars: Vec<char> = raw.chars().collect();
    for (idx, chunk) in chars.chunks(chunk_chars).enumerate() {
        let part: String = chunk.iter().collect();
        if idx == 0 {
            lines.push(Line::from(vec![
                Span::styled(prefix, prefix_style),
                Span::styled(part, key_style),
            ]));
        } else {
            lines.push(Line::from(vec![Span::raw(indent.clone()), Span::styled(part, key_style)]));
        }
    }
}

fn build_compact_keyring_details(
    app: &TuiApp,
    entry: &KeyringEntry,
    inner_w: usize,
) -> Vec<Line<'static>> {
    let short_fp = entry.short_fingerprint();
    let header_text = match (&entry.label, app.lang) {
        (Some(lbl), UiLang::En) => {
            format!("Alias: [{}] · {}", sanitize_for_terminal(lbl), short_fp)
        }
        (Some(lbl), UiLang::Zh) => {
            format!("别名: [{}] · {}", sanitize_for_terminal(lbl), short_fp)
        }
        (None, UiLang::En) => format!("FP: {} (l:Label)", short_fp),
        (None, UiLang::Zh) => format!("指纹: {} (l:别名)", short_fp),
    };
    let (x_bech, ed_bech) = app
        .keyring_bech32
        .get(&entry.fingerprint)
        .map(|(x, ed)| (x.as_deref(), ed.as_deref()))
        .unwrap_or((None, None));
    let missing = app.lang.pick("❌ Missing", "❌ 缺失");
    let mark = |opt: &Option<std::path::PathBuf>| {
        if opt.is_some() {
            "✅"
        } else {
            app.lang.pick("❌ No", "❌ 缺")
        }
    };

    let mut lines = vec![
        Line::from(Span::styled(
            truncate_display_width(&header_text, inner_w),
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            app.lang.pick(
                "Bech32m PubKeys ('y':Copy | 'v':Verify):",
                "Bech32m 公钥 (y:复制 | v:自检):",
            ),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
    ];
    push_aligned_bech32_lines(&mut lines, "X25519:  ", x_bech, missing, inner_w);
    push_aligned_bech32_lines(&mut lines, "Ed25519: ", ed_bech, missing, inner_w);
    lines.push(Line::from(Span::styled(
        app.lang.pick("Keystore Files (Role & Secrecy):", "关联密钥文件 (用途与保密级别):"),
        Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
    )));
    match app.lang {
        UiLang::En => {
            lines.push(Line::from(format!(
                " • Ed25519 Pub  [Public·Verify]: {}",
                mark(&entry.ed25519_pub_path)
            )));
            lines.push(Line::from(format!(
                " • Ed25519 Priv [SECRET·Sign]:   {}",
                mark(&entry.ed25519_enc_path)
            )));
            lines.push(Line::from(format!(
                " • X25519  Pub  [Public·Enc]:    {}",
                mark(&entry.x25519_pub_path)
            )));
            lines.push(Line::from(format!(
                " • X25519  Priv [SECRET·Dec!]:   {}",
                mark(&entry.x25519_enc_path)
            )));
            lines.push(Line::from(format!(
                " • Recovery Note [Local Ref]:    {}",
                mark(&entry.instr_path)
            )));
            lines.push(Line::from(Span::styled(
                "Cross-Machine: .asc.enc+pw only | ?:Guide",
                Style::default().fg(Color::Yellow),
            )));
        }
        UiLang::Zh => {
            lines.push(Line::from(format!(
                " • Ed25519 公钥 [公开·验签]:   {}",
                mark(&entry.ed25519_pub_path)
            )));
            lines.push(Line::from(format!(
                " • Ed25519 私钥 [绝密·签名]:   {}",
                mark(&entry.ed25519_enc_path)
            )));
            lines.push(Line::from(format!(
                " • X25519  公钥 [公开·加密]:   {}",
                mark(&entry.x25519_pub_path)
            )));
            lines.push(Line::from(format!(
                " • X25519  私钥 [绝密核心·解密]: {}",
                mark(&entry.x25519_enc_path)
            )));
            lines.push(Line::from(format!(
                " • 恢复说明卡   [仅本机参考]:  {}",
                mark(&entry.instr_path)
            )));
            lines.push(Line::from(Span::styled(
                "跨机解密: .asc.enc+口令 | ?:完整说明",
                Style::default().fg(Color::Yellow),
            )));
        }
    }
    lines.push(Line::from(format!(
        "{} {}",
        app.lang.pick("Keystore:", "密钥库:"),
        sanitize_for_terminal(&app.keystore_dir.display().to_string())
    )));
    lines
}

fn build_full_keyring_details(
    app: &TuiApp,
    entry: &KeyringEntry,
    inner_w: usize,
) -> Vec<Line<'static>> {
    let fmt_file = |opt: &Option<std::path::PathBuf>, short_pattern: &str| match opt {
        Some(_) => format!("✅ {}", short_pattern),
        None => app.lang.pick("❌ Missing", "❌ 缺失").to_string(),
    };
    let label_desc = match entry.label {
        Some(ref lbl) => match app.lang {
            UiLang::En => format!(
                "[{}] (local 0600 index only — never in ciphertexts)",
                sanitize_for_terminal(lbl)
            ),
            UiLang::Zh => {
                format!("[{}] (仅保存在本机 0600 索引中，绝不写入密文)", sanitize_for_terminal(lbl))
            }
        },
        None => app
            .lang
            .pick("<None — press 'l' to assign a local alias>", "<未设置 — 按 'l' 绑定本机别名>")
            .to_string(),
    };
    let (x_bech, ed_bech) = app
        .keyring_bech32
        .get(&entry.fingerprint)
        .map(|(x, ed)| (x.as_deref(), ed.as_deref()))
        .unwrap_or((None, None));
    let missing = app.lang.pick("❌ Missing / Unreadable", "❌ 缺失或不可读");
    let mut lines = vec![
        Line::from(Span::styled(
            app.lang.pick("Local Petname / Alias:", "本机别名 (Petname):"),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::from(format!("  {}", label_desc)),
        Line::from(""),
        Line::from(Span::styled(
            app.lang.pick("Ed25519 Identity Fingerprint (SHA-256):", "Ed25519 身份指纹 (SHA-256):"),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::from(format!("  {}", entry.fingerprint)),
        Line::from(""),
        Line::from(Span::styled(
            app.lang.pick(
                "Bech32m Public Keys ('y': Borderless Copy | 'v': Verify Backup):",
                "Bech32m 自描述公钥（'y': 无边框复制视图 | 'v': 只读备份自检）:",
            ),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
    ];
    push_aligned_bech32_lines(&mut lines, "X25519:  ", x_bech, missing, inner_w);
    push_aligned_bech32_lines(&mut lines, "Ed25519: ", ed_bech, missing, inner_w);
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        app.lang.pick(
            "Associated Keystore Files (Role & Secrecy):",
            "关联密钥库文件（用途、受众与保密级别）:",
        ),
        Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
    )));
    match app.lang {
        UiLang::En => {
            lines.push(Line::from(format!(
                "  • Ed25519 Public  [Public · Verify]:  {}",
                fmt_file(&entry.ed25519_pub_path, "public_<FP>.asc")
            )));
            lines.push(Line::from(format!(
                "  • Ed25519 Private [SECRET · Sign]:    {}",
                fmt_file(&entry.ed25519_enc_path, "private_<FP>.asc.enc")
            )));
            lines.push(Line::from(format!(
                "  • X25519 Public   [Public · Encrypt]: {}",
                fmt_file(&entry.x25519_pub_path, "x25519_public_<FP>.asc")
            )));
            lines.push(Line::from(format!(
                "  • X25519 Private  [SECRET · Decrypt]: {}",
                fmt_file(&entry.x25519_enc_path, "x25519_private_<FP>.asc.enc")
            )));
            lines.push(Line::from(format!(
                "  • Recovery Note   [Local Ref Only]:   {}",
                fmt_file(&entry.instr_path, "recovery_instructions_<FP>.txt")
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Cross-Machine: .asc.enc (+ password) decrypts .pubenc on another PC; never expose .asc.enc.",
                Style::default().fg(Color::Yellow),
            )));
            lines.push(Line::from(
                "Press [?] or [F1] for the complete file guide (roles, secrecy, cross-machine rules).",
            ));
        }
        UiLang::Zh => {
            lines.push(Line::from(format!(
                "  • Ed25519 公钥 [可公开 · 验签]:     {}",
                fmt_file(&entry.ed25519_pub_path, "public_<FP>.asc")
            )));
            lines.push(Line::from(format!(
                "  • Ed25519 私钥 [绝密 · 签名备份]:   {}",
                fmt_file(&entry.ed25519_enc_path, "private_<FP>.asc.enc")
            )));
            lines.push(Line::from(format!(
                "  • X25519 公钥  [可公开 · 加密]:     {}",
                fmt_file(&entry.x25519_pub_path, "x25519_public_<FP>.asc")
            )));
            lines.push(Line::from(format!(
                "  • X25519 私钥  [绝密核心 · 解密!]:  {}",
                fmt_file(&entry.x25519_enc_path, "x25519_private_<FP>.asc.enc")
            )));
            lines.push(Line::from(format!(
                "  • 恢复说明卡   [仅本机参考]:        {}",
                fmt_file(&entry.instr_path, "recovery_instructions_<FP>.txt")
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "跨机解密要点：带走 x25519_private*.asc.enc + 口令即可异机解密 .pubenc；切勿上传 .asc.enc。",
                Style::default().fg(Color::Yellow),
            )));
            lines.push(Line::from(
                "按 [?] 或 [F1] 打开完整文件指南（含 .pubenc / .enc / .decrypt.txt 的用途与保密要求）。",
            ));
        }
    }
    lines.push(Line::from(format!(
        "{} {}",
        app.lang.pick("Keystore Directory:", "密钥库目录:"),
        sanitize_for_terminal(&app.keystore_dir.display().to_string())
    )));
    lines
}

fn build_keyring_detail_lines(
    app: &TuiApp,
    sel_idx: usize,
    inner_w: u16,
    inner_h: u16,
) -> Vec<Line<'static>> {
    let compact = inner_h < 26 || inner_w < 76;
    if let Some(entry) = app.keyring.get(sel_idx) {
        if compact {
            build_compact_keyring_details(app, entry, usize::from(inner_w))
        } else {
            build_full_keyring_details(app, entry, usize::from(inner_w))
        }
    } else {
        vec![
            Line::from(app.lang.pick("No keypair selected.", "未选中任何密钥对。")),
            Line::from(""),
            Line::from(app.lang.pick(
                "Press 'n' or Enter to generate a new password-protected Ed25519 + X25519 keypair.",
                "按 'n' 或 Enter 生成受口令保护的 Ed25519 + X25519 密钥对。",
            )),
            Line::from(app.lang.pick(
                "Press [?] or [F1] to read what each file means, who uses it, and secrecy rules.",
                "按 [?] 或 [F1] 查看各文件用途、受众及保密要求说明。",
            )),
            Line::from(format!(
                "{} {}",
                app.lang.pick("Active Keystore Directory:", "当前密钥库目录:"),
                sanitize_for_terminal(&app.keystore_dir.display().to_string())
            )),
        ]
    }
}

fn keyring_detail_max_scroll_for_inner(lines: &[Line<'_>], inner: Rect) -> u16 {
    if inner.width == 0 || inner.height == 0 {
        return 0;
    }
    let visual_lines: usize =
        lines.iter().map(|l| wrapped_line_count_untrimmed(l, inner.width)).sum();
    visual_lines.saturating_sub(usize::from(inner.height)).min(u16::MAX as usize) as u16
}

/// 基于当前真实视口尺寸计算 `[1] Keyring` 右栏详情的精确最大滚动行偏移（与渲染路径共用同一折行模型）
pub(crate) fn keyring_detail_max_scroll(app: &TuiApp, viewport_w: u16, viewport_h: u16) -> u16 {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(12), Constraint::Length(3)])
        .split(Rect::new(0, 0, viewport_w, viewport_h));
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(44), Constraint::Percentage(56)])
        .split(chunks[1]);
    let inner = Block::default().borders(Borders::ALL).inner(cols[1]);
    let sel_idx = app.selected_key_idx.min(app.keyring.len().saturating_sub(1));
    let lines = build_keyring_detail_lines(app, sel_idx, inner.width, inner.height);
    keyring_detail_max_scroll_for_inner(&lines, inner)
}

fn render_keyring_details(frame: &mut Frame, app: &TuiApp, area: Rect, sel_idx: usize) {
    let inner = Block::default().borders(Borders::ALL).inner(area);
    let detail_lines = build_keyring_detail_lines(app, sel_idx, inner.width, inner.height);
    let max_scroll = keyring_detail_max_scroll_for_inner(&detail_lines, inner);
    let clamped_scroll = app.keyring_detail_scroll.min(max_scroll);

    let title = if max_scroll > 0 {
        match app.lang {
            UiLang::En => {
                format!(" Keypair Details ({}/{} · PgUp/Dn) ", clamped_scroll, max_scroll)
            }
            UiLang::Zh => {
                format!(" 密钥详情 ({}/{} · PgUp/Dn/J/K) ", clamped_scroll, max_scroll)
            }
        }
    } else {
        app.lang.pick(" Keypair Details & File Roles ", " 密钥详情与文件说明 ").to_string()
    };

    let details = Paragraph::new(detail_lines)
        .block(Block::default().borders(Borders::ALL).title(title))
        .wrap(Wrap { trim: false })
        .scroll((clamped_scroll, 0));
    frame.render_widget(details, area);
}

fn encrypt_recipient_label(app: &TuiApp, ext_idx: usize, compact: bool) -> String {
    let recipients = app.recipient_keyring_entries();
    if app.enc_key_choice == 0 {
        if compact {
            app.lang.pick("<✨ Fresh Keypair>", "<✨ 新建密钥对>").to_string()
        } else {
            app.lang
                .pick(
                    "<✨ Generate Fresh Ed25519 + X25519 Keypair>",
                    "<✨ 新建 Ed25519 + X25519 密钥对>",
                )
                .to_string()
        }
    } else if app.enc_key_choice == 1 {
        if compact {
            app.lang.pick("<🔐 Symmetric (.enc)>", "<🔐 纯口令对称 (.enc)>").to_string()
        } else {
            app.lang
                .pick(
                    "<🔐 Symmetric Password Only (.enc / SGPGv3)>",
                    "<🔐 纯口令对称加密 (.enc / SGPGv3，流式跨机单文件)>",
                )
                .to_string()
        }
    } else if app.enc_key_choice >= 2 && app.enc_key_choice < ext_idx {
        if let Some(k) = recipients.get(app.enc_key_choice - 2) {
            if compact {
                let tag = if k.x25519_enc_path.is_some() {
                    app.lang.pick("Own", "自有")
                } else {
                    app.lang.pick("Peer", "对端")
                };
                format!("🔑 {} ({})", sanitize_for_terminal(&k.display_name()), tag)
            } else {
                let tag = if k.x25519_enc_path.is_some() {
                    app.lang.pick("Own Key", "本机自有")
                } else {
                    app.lang.pick("Peer Key", "对端公钥")
                };
                format!(
                    "🔑 {} ({}): {}",
                    sanitize_for_terminal(&k.display_name()),
                    tag,
                    &k.fingerprint[..12]
                )
            }
        } else {
            app.lang.pick("<None>", "<无>").to_string()
        }
    } else if compact {
        app.lang.pick("<📄 External .asc/ycxpub1>", "<📄 外部 .asc/ycxpub1>").to_string()
    } else {
        app.lang
            .pick(
                "<📄 External X25519 Public Key (.asc file or ycxpub1...)>",
                "<📄 外部接收方 X25519 公钥 (.asc 文件或 ycxpub1...)>",
            )
            .to_string()
    }
}

fn encrypt_ext_key_value(app: &TuiApp, ext_idx: usize, compact: bool) -> String {
    if app.enc_key_choice == 1 {
        return app.lang.pick("<N/A — Symmetric mode>", "<不适用 — 纯口令对称模式>").to_string();
    }
    if app.enc_key_choice == ext_idx {
        if app.enc_external_pub_path.is_empty() {
            if compact {
                app.lang
                    .pick("<Enter: ycxpub1 / 'f': .asc>", "<Enter:ycxpub1 / f:.asc>")
                    .to_string()
            } else {
                app.lang
                    .pick(
                        "<Enter to type ycxpub1... / path, or press 'f' / Ctrl+O to browse .asc>",
                        "<按 Enter 粘贴 ycxpub1... 或路径，或按 'f' / Ctrl+O 浏览 .asc>",
                    )
                    .to_string()
            }
        } else {
            sanitize_for_terminal(&app.enc_external_pub_path)
        }
    } else if app.enc_external_pub_path.is_empty() {
        if compact {
            app.lang.pick("<Enter/'f': ycxpub1/.asc>", "<Enter/f: 粘贴或选.asc>").to_string()
        } else {
            app.lang
                .pick(
                    "<N/A — press Enter or 'f' here for ycxpub1... or external .asc file>",
                    "<当前未启用 — 在此按 Enter 或 'f' 可切换为 ycxpub1... 或外部 .asc 文件>",
                )
                .to_string()
        }
    } else {
        let safe_ext = sanitize_for_terminal(&app.enc_external_pub_path);
        match (compact, app.lang) {
            (true, UiLang::En) => format!("{} (inactive)", safe_ext),
            (true, UiLang::Zh) => format!("{} (未生效)", safe_ext),
            (false, UiLang::En) => {
                format!("{} (inactive — select External mode above)", safe_ext)
            }
            (false, UiLang::Zh) => {
                format!("{} (未生效 — 需在上方选择外部公钥模式)", safe_ext)
            }
        }
    }
}

fn encrypt_sig_desc(app: &TuiApp, compact: bool) -> String {
    let own_signers = app.own_signing_keys();
    if app.enc_key_choice == 1 {
        if compact {
            app.lang.pick("N/A (Symmetric)", "不适用（对称模式）").to_string()
        } else {
            app.lang
                .pick(
                    "N/A (Symmetric Argon2id + XChaCha20-Poly1305 AEAD)",
                    "不适用（纯口令对称加密 Argon2id + XChaCha20-Poly1305）",
                )
                .to_string()
        }
    } else if app.enc_key_choice == 0 {
        if compact {
            app.lang.pick("[x] Auto (new key)", "[x] 自动 (新密钥)").to_string()
        } else {
            app.lang
                .pick(
                    "[x] Auto (Sign with newly generated Ed25519 key)",
                    "[x] 自动签名（使用本次新生成的 Ed25519 私钥）",
                )
                .to_string()
        }
    } else if !app.enc_sign_file {
        if compact {
            app.lang.pick("[ ] Unsigned (Space)", "[ ] 不签名 (空格)").to_string()
        } else {
            app.lang
                .pick(
                    "[ ] Unsigned (X25519 AEAD only — ←/→ or Space to sign)",
                    "[ ] 不签名（仅 X25519 AEAD 加密 — ←/→ 或空格开启签名）",
                )
                .to_string()
        }
    } else if let Some(sk) = own_signers.get(app.enc_sign_key_idx) {
        let safe_disp = sanitize_for_terminal(&sk.display_name());
        match (compact, app.lang) {
            (true, UiLang::En) => format!("[x] {}", safe_disp),
            (true, UiLang::Zh) => format!("[x] {}", safe_disp),
            (false, UiLang::En) => format!("[x] Sign with Own Key: {}", safe_disp),
            (false, UiLang::Zh) => format!("[x] 使用本机私钥签名: {}", safe_disp),
        }
    } else if compact {
        app.lang.pick("⚠️ No own sign key", "⚠️ 无本机签名私钥").to_string()
    } else {
        app.lang
            .pick(
                "⚠️ No own Ed25519 signing key in keystore (press Space for Unsigned)",
                "⚠️ 本机暂无可用于签名的 Ed25519 私钥（按空格切回不签名）",
            )
            .to_string()
    }
}

fn encrypt_instr_desc(app: &TuiApp, compact: bool) -> String {
    if app.enc_key_choice == 1 {
        app.lang.pick("N/A (Symmetric mode)", "不适用（对称模式）").to_string()
    } else if app.enc_no_instructions {
        if compact {
            app.lang.pick("[x] Skip .decrypt.txt", "[x] 跳过 .decrypt.txt").to_string()
        } else {
            app.lang
                .pick(
                    "[x] Skip .decrypt.txt (default, privacy-safe)",
                    "[x] 跳过伴随指引 .decrypt.txt（默认防泄密）",
                )
                .to_string()
        }
    } else if compact {
        app.lang.pick("[ ] Write .decrypt.txt", "[ ] 写入 .decrypt.txt").to_string()
    } else {
        app.lang
            .pick(
                "[ ] Skip .decrypt.txt (currently WRITING <output>.decrypt.txt)",
                "[ ] 跳过伴随指引（当前将写入 <输出>.decrypt.txt）",
            )
            .to_string()
    }
}

fn compute_focused_scroll(lines: &[Line<'_>], focused_line_idx: usize, inner: Rect) -> u16 {
    if inner.width == 0 || inner.height == 0 || focused_line_idx >= lines.len() {
        return 0;
    }
    let inner_h = usize::from(inner.height);
    let mut focus_top = 0usize;
    for line in &lines[..focused_line_idx] {
        focus_top += wrapped_line_count_untrimmed(line, inner.width);
    }
    let focus_h = wrapped_line_count_untrimmed(&lines[focused_line_idx], inner.width);
    let focus_bottom = focus_top + focus_h;
    if focus_bottom <= inner_h {
        0
    } else {
        focus_bottom.saturating_sub(inner_h).min(focus_top).min(u16::MAX as usize) as u16
    }
}

#[allow(clippy::too_many_arguments)]
fn build_form_field_line(
    active: bool,
    editing: bool,
    dimmed_na: bool,
    warn_override: bool,
    label: &str,
    label_width: usize,
    raw_value: &str,
    display_value: String,
    cursor_from_end: usize,
) -> Line<'static> {
    let marker = if editing {
        "✎ "
    } else if active {
        "▶ "
    } else {
        "  "
    };
    let style = if editing {
        Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)
    } else if active {
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
    } else if warn_override {
        Style::default().fg(Color::Yellow)
    } else if dimmed_na {
        Style::default().fg(Color::DarkGray)
    } else {
        Style::default()
    };
    let prefix = format!("{}{} ", marker, pad_display_width(label, label_width));
    if editing {
        let mut spans = vec![Span::styled(prefix, style)];
        spans.extend(editable_text_spans(raw_value, cursor_from_end, style));
        Line::from(spans)
    } else {
        Line::from(Span::styled(format!("{}{}", prefix, display_value), style))
    }
}

pub(super) fn render_encrypt_tab(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(area);

    render_encrypt_form(frame, app, cols[0]);
    render_encrypt_preflight(frame, app, cols[1]);
}

fn encrypt_skip_special_desc(app: &TuiApp, compact: bool) -> String {
    if app.is_encrypt_field_na(8) {
        if compact {
            app.lang.pick("N/A (file)", "不适用 (单文件)").to_string()
        } else {
            app.lang.pick("N/A (regular file)", "不适用（仅目录归档生效）").to_string()
        }
    } else if app.enc_skip_special {
        if compact {
            app.lang.pick("[x] Skip links/FIFO", "[x] 跳过链接/FIFO").to_string()
        } else {
            app.lang
                .pick(
                    "[x] Skip symlinks/FIFOs/sockets (--skip-special)",
                    "[x] 跳过符号链接/FIFO/套接字 (--skip-special)",
                )
                .to_string()
        }
    } else if compact {
        app.lang.pick("[ ] Fail-closed", "[ ] 遇特即拒 (安全)").to_string()
    } else {
        app.lang
            .pick(
                "[ ] Fail-closed (reject symlinks/FIFOs/devices)",
                "[ ] 默认遇特殊文件即中止（安全防泄密）",
            )
            .to_string()
    }
}

fn render_encrypt_form(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let compact = area.width < 56 || area.height < 19;
    let label_width = if compact { 14 } else { 26 };
    let ext_idx = app.external_recipient_choice_idx();
    let recipient_label = encrypt_recipient_label(app, ext_idx, compact);
    let ext_key_value = encrypt_ext_key_value(app, ext_idx, compact);
    let sig_desc = encrypt_sig_desc(app, compact);
    let instr_desc = encrypt_instr_desc(app, compact);

    let field_line = |idx: usize, label: &str, raw: &str, value: String| -> Line<'static> {
        let active = app.enc_focus == idx;
        let editing = active && app.enc_editing && matches!(idx, 0 | 1 | 3);
        build_form_field_line(
            active,
            editing,
            app.is_encrypt_field_na(idx),
            false,
            label,
            label_width,
            raw,
            value,
            app.text_cursor_from_end,
        )
    };

    let mut lines = vec![Line::from(if compact {
        app.lang.pick("↑/↓ Enter:Edit 'f':Browse Ctrl+U/W", "↑/↓ Enter:编辑 'f':浏览 Ctrl+U/W")
    } else {
        app.lang.pick(
            "↑/↓: Move | Enter: Edit/Toggle | 'f'/Ctrl+O: Browse | Ctrl+U/W: Clear",
            "↑/↓: 切换字段 | Enter: 编辑/切换 | 'f'/Ctrl+O: 浏览 | Ctrl+U/W: 清空",
        )
    })];
    if !compact {
        lines.push(Line::from(""));
    }
    let first_field_line = lines.len();
    lines.extend([
        field_line(
            0,
            if compact {
                app.lang.pick("1. Input:", "1. 源文件/目录:")
            } else {
                app.lang.pick("1. Input File/Dir:", "1. 待加密文件/目录:")
            },
            &app.enc_input_path,
            if app.enc_input_path.is_empty() {
                if compact {
                    app.lang.pick("<Enter or 'f' browse>", "<Enter输入 / f浏览>").into()
                } else {
                    app.lang
                        .pick(
                            "<Enter to type, or 'f'/Ctrl+O to browse file/dir>",
                            "<按 Enter 输入路径，或 'f'/Ctrl+O 浏览文件/目录>",
                        )
                        .into()
                }
            } else {
                sanitize_for_terminal(&app.enc_input_path)
            },
        ),
        field_line(
            1,
            if compact {
                app.lang.pick("2. Output:", "2. 输出(可选):")
            } else {
                app.lang.pick("2. Output File (opt):", "2. 输出路径 (可选):")
            },
            &app.enc_output_path,
            if app.enc_output_path.is_empty() {
                if app.enc_key_choice == 1 {
                    if compact {
                        app.lang.pick("<anon <rand>.enc>", "<匿名 <rand>.enc>").into()
                    } else {
                        app.lang
                            .pick("<default: anonymous <random>.enc>", "<默认: 匿名 <random>.enc>")
                            .into()
                    }
                } else if compact {
                    app.lang.pick("<anon <rand>.pubenc>", "<匿名 <rand>.pubenc>").into()
                } else {
                    app.lang
                        .pick(
                            "<default: anonymous <random>.pubenc>",
                            "<默认: 匿名 <random>.pubenc>",
                        )
                        .into()
                }
            } else {
                sanitize_for_terminal(&app.enc_output_path)
            },
        ),
        field_line(
            2,
            if compact {
                app.lang.pick("3. Mode/Key:", "3. 接收/模式:")
            } else {
                app.lang.pick("3. Recipient / Mode:", "3. 接收方 / 模式:")
            },
            "",
            recipient_label,
        ),
        field_line(
            3,
            if compact {
                app.lang.pick("4. Ext Key:", "4. 外部公钥:")
            } else {
                app.lang.pick("4. External PubKey:", "4. 外部公钥 (.asc):")
            },
            &app.enc_external_pub_path,
            ext_key_value,
        ),
        field_line(
            4,
            if compact {
                app.lang.pick("5. Sign Key:", "5. 签名私钥:")
            } else {
                app.lang.pick("5. Signing Key:", "5. 签名私钥:")
            },
            "",
            sig_desc,
        ),
        field_line(
            5,
            if compact {
                app.lang.pick("6. Note:", "6. 伴随指引:")
            } else {
                app.lang.pick("6. Companion Note:", "6. 伴随指引文件:")
            },
            "",
            instr_desc,
        ),
        field_line(
            6,
            if compact {
                app.lang.pick("7. Overwrite:", "7. 覆盖输出:")
            } else {
                app.lang.pick("7. Overwrite (--force):", "7. 覆盖输出 (--force):")
            },
            "",
            if app.enc_force {
                app.lang.pick("[x] Yes", "[x] 允许覆盖").into()
            } else if compact {
                app.lang.pick("[ ] No (safe)", "[ ] 否 (安全)").into()
            } else {
                app.lang.pick("[ ] No (Safe create_new)", "[ ] 否（安全禁止覆盖）").into()
            },
        ),
        field_line(
            8,
            if compact {
                app.lang.pick("8. Skip Spec:", "8. 跳过特殊:")
            } else {
                app.lang.pick("8. Skip Special Files:", "8. 跳过特殊文件:")
            },
            "",
            encrypt_skip_special_desc(app, compact),
        ),
        Line::from(""),
        field_line(
            7,
            app.lang.pick("Action:", "执行操作:"),
            "",
            if compact {
                app.lang.pick("[ 🚀 Execute Encryption ]", "[ 🚀 开始加密 (Enter) ]").into()
            } else {
                app.lang
                    .pick("[ 🚀 Execute Encryption (Enter) ]", "[ 🚀 开始加密 (按 Enter 执行) ]")
                    .into()
            },
        ),
    ]);

    let block = Block::default().borders(Borders::ALL).title(
        app.lang
            .pick(" File Encryption (SCFv3 / SGPGv3) ", " 文件加密（非对称 .pubenc / 对称 .enc） "),
    );
    let inner = block.inner(area);
    let focused_line_idx = match app.enc_focus {
        8 => first_field_line + 7,
        7 => first_field_line + 9,
        other => first_field_line + other,
    };
    let scroll_y = compute_focused_scroll(&lines, focused_line_idx, inner);
    let panel = Paragraph::new(lines).block(block).wrap(Wrap { trim: false }).scroll((scroll_y, 0));
    frame.render_widget(panel, area);
}

fn push_dir_archive_preflight(lines: &mut Vec<Line<'static>>, app: &TuiApp, compact: bool) {
    if app.enc_editing && app.enc_focus == 0 {
        lines.push(Line::from(Span::styled(
            app.lang.pick(
                "  • Input:   … directory (Enter to archive dir, or Tab/file)",
                "  • 源目标:  … 目录前缀（Enter 归档目录，或 Tab/继续输入）",
            ),
            Style::default().fg(Color::Gray),
        )));
        return;
    }

    let cached = app.cached_encrypt_dir_preflight();
    match cached.as_ref() {
        Some(Ok(stats)) => {
            let hidden = if stats.hidden_file_count > 0 {
                match app.lang {
                    UiLang::En => format!(" ({} hidden)", stats.hidden_file_count),
                    UiLang::Zh => format!(" (含 {} 隐藏)", stats.hidden_file_count),
                }
            } else {
                String::new()
            };
            let lbl = if compact {
                app.lang.pick("Dir:    ", "目录:   ")
            } else {
                app.lang.pick("Directory:  ", "目录归档:   ")
            };
            lines.push(Line::from(Span::styled(
                match app.lang {
                    UiLang::En => format!(
                        "  • {} ✅ {} file(s){}, {} dir(s), {}",
                        lbl,
                        stats.file_count,
                        hidden,
                        stats.dir_count,
                        format_bytes(stats.total_file_bytes),
                    ),
                    UiLang::Zh => format!(
                        "  • {} ✅ {} 文件{}, {} 目录, {}",
                        lbl,
                        stats.file_count,
                        hidden,
                        stats.dir_count,
                        format_bytes(stats.total_file_bytes),
                    ),
                },
                Style::default().fg(Color::Green),
            )));
            lines.push(Line::from(Span::styled(
                if compact {
                    app.lang.pick(
                        "    Stream: PAX/USTAR tar (zero temp)",
                        "    流式: PAX/USTAR 归档 (零临时文件)",
                    )
                } else {
                    app.lang.pick(
                        "    Archive Stream: Uncompressed PAX/USTAR tar (zero plaintext temp .tar)",
                        "    归档模式: 无压缩 PAX/USTAR 流式打包（零明文临时 .tar 文件）",
                    )
                },
                Style::default().fg(Color::Cyan),
            )));
            if !stats.skipped_special.is_empty() {
                lines.push(Line::from(Span::styled(
                    match app.lang {
                        UiLang::En => format!(
                            "    ⚠️ Skipped {} special file(s) (--skip-special)",
                            stats.skipped_special.len()
                        ),
                        UiLang::Zh => format!(
                            "    ⚠️ 已跳过 {} 个特殊文件 (--skip-special)",
                            stats.skipped_special.len()
                        ),
                    },
                    Style::default().fg(Color::Yellow),
                )));
            }
        }
        Some(Err(err)) => {
            lines.push(Line::from(Span::styled(
                format!(
                    "  • {} ❌ {}",
                    if compact {
                        app.lang.pick("Dir:    ", "目录:   ")
                    } else {
                        app.lang.pick("Directory:  ", "目录归档:   ")
                    },
                    sanitize_for_terminal(err)
                ),
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            )));
        }
        None => {}
    }
}

fn push_encrypt_input_preflight(lines: &mut Vec<Line<'static>>, app: &TuiApp, compact: bool) {
    let trimmed = app.enc_input_path.trim();
    if trimmed.is_empty() {
        lines.push(Line::from(Span::styled(
            if compact {
                app.lang.pick("  • Input:   <none>", "  • 源文件:  <未填写>")
            } else {
                app.lang.pick(
                    "  • Input:       <none — select or type a file or directory>",
                    "  • 源目标状态:  <未填写 — 请选择或输入文件/目录路径>",
                )
            },
            Style::default().fg(Color::DarkGray),
        )));
        return;
    }

    let path = Path::new(trimmed);
    if ArchivePlan::is_archive_inputs(&[path]) {
        push_dir_archive_preflight(lines, app, compact);
        return;
    }

    match std::fs::metadata(path) {
        Ok(meta) if meta.file_type().is_file() => {
            let len = meta.len();
            let stream_note = if len > DECRYPT_IN_MEMORY_THRESHOLD_BYTES {
                app.lang.pick(" · STREAM", " · 流式")
            } else {
                ""
            };
            let lbl = if compact {
                app.lang.pick("Input:  ", "源文件: ")
            } else {
                app.lang.pick("Input File: ", "源文件状态: ")
            };
            lines.push(Line::from(Span::styled(
                format!("  • {} ✅ {} ({} B){}", lbl, format_bytes(len), len, stream_note),
                Style::default().fg(Color::Green),
            )));
        }
        Ok(_) => {
            lines.push(Line::from(Span::styled(
                app.lang.pick(
                    "  • Input File:  ❌ Non-regular file (FIFO/device)",
                    "  • 源文件状态:  ❌ 非普通文件（FIFO/设备节点）",
                ),
                Style::default().fg(Color::Red),
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if app.enc_editing && app.enc_focus == 0 {
                lines.push(Line::from(Span::styled(
                    app.lang.pick(
                        "  • Input:   … typing path (not found yet)",
                        "  • 源文件:  … 正在输入路径（尚未匹配）",
                    ),
                    Style::default().fg(Color::Gray),
                )));
            } else {
                lines.push(Line::from(Span::styled(
                    app.lang.pick(
                        "  • Input File:  ❌ File not found",
                        "  • 源文件状态:  ❌ 文件不存在",
                    ),
                    Style::default().fg(Color::Red),
                )));
            }
        }
        Err(e) => {
            lines.push(Line::from(Span::styled(
                format!(
                    "  • {} ❌ {}",
                    app.lang.pick("Input File: ", "源文件状态: "),
                    sanitize_for_terminal(&e.to_string())
                ),
                Style::default().fg(Color::Red),
            )));
        }
    }
}

fn push_encrypt_output_preflight(lines: &mut Vec<Line<'static>>, app: &TuiApp, compact: bool) {
    let out_trimmed = app.enc_output_path.trim();
    let in_trimmed = app.enc_input_path.trim();
    let input_opt = (!in_trimmed.is_empty()).then(|| Path::new(in_trimmed));
    if out_trimmed.is_empty() {
        if let Some(in_p) = input_opt {
            let (norm_in, _) = normalize_path_for_nofollow(in_p);
            if norm_in.file_name().is_none()
                && std::fs::symlink_metadata(&norm_in).is_ok_and(|m| m.file_type().is_dir())
            {
                if let (Ok(canon_in), Ok(canon_cwd)) =
                    (std::fs::canonicalize(&norm_in), std::fs::canonicalize("."))
                {
                    if canon_cwd == canon_in || canon_cwd.starts_with(&canon_in) {
                        lines.push(Line::from(Span::styled(
                            app.lang.pick(
                                "  • Output:      ❌ Default output falls inside input dir — specify Output path outside it",
                                "  • 输出目标:    ❌ 默认输出将落于待加密目录内部 — 请在第 2 项指定外部输出路径",
                            ),
                            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                        )));
                        return;
                    }
                }
            }
        }
        let ext = if app.enc_key_choice == 1 { ".enc" } else { ".pubenc" };
        lines.push(Line::from(Span::styled(
            match (compact, app.lang) {
                (true, UiLang::En) => format!("  • Output:  ✅ Anon <16hex>{}", ext),
                (true, UiLang::Zh) => format!("  • 输出:    ✅ 匿名 <16hex>{}", ext),
                (false, UiLang::En) => {
                    format!("  • Output:      ✅ Anonymous <16hex>{} (privacy default)", ext)
                }
                (false, UiLang::Zh) => {
                    format!("  • 输出目标:    ✅ 匿名随机 <16hex>{}（默认防泄密）", ext)
                }
            },
            Style::default().fg(Color::Green),
        )));
        return;
    }

    let out_path = Path::new(out_trimmed);
    if let Some(in_p) = input_opt {
        let (norm_in, _) = normalize_path_for_nofollow(in_p);
        if std::fs::symlink_metadata(&norm_in).is_ok_and(|m| m.file_type().is_dir()) {
            let parent = out_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            if let (Ok(canon_in), Ok(canon_out_p)) =
                (std::fs::canonicalize(&norm_in), std::fs::canonicalize(parent))
            {
                if canon_out_p == canon_in || canon_out_p.starts_with(&canon_in) {
                    lines.push(Line::from(Span::styled(
                        app.lang.pick(
                            "  • Output:      ❌ Output path must be outside input directory",
                            "  • 输出目标:    ❌ 输出路径不能位于待加密目录内部",
                        ),
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                    )));
                    return;
                }
            }
        }
    }
    match preflight_check_output_path(input_opt, out_path, false) {
        Ok(()) => {
            lines.push(Line::from(Span::styled(
                if compact {
                    app.lang.pick("  • Output:  ✅ Ready (0600)", "  • 输出:    ✅ 就绪 (0600)")
                } else {
                    app.lang.pick(
                        "  • Output:      ✅ Ready (new file, 0600)",
                        "  • 输出目标:    ✅ 就绪（新建 0600 文件）",
                    )
                },
                Style::default().fg(Color::Green),
            )));
        }
        Err(yacrypt_core::error::CryptError::Io(ref ioe))
            if ioe.kind() == std::io::ErrorKind::AlreadyExists =>
        {
            if app.enc_force {
                // 仍需校验 --force 下无同 inode 或多硬链接等硬冲突
                match preflight_check_output_path(input_opt, out_path, true) {
                    Ok(()) => lines.push(Line::from(Span::styled(
                        if compact {
                            app.lang.pick(
                                "  • Output:  ⚠️ Exists (--force)",
                                "  • 输出:    ⚠️ 已存在 (--force)",
                            )
                        } else {
                            app.lang.pick(
                                "  • Output:      ⚠️ Exists — will atomically overwrite (--force)",
                                "  • 输出目标:    ⚠️ 文件已存在 — 将原子覆盖 (--force)",
                            )
                        },
                        Style::default().fg(Color::Yellow),
                    ))),
                    Err(e) => lines.push(Line::from(Span::styled(
                        format!(
                            "  • {} ❌ {}",
                            app.lang.pick("Output:     ", "输出目标:   "),
                            sanitize_for_terminal(&e.to_string())
                        ),
                        Style::default().fg(Color::Red),
                    ))),
                }
            } else {
                lines.push(Line::from(Span::styled(
                    if compact {
                        app.lang.pick(
                            "  • Output:  ⚠️ Already exists",
                            "  • 输出:    ⚠️ 已存在（需覆盖/改名）",
                        )
                    } else {
                        app.lang.pick(
                            "  • Output:      ⚠️ Already exists (enable Overwrite or rename)",
                            "  • 输出目标:    ⚠️ 输出文件已存在（请开启覆盖或改名）",
                        )
                    },
                    Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
                )));
            }
        }
        Err(e) => {
            if app.enc_editing && app.enc_focus == 1 {
                lines.push(Line::from(Span::styled(
                    format!(
                        "  • {} … {}",
                        app.lang.pick("Output:     ", "输出目标:   "),
                        sanitize_for_terminal(&e.to_string())
                    ),
                    Style::default().fg(Color::Gray),
                )));
            } else {
                lines.push(Line::from(Span::styled(
                    format!(
                        "  • {} ❌ {}",
                        app.lang.pick("Output:     ", "输出目标:   "),
                        sanitize_for_terminal(&e.to_string())
                    ),
                    Style::default().fg(Color::Red),
                )));
            }
        }
    }
}

fn push_encrypt_recipient_preflight(lines: &mut Vec<Line<'static>>, app: &TuiApp, compact: bool) {
    let ext_idx = app.external_recipient_choice_idx();
    if app.enc_key_choice == 0 {
        lines.push(Line::from(Span::styled(
            if compact {
                app.lang.pick("  • Key:     ✨ Fresh keypair", "  • 密钥:    ✨ 新建密钥对")
            } else {
                app.lang.pick(
                    "  • Recipient:   ✨ Fresh Ed25519 + X25519 keypair",
                    "  • 接收方密钥:  ✨ 新建 Ed25519 + X25519 密钥对",
                )
            },
            Style::default().fg(Color::Cyan),
        )));
    } else if app.enc_key_choice == 1 {
        lines.push(Line::from(Span::styled(
            if compact {
                app.lang.pick("  • Key:     🔐 Password-only", "  • 密钥:    🔐 纯口令模式")
            } else {
                app.lang.pick(
                    "  • Recipient:   🔐 Password-only (no keystore files needed)",
                    "  • 接收方密钥:  🔐 纯口令模式（跨机无需私钥文件）",
                )
            },
            Style::default().fg(Color::Cyan),
        )));
    } else if app.enc_key_choice >= 2 && app.enc_key_choice < ext_idx {
        if let Some(entry) = app.recipient_keyring_entries().get(app.enc_key_choice - 2) {
            let lbl = if compact {
                app.lang.pick("Key:    ", "密钥:   ")
            } else {
                app.lang.pick("Recipient:  ", "接收方密钥: ")
            };
            lines.push(Line::from(Span::styled(
                format!(
                    "  • {} ✅ {} ({}…)",
                    lbl,
                    sanitize_for_terminal(&entry.display_name()),
                    &entry.fingerprint[..12]
                ),
                Style::default().fg(Color::Green),
            )));
        }
    } else {
        let trimmed = app.enc_external_pub_path.trim();
        if trimmed.is_empty() {
            lines.push(Line::from(Span::styled(
                if compact {
                    app.lang
                        .pick("  • ExtKey:  <ycxpub1.../.asc>", "  • 外部公钥:<ycxpub1.../.asc>")
                } else {
                    app.lang.pick(
                        "  • External Key: <paste ycxpub1... or browse .asc>",
                        "  • 外部公钥:    <请粘贴 ycxpub1... 或选择 .asc>",
                    )
                },
                Style::default().fg(Color::DarkGray),
            )));
        } else if is_inline_bech32_pubkey(trimmed) {
            match decode_x25519_pubkey_str(trimmed) {
                Ok(_) => lines.push(Line::from(Span::styled(
                    if compact {
                        app.lang.pick(
                            "  • ExtKey:  ✅ Valid Bech32m X25519",
                            "  • 外部公钥: ✅ Bech32m X25519 有效",
                        )
                    } else {
                        app.lang.pick(
                            "  • External Key: ✅ Valid Bech32m X25519 (checksum & curve OK)",
                            "  • 外部公钥:    ✅ Bech32m X25519 校验和与曲线点有效",
                        )
                    },
                    Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
                ))),
                Err(e) => lines.push(Line::from(Span::styled(
                    format!(
                        "  • {} ❌ {}",
                        app.lang.pick("External Key:", "外部公钥:   "),
                        sanitize_for_terminal(&e.to_string())
                    ),
                    Style::default().fg(Color::Red),
                ))),
            }
        } else if app.enc_editing && app.enc_focus == 3 && !Path::new(trimmed).is_file() {
            lines.push(Line::from(Span::styled(
                app.lang.pick(
                    "  • ExtKey:  … typing ycxpub1... or .asc path",
                    "  • 外部公钥: … 正在输入 ycxpub1... 或 .asc 路径",
                ),
                Style::default().fg(Color::Gray),
            )));
        } else {
            match preflight_validate_recipient_pubkey(Path::new(trimmed), Some(&app.keystore_dir)) {
                Ok(_) => lines.push(Line::from(Span::styled(
                    if compact {
                        app.lang.pick(
                            "  • ExtKey:  ✅ Valid X25519 file",
                            "  • 外部公钥: ✅ 有效 X25519 公钥文件",
                        )
                    } else {
                        app.lang.pick(
                            "  • External Key: ✅ Valid X25519 public key file",
                            "  • 外部公钥:    ✅ 有效的 X25519 加密公钥文件",
                        )
                    },
                    Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
                ))),
                Err(e) => lines.push(Line::from(Span::styled(
                    format!(
                        "  • {} ❌ {}",
                        app.lang.pick("External Key:", "外部公钥:   "),
                        sanitize_for_terminal(&e.to_string())
                    ),
                    Style::default().fg(Color::Red),
                ))),
            }
        }
    }
}

fn render_encrypt_preflight(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let compact = area.width < 46 || area.height < 19;
    let mut lines = vec![Line::from(Span::styled(
        app.lang.pick("Live Encryption Preflight:", "实时加密预检与协议校验:"),
        Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
    ))];

    if app.enc_key_choice == 1 {
        lines.push(Line::from(if compact {
            app.lang.pick("  • Protocol: SGPGv3 (STREAM+CTX)", "  • 协议:    SGPGv3 (STREAM+CTX)")
        } else {
            app.lang.pick(
                "  • Protocol:    SGPGv3 (Argon2id 64 MiB · STREAM + CTX)",
                "  • 容器协议:    SGPGv3 (Argon2id 64 MiB · STREAM + CTX)",
            )
        }));
        lines.push(Line::from(if compact {
            app.lang.pick("  • Padding:  Random + Padme", "  • 填充:    随机 + Padme 混淆")
        } else {
            app.lang.pick(
                "  • Padding:     Enabled (Random + Padme length-hiding)",
                "  • 长度混淆:    已开启（随机扰动 + Padme 隐藏精确体积）",
            )
        }));
    } else {
        lines.push(Line::from(if compact {
            app.lang.pick("  • Protocol: SCFv3 (STREAM+CTX)", "  • 协议:    SCFv3 (STREAM+CTX)")
        } else {
            app.lang.pick(
                "  • Protocol:    SCFv3 (X25519 + XChaCha20 · STREAM + CTX)",
                "  • 容器协议:    SCFv3 (X25519 + XChaCha20 · STREAM + CTX)",
            )
        }));
        lines.push(Line::from(if compact {
            app.lang.pick("  • Padding:  Random + Padme", "  • 填充:    随机 + Padme 混淆")
        } else {
            app.lang.pick(
                "  • Padding:     Enabled (Random + Padme length-hiding)",
                "  • 长度混淆:    已开启（随机扰动 + Padme 隐藏精确体积）",
            )
        }));
        let sig_line = if app.enc_key_choice == 0 {
            if compact {
                app.lang.pick("  • Sign:     ✅ Auto Ed25519", "  • 签名:    ✅ 自动 Ed25519")
            } else {
                app.lang.pick(
                    "  • Signature:   ✅ Auto Ed25519 (concealed inside AEAD)",
                    "  • 数字签名:    ✅ 自动 Ed25519（内层加密隐藏指纹）",
                )
            }
        } else if !app.enc_sign_file {
            if compact {
                app.lang.pick("  • Sign:     ⚠️ Unsigned", "  • 签名:    ⚠️ 无签名")
            } else {
                app.lang.pick(
                    "  • Signature:   ⚠️ Unsigned (confidentiality only)",
                    "  • 数字签名:    ⚠️ 无签名（仅保密加密）",
                )
            }
        } else if app.own_signing_keys().get(app.enc_sign_key_idx).is_some() {
            if compact {
                app.lang.pick("  • Sign:     ✅ Ed25519 (AEAD)", "  • 签名:    ✅ Ed25519 (内层)")
            } else {
                app.lang.pick(
                    "  • Signature:   ✅ Ed25519 enabled (concealed inside AEAD)",
                    "  • 数字签名:    ✅ 已开启 Ed25519（内层加密隐藏指纹）",
                )
            }
        } else if compact {
            app.lang.pick("  • Sign:     ❌ No own sign key", "  • 签名:    ❌ 缺少签名私钥")
        } else {
            app.lang.pick(
                "  • Signature:   ❌ No own Ed25519 signing key in keystore",
                "  • 数字签名:    ❌ 本机密钥库缺少 Ed25519 签名私钥",
            )
        };
        lines.push(Line::from(sig_line));
    }

    lines.push(Line::from(""));
    push_encrypt_input_preflight(&mut lines, app, compact);
    push_encrypt_output_preflight(&mut lines, app, compact);
    push_encrypt_recipient_preflight(&mut lines, app, compact);

    let panel = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(app.lang.pick(" Live Preflight & Key Check ", " 实时预检与公钥校验 ")),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(panel, area);
}

pub(super) fn render_decrypt_tab(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(area);

    let is_sym_file = matches!(
        app.dec_inspected,
        Some(Ok(InspectedFile::Sgpg(ref s))) if s.blob_type.as_deref() == Some("file")
    );
    let has_explicit_signer = app.dec_signer_choice > 0 || !app.dec_signer_arg.trim().is_empty();

    render_decrypt_form(frame, app, cols[0], is_sym_file);
    render_decrypt_inspector(frame, app, cols[1], has_explicit_signer);
}

fn decrypt_key_label(app: &TuiApp, is_sym_file: bool, compact: bool) -> String {
    if is_sym_file {
        if compact {
            app.lang.pick("<N/A — Symmetric>", "<不适用 — 对称文件>").to_string()
        } else {
            app.lang
                .pick("<N/A — Symmetric (Password Only)>", "<不适用 — 纯口令对称文件>")
                .to_string()
        }
    } else if let Some(k) = app.own_decrypt_keys().get(app.dec_key_idx) {
        format!("🔑 {}", sanitize_for_terminal(&k.display_name()))
    } else if compact {
        app.lang.pick("<No X25519 PrivKey>", "<无 X25519 私钥>").to_string()
    } else {
        app.lang
            .pick("<No Own X25519 Private Key in keystore>", "<本机密钥库无 X25519 解密私钥>")
            .to_string()
    }
}

fn decrypt_signer_label(app: &TuiApp, is_sym_file: bool, compact: bool) -> String {
    if !app.dec_signer_arg.trim().is_empty() {
        sanitize_for_terminal(&app.dec_signer_arg)
    } else if app.dec_signer_choice > 0 {
        if let Some(peer) = app.verifiable_signer_keys().get(app.dec_signer_choice - 1) {
            if compact {
                format!("👤 {}", sanitize_for_terminal(&peer.display_name()))
            } else {
                format!(
                    "👤 {}: {}",
                    app.lang.pick("Keyring", "密钥环"),
                    sanitize_for_terminal(&peer.display_name())
                )
            }
        } else if compact {
            app.lang.pick("<Self: Key Owner>", "<自身：解密属主>").to_string()
        } else {
            app.lang.pick("<Self: Decryption Key Owner>", "<自身：与解密密钥同属主>").to_string()
        }
    } else if is_sym_file {
        if compact {
            app.lang.pick("<N/A — Symmetric>", "<不适用 — 对称无签>").to_string()
        } else {
            app.lang
                .pick("<N/A — Symmetric (Unsigned)>", "<不适用 — 纯口令对称（无签名）>")
                .to_string()
        }
    } else if compact {
        app.lang.pick("<Self: Key Owner>", "<自身：解密属主>").to_string()
    } else {
        app.lang.pick("<Self: Decryption Key Owner>", "<自身：与解密密钥同属主>").to_string()
    }
}

fn decrypt_require_sig_label(app: &TuiApp, is_sym_file: bool, compact: bool) -> String {
    if is_sym_file {
        if compact {
            app.lang.pick("<N/A — Symmetric>", "<不适用 — 对称无签>").to_string()
        } else {
            app.lang
                .pick("<N/A — Symmetric (Unsigned)>", "<不适用 — 纯口令对称（无签名）>")
                .to_string()
        }
    } else if app.dec_require_sig {
        if compact {
            app.lang.pick("[x] Yes", "[x] 是").to_string()
        } else {
            app.lang.pick("[x] Yes", "[x] 是（必须验签）").to_string()
        }
    } else if compact {
        app.lang.pick("[ ] Optional", "[ ] 可选").to_string()
    } else {
        app.lang.pick("[ ] Optional", "[ ] 可选（允许无签名）").to_string()
    }
}

fn render_decrypt_form(frame: &mut Frame, app: &TuiApp, area: Rect, is_sym_file: bool) {
    let compact = area.width < 56 || area.height < 19;
    let label_width = if compact { 14 } else { 26 };
    let key_label = decrypt_key_label(app, is_sym_file, compact);
    let signer_label = decrypt_signer_label(app, is_sym_file, compact);
    let require_sig_label = decrypt_require_sig_label(app, is_sym_file, compact);

    let has_explicit_signer = app.dec_signer_choice > 0 || !app.dec_signer_arg.trim().is_empty();
    let field_line = |idx: usize, label: &str, raw: &str, value: String| -> Line<'static> {
        let active = app.dec_focus == idx;
        let editing = active && app.dec_editing && (idx == 0 || idx == 1 || idx == 3);
        let warn_override = is_sym_file && idx == 3 && has_explicit_signer;
        build_form_field_line(
            active,
            editing,
            app.is_decrypt_field_na(idx),
            warn_override,
            label,
            label_width,
            raw,
            value,
            app.text_cursor_from_end,
        )
    };

    let mut form_lines = vec![Line::from(if compact {
        app.lang.pick("↑/↓ ←/→:Key Enter:Edit 'f':Browse", "↑/↓ ←/→:切换 Enter:编辑 'f':浏览")
    } else {
        app.lang.pick(
            "↑/↓: Move | ←/→: Cycle Key/Signer | Enter: Edit/Run | 'f'/Ctrl+O: Browse",
            "↑/↓: 切换字段 | ←/→: 切换密钥/签名方 | Enter: 编辑/解密 | 'f'/Ctrl+O: 浏览",
        )
    })];
    if !compact {
        form_lines.push(Line::from(""));
    }
    let first_field_line = form_lines.len();
    form_lines.extend([
        field_line(
            0,
            if compact {
                app.lang.pick("1. Enc File:", "1. 密文文件:")
            } else {
                app.lang.pick("1. Encrypted File:", "1. 待解密文件:")
            },
            &app.dec_input_path,
            if app.dec_input_path.is_empty() {
                if compact {
                    app.lang.pick("<Enter or 'f' browse>", "<Enter输入 / f浏览>").into()
                } else {
                    app.lang
                        .pick(
                            "<Enter to type, or press 'f' / Ctrl+O to browse .pubenc/.enc>",
                            "<按 Enter 输入路径，或按 'f' / Ctrl+O 浏览 .pubenc/.enc 文件>",
                        )
                        .into()
                }
            } else {
                sanitize_for_terminal(&app.dec_input_path)
            },
        ),
        field_line(
            1,
            if app.dec_extract_archive {
                if compact {
                    app.lang.pick("2. Extract Dir:", "2. 解包目录:")
                } else {
                    app.lang.pick("2. Extract Dir (-x):", "2. 解包目录 (-x):")
                }
            } else if compact {
                app.lang.pick("2. Output:", "2. 输出(可选):")
            } else {
                app.lang.pick("2. Output File (opt):", "2. 输出路径 (可选):")
            },
            &app.dec_output_path,
            if app.dec_output_path.is_empty() {
                if app.dec_extract_archive {
                    if compact {
                        app.lang.pick("<dir: strip ext>", "<默认: 去后缀目录>").into()
                    } else {
                        app.lang
                            .pick(
                                "<default dir: strip .pubenc / .enc>",
                                "<默认目录: 去除 .pubenc / .enc 后缀>",
                            )
                            .into()
                    }
                } else if compact {
                    app.lang.pick("<strip .pubenc/.enc>", "<默认: 去后缀>").into()
                } else {
                    app.lang
                        .pick("<default: strip .pubenc / .enc>", "<默认: 去除 .pubenc / .enc 后缀>")
                        .into()
                }
            } else {
                sanitize_for_terminal(&app.dec_output_path)
            },
        ),
        field_line(
            2,
            if compact {
                app.lang.pick("3. Priv Key:", "3. 解密私钥:")
            } else {
                app.lang.pick("3. Private Key (←/→):", "3. 解密私钥 (←/→):")
            },
            "",
            key_label,
        ),
        field_line(
            3,
            if compact {
                app.lang.pick("4. Signer:", "4. 期望签名方:")
            } else {
                app.lang.pick("4. Expected Signer (←/→):", "4. 期望签名方 (←/→):")
            },
            &app.dec_signer_arg,
            signer_label,
        ),
        field_line(
            4,
            if compact {
                app.lang.pick("5. Req Sig:", "5. 强制验签:")
            } else {
                app.lang.pick("5. Require Signature:", "5. 强制验签:")
            },
            "",
            require_sig_label,
        ),
        field_line(
            5,
            if compact {
                app.lang.pick("6. Overwrite:", "6. 覆盖输出:")
            } else {
                app.lang.pick("6. Overwrite (--force):", "6. 覆盖输出 (--force):")
            },
            "",
            if app.dec_force {
                app.lang.pick("[x] Yes", "[x] 允许覆盖").into()
            } else {
                app.lang.pick("[ ] No", "[ ] 否").into()
            },
        ),
        field_line(
            7,
            if compact {
                app.lang.pick("7. Extract -x:", "7. 安全解包:")
            } else {
                app.lang.pick("7. Extract Archive (-x):", "7. 安全解包归档 (-x):")
            },
            "",
            if app.dec_extract_archive {
                if compact {
                    app.lang.pick("[x] Safe PAX dir", "[x] 先验后解目录").into()
                } else {
                    app.lang
                        .pick(
                            "[x] Verify & safe extract to dir (zero temp .tar)",
                            "[x] 先验签后安全解包到目录（零中间 .tar）",
                        )
                        .into()
                }
            } else if compact {
                app.lang.pick("[ ] Single file", "[ ] 否 (单文件)").into()
            } else {
                app.lang
                    .pick("[ ] No (write single decrypted file)", "[ ] 否（按单文件输出）")
                    .into()
            },
        ),
        Line::from(""),
        field_line(
            6,
            app.lang.pick("Action:", "执行操作:"),
            "",
            if app.dec_extract_archive {
                app.lang.pick("[ 📦 Decrypt & Extract ]", "[ 📦 解密验签并解包 ]").into()
            } else {
                app.lang.pick("[ 🔓 Decrypt & Verify ]", "[ 🔓 解密并验签 ]").into()
            },
        ),
    ]);

    let block = Block::default().borders(Borders::ALL).title(
        app.lang.pick(" Decrypt & Verify (Verify-Before-Write) ", " 解密与验签（先验签后落盘） "),
    );
    let inner = block.inner(area);
    let focused_line_idx = match app.dec_focus {
        7 => first_field_line + 6,
        6 => first_field_line + 8,
        other => first_field_line + other,
    };
    let scroll_y = compute_focused_scroll(&form_lines, focused_line_idx, inner);
    let form =
        Paragraph::new(form_lines).block(block).wrap(Wrap { trim: false }).scroll((scroll_y, 0));
    frame.render_widget(form, area);
}

fn push_pubenc_inspect_lines(
    lines: &mut Vec<Line<'static>>,
    app: &TuiApp,
    info: &PubencInfo,
    has_explicit_signer: bool,
) {
    lines.push(Line::from(match app.lang {
        UiLang::En => "  • Container Format:   SCFv3 (Hybrid · STREAM + CTX)",
        UiLang::Zh => "  • 容器格式:           SCFv3 (公钥混合 · STREAM 分块 + CTX 承诺)",
    }));
    lines.push(Line::from(format!(
        "  • {} {}",
        app.lang.pick("Embedded Signature:", "内嵌签名:"),
        app.lang.pick("🔒 Concealed in AEAD", "🔒 已随密文内层加密（解密时先验签后落盘）")
    )));
    lines.push(Line::from(format!(
        "  • {} {}",
        app.lang.pick("Length Padding:    ", "长度混淆填充:    "),
        if info.padding_enabled {
            app.lang.pick("Enabled (Random+Padme)", "已开启（随机扰动 + Padme 对齐）")
        } else {
            app.lang.pick("None", "未开启")
        }
    )));
    lines.push(Line::from(format!(
        "  • {} {}…",
        app.lang.pick("Ephemeral X25519:  ", "临时 X25519 公钥:"),
        &info.ephemeral_pub_hex[..24.min(info.ephemeral_pub_hex.len())]
    )));
    lines.push(Line::from(format!(
        "  • {} {} {}",
        app.lang.pick("Ciphertext Size:   ", "密文载荷大小:    "),
        info.ciphertext_len,
        app.lang.pick("bytes", "字节")
    )));
    if app.dec_require_sig || has_explicit_signer {
        if let Some(expected_fp) = app.effective_expected_signer_fp() {
            lines.push(Line::from(format!(
                "  • {} {}…",
                app.lang.pick("Pinned Signer FP:  ", "锁定验签信任锚:  "),
                &expected_fp[..24.min(expected_fp.len())]
            )));
        }
    }
}

fn push_sgpg_inspect_lines(
    lines: &mut Vec<Line<'static>>,
    app: &TuiApp,
    info: &SgpgInfo,
    has_explicit_signer: bool,
) {
    lines.push(Line::from(match (info.format_version, app.lang) {
        (3, UiLang::En) => "  • Container Format:   SGPGv3 (Symmetric · STREAM + CTX)",
        (3, UiLang::Zh) => "  • 容器格式:           SGPGv3 (Argon2id 口令保护 · STREAM + CTX)",
        (_, UiLang::En) => "  • Container Format:   SGPGv1 (Key Backup Container)",
        (_, UiLang::Zh) => "  • 容器格式:           SGPGv1 (Argon2id 私钥备份容器)",
    }));
    lines.push(Line::from(format!(
        "  • {} {}",
        app.lang.pick("Length Padding:    ", "长度混淆填充:    "),
        if info.padding_enabled {
            app.lang.pick("Enabled (Random+Padme)", "已开启（随机扰动 + Padme 对齐）")
        } else {
            app.lang.pick("None (SGPGv1 Key Backup)", "未开启（SGPGv1 私钥备份）")
        }
    )));
    if info.blob_type.as_deref() == Some("file") {
        lines.push(Line::from(app.lang.pick(
            "  • Embedded Signature: ⚠️ None (Symmetric password-only container)",
            "  • 内嵌签名:           ⚠️ 无（纯口令对称文件无数字签名）",
        )));
    }
    lines.push(Line::from(format!(
        "  • {} {}",
        app.lang.pick("Payload Type:      ", "载荷类型 (AAD):  "),
        info.blob_type.as_deref().unwrap_or("unknown")
    )));
    let mem_desc = if info.mem_kib >= 1024 && info.mem_kib.is_multiple_of(1024) {
        format!("{} MiB", info.mem_kib / 1024)
    } else if info.mem_kib >= 1024 {
        format!("{:.2} MiB ({} KiB)", info.mem_kib as f64 / 1024.0, info.mem_kib)
    } else {
        format!("{} KiB", info.mem_kib)
    };
    lines.push(Line::from(format!(
        "  • {} {}, t={}, p={}",
        app.lang.pick("Argon2id Params:   ", "Argon2id 参数:   "),
        mem_desc,
        info.t_cost,
        info.p_cost
    )));
    if let Some(ref fp) = info.fingerprint {
        lines.push(Line::from(format!(
            "  • {} {}",
            app.lang.pick("Bound Fingerprint: ", "绑定密钥指纹:    "),
            fp
        )));
    }
    lines.push(Line::from(format!(
        "  • {} {} {}",
        app.lang.pick("Ciphertext Size:   ", "密文载荷大小:    "),
        info.ciphertext_len,
        app.lang.pick("bytes", "字节")
    )));

    if info.blob_type.as_deref() != Some("file") {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            app.lang.pick(
                "  ⚠️ Private Key Backup File (NOT an encrypted data file)!",
                "  ⚠️ 这是私钥备份文件（不是普通加密数据文件）！",
            ),
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(Span::styled(
            app.lang.pick(
                "     Select a .pubenc or symmetric .enc data file instead.",
                "     请选择 .pubenc 公钥密文或纯口令对称 .enc 数据文件。",
            ),
            Style::default().fg(Color::Yellow),
        )));
    } else if has_explicit_signer {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            app.lang.pick(
                "  ⚠️ Explicit Expected Signer Set on Unsigned Symmetric File!",
                "  ⚠️ 对无签名的纯口令对称文件设置了“期望签名方”！",
            ),
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(Span::styled(
            app.lang.pick(
                "     Decryption will REJECT unless '4. Expected Signer' is reset.",
                "     请重置字段 4 后再解密。",
            ),
            Style::default().fg(Color::Yellow),
        )));
    }
}

fn render_decrypt_inspector(
    frame: &mut Frame,
    app: &TuiApp,
    area: Rect,
    has_explicit_signer: bool,
) {
    let mut inspect_lines = vec![Line::from(Span::styled(
        app.lang.pick("Streaming File Header Inspector:", "免口令流式密文头透视:"),
        Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
    ))];
    match &app.dec_inspected {
        None => {
            inspect_lines.push(Line::from(app.lang.pick(
                "  Enter a .pubenc or .enc file path on the left to inspect its header without a password.",
                "  在左侧输入或选择 .pubenc / .enc 文件路径，即可免口令透视密文头与签名状态。",
            )));
        }
        Some(Ok(InspectedFile::Pubenc(info))) => {
            push_pubenc_inspect_lines(&mut inspect_lines, app, info, has_explicit_signer);
        }
        Some(Ok(InspectedFile::Sgpg(info))) => {
            push_sgpg_inspect_lines(&mut inspect_lines, app, info, has_explicit_signer);
        }
        Some(Err(err)) => {
            if app.dec_editing
                && app.dec_focus == 0
                && (app.dec_inspect_is_not_found || app.dec_inspect_is_dir)
            {
                let hint = if app.dec_inspect_is_dir {
                    app.lang.pick(
                        "  … Typing path (directory — keep typing filename, Tab to complete, or Enter to finish)",
                        "  … 正在输入路径（当前为目录前缀 — 请继续输入文件名、按 Tab 补全或 Enter 结束编辑）",
                    )
                } else {
                    app.lang.pick(
                        "  … Typing path (file not found yet — press Tab to complete or Enter to finish)",
                        "  … 正在输入路径（尚未匹配到文件 — 可按 Tab 补全或 Enter 结束编辑）",
                    )
                };
                inspect_lines
                    .push(Line::from(Span::styled(hint, Style::default().fg(Color::Gray))));
            } else {
                inspect_lines.push(Line::from(Span::styled(
                    format!("  ❌ {}", sanitize_for_terminal(err)),
                    Style::default().fg(Color::Red),
                )));
            }
        }
    }

    if app.dec_extract_archive {
        inspect_lines.push(Line::from(""));
        inspect_lines.push(Line::from(Span::styled(
            app.lang.pick(
                "  📦 Extract Mode (-x): Verify-Before-Visible PAX/USTAR extract (0700/0600, zero temp .tar)",
                "  📦 解包模式 (-x): 全量验证通过后再安全解包 PAX/USTAR 归档（0700/0600，零中间 .tar）",
            ),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )));
        let out_trimmed = app.dec_output_path.trim();
        let effective_extract_dir = if !out_trimmed.is_empty() {
            (!(app.dec_editing && app.dec_focus == 1))
                .then(|| std::path::PathBuf::from(out_trimmed))
        } else {
            let in_trimmed = app.dec_input_path.trim();
            if in_trimmed.is_empty() {
                None
            } else {
                match app.dec_inspected {
                    Some(Ok(InspectedFile::Pubenc(_))) => {
                        Some(default_decrypt_output_path(Path::new(in_trimmed), "pubenc"))
                    }
                    Some(Ok(InspectedFile::Sgpg(ref s)))
                        if s.blob_type.as_deref() == Some("file") =>
                    {
                        Some(default_decrypt_output_path(Path::new(in_trimmed), "enc"))
                    }
                    _ => None,
                }
            }
        };
        if let Some(ref ext_dir) = effective_extract_dir {
            if let Err(e) = preflight_extract_dir(ext_dir) {
                inspect_lines.push(Line::from(Span::styled(
                    format!("     ❌ {}", sanitize_for_terminal(&e.to_string())),
                    Style::default().fg(Color::Red),
                )));
            }
        }
    }

    if let Some(ref verified) = app.dec_last_verified_fp {
        inspect_lines.push(Line::from(""));
        inspect_lines.push(Line::from(Span::styled(
            format!(
                "✅ {} {}",
                app.lang.pick("Last Verified Signer:", "最近一次已验签发送方:"),
                verified
            ),
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
        )));
    }

    let inspector =
        Paragraph::new(inspect_lines)
            .block(Block::default().borders(Borders::ALL).title(
                app.lang.pick(" Live Header & Trust Inspector ", " 实时密文头透视与信任检查 "),
            ))
            .wrap(Wrap { trim: false });
    frame.render_widget(inspector, area);
}

pub(super) fn render_password_tab(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let pw_style = Style::default().fg(Color::Green).add_modifier(Modifier::BOLD);
    let pw_line = match &app.generated_password {
        None => Line::from(Span::styled(
            format!(
                "  {}",
                app.lang.pick(
                    "<Press Enter or 'g' to generate high-entropy password>",
                    "<按 Enter 或 'g' 生成无模偏差高熵随机口令>",
                )
            ),
            pw_style,
        )),
        Some(pw) if app.pw_reveal => {
            // 直接借用 Zeroizing<String> 切片，避免每帧在堆上克隆未清零的明文口令副本
            Line::from(vec![Span::styled("  ", pw_style), Span::styled(pw.as_str(), pw_style)])
        }
        Some(pw) => {
            Line::from(Span::styled(format!("  {}", "•".repeat(pw.chars().count())), pw_style))
        }
    };

    let lines = vec![
        Line::from(app.lang.pick(
            "Rejection-sampled CSPRNG (OsRng) password generator:",
            "基于系统 CSPRNG (OsRng) 拒绝采样的高熵强口令生成器:",
        )),
        Line::from(""),
        Line::from(Span::styled(
            match app.lang {
                UiLang::En => format!(
                    "  Length (←/→ ±1 | [/] or PgDn/PgUp ±16): {} characters (12..=1024)",
                    app.pw_length
                ),
                UiLang::Zh => format!(
                    "  口令长度 (←/→ ±1 | [/] 或 PgDn/PgUp ±16): {} 位字符 (12..=1024)",
                    app.pw_length
                ),
            },
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(format!(
            "  {} {}",
            app.lang.pick("Visibility ('v'):     ", "显示模式 ('v'):       "),
            if app.pw_reveal {
                app.lang.pick("👁️  Plaintext Revealed", "👁️  明文可见")
            } else {
                app.lang.pick("🙈 Masked (Shoulder-Surf Safe)", "🙈 星号遮蔽（防窥视）")
            }
        )),
        Line::from(""),
        Line::from(Span::styled(
            app.lang.pick(
                "  Generated Password (Zeroized on tab switch / exit):",
                "  已生成口令（切换标签页或退出时自动清零内存）:",
            ),
            Style::default().fg(Color::Cyan),
        )),
        pw_line,
        Line::from(""),
        Line::from(app.lang.pick(
            "  Shortcuts: [Enter / g] Generate  |  [v] Toggle Mask  |  [p] Plain Copy View  |  [c] Clear Memory",
            "  快捷键: [Enter / g] 生成新口令  |  [v] 明文/遮蔽  |  [p] 无边框复制视图  |  [c] 立即擦除内存",
        )),
    ];

    let panel = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(app.lang.pick(" Strong Password Generator ", " 强口令生成器 ")),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(panel, area);
}
