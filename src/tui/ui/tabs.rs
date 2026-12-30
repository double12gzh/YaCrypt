//! 四大主标签页渲染（Keyring / Encrypt / Decrypt & Verify / Password Gen）

use super::{file_browser_single_line, pad_display_width};
use crate::tui::app::TuiApp;
use crate::tui::i18n::UiLang;
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, Paragraph, Wrap},
    Frame,
};
use yacrypt_core::{
    keystore::KeyringEntry,
    utils::sanitize_for_terminal,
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
                Line::from(Span::styled("Enter:Use n:New y:Copy v:Verify", style)),
                Line::from(Span::styled("e:Exp i:Imp l:Lbl p:Pw r:Ref", style)),
            ],
            UiLang::Zh => vec![
                Line::from(Span::styled("Enter:用 n:新建 y:复制 v:自检", style)),
                Line::from(Span::styled("e:导出 i:导入 l:别名 p:改密 r:刷", style)),
            ],
        };
        Some((lines, 3))
    } else if inner_w >= 18 {
        let lines = match lang {
            UiLang::En => vec![
                Line::from(Span::styled("Enter:Use n:New", style)),
                Line::from(Span::styled("y:Copy v:Verify", style)),
                Line::from(Span::styled("e:Exp i:Imp l/p/r", style)),
            ],
            UiLang::Zh => vec![
                Line::from(Span::styled("Enter:用 n:新建", style)),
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

fn render_keyring_details(frame: &mut Frame, app: &TuiApp, area: Rect, sel_idx: usize) {
    let details_block = Block::default()
        .borders(Borders::ALL)
        .title(app.lang.pick(" Keypair Details & File Roles ", " 密钥详情与文件说明 "));
    let inner = details_block.inner(area);
    let compact = inner.height < 26 || inner.width < 76;

    let detail_lines = if let Some(entry) = app.keyring.get(sel_idx) {
        if compact {
            build_compact_keyring_details(app, entry, usize::from(inner.width))
        } else {
            build_full_keyring_details(app, entry, usize::from(inner.width))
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
    };

    let details = Paragraph::new(detail_lines).block(details_block).wrap(Wrap { trim: false });
    frame.render_widget(details, area);
}

fn encrypt_recipient_label(app: &TuiApp, ext_idx: usize) -> String {
    let recipients = app.recipient_keyring_entries();
    if app.enc_key_choice == 0 {
        app.lang
            .pick(
                "<✨ Generate Fresh Ed25519 + X25519 Keypair>",
                "<✨ 新建 Ed25519 + X25519 密钥对>",
            )
            .to_string()
    } else if app.enc_key_choice == 1 {
        app.lang
            .pick(
                "<🔐 Symmetric Password Only (.enc / SGPGv3)>",
                "<🔐 纯口令对称加密 (.enc / SGPGv3，流式跨机单文件)>",
            )
            .to_string()
    } else if app.enc_key_choice >= 2 && app.enc_key_choice < ext_idx {
        if let Some(k) = recipients.get(app.enc_key_choice - 2) {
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
        } else {
            app.lang.pick("<None>", "<无>").to_string()
        }
    } else {
        app.lang
            .pick(
                "<📄 External X25519 Public Key (.asc file or ycxpub1...)>",
                "<📄 外部接收方 X25519 公钥 (.asc 文件或 ycxpub1...)>",
            )
            .to_string()
    }
}

fn encrypt_ext_key_value(app: &TuiApp, ext_idx: usize) -> String {
    if app.enc_key_choice == ext_idx {
        if app.enc_external_pub_path.is_empty() {
            app.lang
                .pick(
                    "<Enter to type ycxpub1... / path, or press 'f' / Ctrl+O to browse .asc>",
                    "<按 Enter 粘贴 ycxpub1... 或路径，或按 'f' / Ctrl+O 浏览 .asc>",
                )
                .to_string()
        } else {
            sanitize_for_terminal(&app.enc_external_pub_path)
        }
    } else if app.enc_external_pub_path.is_empty() {
        app.lang
            .pick(
                "<N/A — press Enter or 'f' here for ycxpub1... or external .asc file>",
                "<当前未启用 — 在此按 Enter 或 'f' 可切换为 ycxpub1... 或外部 .asc 文件>",
            )
            .to_string()
    } else {
        let safe_ext = sanitize_for_terminal(&app.enc_external_pub_path);
        match app.lang {
            UiLang::En => {
                format!("{} (inactive — select External mode above)", safe_ext)
            }
            UiLang::Zh => {
                format!("{} (未生效 — 需在上方选择外部公钥模式)", safe_ext)
            }
        }
    }
}

fn encrypt_sig_desc(app: &TuiApp) -> String {
    let own_signers = app.own_signing_keys();
    if app.enc_key_choice == 1 {
        app.lang
            .pick(
                "N/A (Symmetric Argon2id + XChaCha20-Poly1305 AEAD)",
                "不适用（纯口令对称加密 Argon2id + XChaCha20-Poly1305）",
            )
            .to_string()
    } else if app.enc_key_choice == 0 {
        app.lang
            .pick(
                "[x] Auto (Sign with newly generated Ed25519 key)",
                "[x] 自动签名（使用本次新生成的 Ed25519 私钥）",
            )
            .to_string()
    } else if !app.enc_sign_file {
        app.lang
            .pick(
                "[ ] Unsigned (X25519 AEAD only — ←/→ or Space to sign)",
                "[ ] 不签名（仅 X25519 AEAD 加密 — ←/→ 或空格开启签名）",
            )
            .to_string()
    } else if let Some(sk) = own_signers.get(app.enc_sign_key_idx) {
        let safe_disp = sanitize_for_terminal(&sk.display_name());
        match app.lang {
            UiLang::En => format!("[x] Sign with Own Key: {}", safe_disp),
            UiLang::Zh => format!("[x] 使用本机私钥签名: {}", safe_disp),
        }
    } else {
        app.lang
            .pick(
                "⚠️ No own Ed25519 signing key in keystore (press Space for Unsigned)",
                "⚠️ 本机暂无可用于签名的 Ed25519 私钥（按空格切回不签名）",
            )
            .to_string()
    }
}

fn encrypt_instr_desc(app: &TuiApp) -> String {
    if app.enc_key_choice == 1 {
        app.lang.pick("N/A (Symmetric mode)", "不适用（纯口令对称模式）").to_string()
    } else if app.enc_no_instructions {
        app.lang
            .pick(
                "[x] Skip .decrypt.txt (default, privacy-safe)",
                "[x] 跳过伴随指引 .decrypt.txt（默认防泄密）",
            )
            .to_string()
    } else {
        app.lang
            .pick(
                "[ ] Skip .decrypt.txt (currently WRITING <output>.decrypt.txt)",
                "[ ] 跳过伴随指引（当前将写入 <输出>.decrypt.txt）",
            )
            .to_string()
    }
}

pub(super) fn render_encrypt_tab(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let ext_idx = app.external_recipient_choice_idx();
    let recipient_label = encrypt_recipient_label(app, ext_idx);
    let ext_key_value = encrypt_ext_key_value(app, ext_idx);
    let sig_desc = encrypt_sig_desc(app);
    let instr_desc = encrypt_instr_desc(app);

    let field_line = |idx: usize, label: &str, value: String| -> Line {
        let active = app.enc_focus == idx;
        let editing = active && app.enc_editing && matches!(idx, 0 | 1 | 3);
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
        } else {
            Style::default()
        };
        Line::from(Span::styled(
            format!("{}{} {}", marker, pad_display_width(label, 28), value),
            style,
        ))
    };

    let lines = vec![
        Line::from(app.lang.pick(
            "↑/↓: Navigate | Enter: Edit/Toggle | 'f' / Ctrl+O: File Browser | Ctrl+U: Clear",
            "↑/↓: 切换字段 | Enter: 编辑/切换 | 'f' / Ctrl+O: 浏览文件 | Ctrl+U: 清空 | ?: 说明",
        )),
        Line::from(""),
        field_line(
            0,
            app.lang.pick("1. Input File:", "1. 待加密文件:"),
            if app.enc_input_path.is_empty() {
                app.lang
                    .pick(
                        "<Enter to type, or press 'f' / Ctrl+O to browse files>",
                        "<按 Enter 输入路径，或按 'f' / Ctrl+O 打开文件浏览器>",
                    )
                    .into()
            } else {
                sanitize_for_terminal(&app.enc_input_path)
            },
        ),
        field_line(
            1,
            app.lang.pick("2. Output File (optional):", "2. 输出路径 (可选):"),
            if app.enc_output_path.is_empty() {
                if app.enc_key_choice == 1 {
                    app.lang
                        .pick(
                            "<default: anonymous <random>.enc>",
                            "<默认: 匿名随机名 <random>.enc>",
                        )
                        .into()
                } else {
                    app.lang
                        .pick(
                            "<default: anonymous <random>.pubenc>",
                            "<默认: 匿名随机名 <random>.pubenc>",
                        )
                        .into()
                }
            } else {
                sanitize_for_terminal(&app.enc_output_path)
            },
        ),
        field_line(
            2,
            app.lang.pick("3. Recipient / Mode (←/→):", "3. 接收方 / 模式 (←/→):"),
            recipient_label,
        ),
        field_line(
            3,
            app.lang.pick("4. External PubKey (.asc):", "4. 外部公钥 (.asc):"),
            ext_key_value,
        ),
        field_line(
            4,
            app.lang.pick("5. Signing Key (←/→/Space):", "5. 签名私钥 (←/→/空格):"),
            sig_desc,
        ),
        field_line(
            5,
            app.lang.pick("6. Companion .decrypt.txt:", "6. 伴随解密指引文件:"),
            instr_desc,
        ),
        field_line(
            6,
            app.lang.pick("7. Overwrite (--force):", "7. 覆盖已有输出 (--force):"),
            if app.enc_force {
                app.lang.pick("[x] Yes", "[x] 允许覆盖").into()
            } else {
                app.lang.pick("[ ] No (Safe create_new)", "[ ] 否（安全禁止覆盖）").into()
            },
        ),
        Line::from(""),
        field_line(
            7,
            app.lang.pick("Action:", "执行操作:"),
            app.lang
                .pick("[ 🚀 Execute Encryption (Press Enter) ]", "[ 🚀 开始加密 (按 Enter 执行) ]")
                .into(),
        ),
    ];

    let panel = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title(app.lang.pick(
            " File Encryption (Decoupled Recipient & Own Signing Key | Symmetric SGPGv3) ",
            " 文件加密（非对称公钥 .pubenc 可分离签名 | 纯口令对称 .enc） ",
        )))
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

fn render_decrypt_form(frame: &mut Frame, app: &TuiApp, area: Rect, is_sym_file: bool) {
    let own_dec_keys = app.own_decrypt_keys();

    let key_label = if is_sym_file {
        app.lang.pick("<N/A — Symmetric (Password Only)>", "<不适用 — 纯口令对称文件>").to_string()
    } else if let Some(k) = own_dec_keys.get(app.dec_key_idx) {
        format!("🔑 {}", sanitize_for_terminal(&k.display_name()))
    } else {
        app.lang
            .pick("<No Own X25519 Private Key in keystore>", "<本机密钥库无 X25519 解密私钥>")
            .to_string()
    };

    let signer_label = if !app.dec_signer_arg.trim().is_empty() {
        sanitize_for_terminal(&app.dec_signer_arg)
    } else if app.dec_signer_choice > 0 {
        if let Some(peer) = app.verifiable_signer_keys().get(app.dec_signer_choice - 1) {
            format!(
                "👤 {}: {}",
                app.lang.pick("Keyring", "密钥环"),
                sanitize_for_terminal(&peer.display_name())
            )
        } else {
            app.lang.pick("<Self: Decryption Key Owner>", "<自身：与解密密钥同属主>").to_string()
        }
    } else if is_sym_file {
        app.lang.pick("<N/A — Symmetric (Unsigned)>", "<不适用 — 纯口令对称（无签名）>").to_string()
    } else {
        app.lang.pick("<Self: Decryption Key Owner>", "<自身：与解密密钥同属主>").to_string()
    };

    let require_sig_label = if is_sym_file {
        app.lang.pick("<N/A — Symmetric (Unsigned)>", "<不适用 — 纯口令对称（无签名）>").to_string()
    } else if app.dec_require_sig {
        app.lang.pick("[x] Yes", "[x] 是（必须验签）").to_string()
    } else {
        app.lang.pick("[ ] Optional", "[ ] 可选（允许无签名）").to_string()
    };

    let field_line = |idx: usize, label: &str, value: String| -> Line {
        let active = app.dec_focus == idx;
        let editing = active && app.dec_editing && (idx == 0 || idx == 1 || idx == 3);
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
        } else {
            Style::default()
        };
        Line::from(Span::styled(
            format!("{}{} {}", marker, pad_display_width(label, 26), value),
            style,
        ))
    };

    let form_lines = vec![
        Line::from(app.lang.pick(
            "↑/↓: Move | ←/→: Cycle Key/Signer | Enter: Edit/Run | 'f'/Ctrl+O: Browse",
            "↑/↓: 切换字段 | ←/→: 切换密钥/签名方 | Enter: 编辑/解密 | 'f'/Ctrl+O: 浏览",
        )),
        Line::from(""),
        field_line(
            0,
            app.lang.pick("1. Encrypted File:", "1. 待解密文件:"),
            if app.dec_input_path.is_empty() {
                app.lang
                    .pick(
                        "<Enter to type, or press 'f' / Ctrl+O to browse .pubenc/.enc>",
                        "<按 Enter 输入路径，或按 'f' / Ctrl+O 浏览 .pubenc/.enc 文件>",
                    )
                    .into()
            } else {
                sanitize_for_terminal(&app.dec_input_path)
            },
        ),
        field_line(
            1,
            app.lang.pick("2. Output File (opt):", "2. 输出路径 (可选):"),
            if app.dec_output_path.is_empty() {
                app.lang
                    .pick("<default: strip .pubenc / .enc>", "<默认: 去除 .pubenc / .enc 后缀>")
                    .into()
            } else {
                sanitize_for_terminal(&app.dec_output_path)
            },
        ),
        field_line(2, app.lang.pick("3. Private Key (←/→):", "3. 解密私钥 (←/→):"), key_label),
        field_line(
            3,
            app.lang.pick("4. Expected Signer (←/→):", "4. 期望签名方 (←/→):"),
            signer_label,
        ),
        field_line(4, app.lang.pick("5. Require Signature:", "5. 强制验签:"), require_sig_label),
        field_line(
            5,
            app.lang.pick("6. Overwrite (--force):", "6. 覆盖输出 (--force):"),
            if app.dec_force {
                app.lang.pick("[x] Yes", "[x] 允许覆盖").into()
            } else {
                app.lang.pick("[ ] No", "[ ] 否").into()
            },
        ),
        Line::from(""),
        field_line(
            6,
            app.lang.pick("Action:", "执行操作:"),
            app.lang.pick("[ 🔓 Decrypt & Verify ]", "[ 🔓 解密并验签 ]").into(),
        ),
    ];

    let form =
        Paragraph::new(form_lines)
            .block(Block::default().borders(Borders::ALL).title(
                app.lang.pick(
                    " Decrypt & Verify (Verify-Before-Write) ",
                    " 解密与验签（先验签后落盘） ",
                ),
            ))
            .wrap(Wrap { trim: false });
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
            inspect_lines.push(Line::from(Span::styled(
                format!("  ❌ {}", sanitize_for_terminal(err)),
                Style::default().fg(Color::Red),
            )));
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
