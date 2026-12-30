//! 加解密结果摘要弹窗渲染

use crate::tui::app::{CompanionInstrStatus, SummaryKind, TuiApp};
use crate::tui::i18n::UiLang;
use crate::tui::ui::{centered_rect_min, format_bytes};
use ratatui::{
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph, Wrap},
    Frame,
};
use std::path::Path;
use yacrypt_core::{keystore::KeyVerifyReport, utils::sanitize_for_terminal};

fn summary_title_and_mode(kind: &SummaryKind, lang: UiLang) -> (&'static str, &'static str) {
    match (kind, lang) {
        (SummaryKind::EncryptNewKeypair, UiLang::En) => (
            " ✅ Encryption Completed ",
            "Hybrid Public-Key + Ed25519 Signature (SCFv3 · Fresh Keypair)",
        ),
        (SummaryKind::EncryptNewKeypair, UiLang::Zh) => {
            (" ✅ 加密已完成 ", "SCFv3 非对称公钥混合加密 + 内层加密 Ed25519 签名（新建密钥对）")
        }
        (SummaryKind::EncryptExistingSigned, UiLang::En) => {
            (" ✅ Encryption Completed ", "Hybrid Public-Key + Encrypted Ed25519 Signature (SCFv3)")
        }
        (SummaryKind::EncryptExistingSigned, UiLang::Zh) => {
            (" ✅ 加密已完成 ", "SCFv3 非对称公钥混合加密 + 内层加密 Ed25519 签名")
        }
        (SummaryKind::EncryptExistingUnsigned, UiLang::En) => {
            (" ✅ Encryption Completed ", "Hybrid Public-Key Only — Unsigned (SCFv3)")
        }
        (SummaryKind::EncryptExistingUnsigned, UiLang::Zh) => {
            (" ✅ 加密已完成 ", "SCFv3 非对称公钥混合加密（无签名，长度混淆填充）")
        }
        (SummaryKind::EncryptSymmetric, UiLang::En) => {
            (" ✅ Encryption Completed ", "Symmetric Password-Only Encryption (SGPGv3)")
        }
        (SummaryKind::EncryptSymmetric, UiLang::Zh) => {
            (" ✅ 加密已完成 ", "SGPGv3 纯口令对称加密（无需私钥，STREAM + CTX）")
        }
        (SummaryKind::DecryptPubenc, UiLang::En) => (
            " ✅ Decryption & Verification Completed ",
            "Hybrid Public-Key Decryption (SCFv3, Verified Before Visible)",
        ),
        (SummaryKind::DecryptPubenc, UiLang::Zh) => {
            (" ✅ 解密与验签已完成 ", "SCFv3 非对称公钥解密（已先验签后发布）")
        }
        (SummaryKind::DecryptSymmetric, UiLang::En) => {
            (" ✅ Decryption Completed ", "Symmetric Password-Only Decryption (SGPGv3)")
        }
        (SummaryKind::DecryptSymmetric, UiLang::Zh) => (" ✅ 解密已完成 ", "SGPGv3 纯口令对称解密"),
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

pub(super) fn render_operation_summary_modal(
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

    if let Some(ref arch) = app.last_archive_summary {
        let arch_line = if arch.is_extract {
            match app.lang {
                UiLang::En => format!(
                    "  Extracted Archive:  📦 {} file(s), {} dir(s), {} (strict 0700/0600, zero temp .tar)",
                    arch.file_count,
                    arch.dir_count,
                    format_bytes(arch.total_bytes),
                ),
                UiLang::Zh => format!(
                    "  安全解包统计：      📦 {} 文件, {} 目录, {}（严格 0700/0600，零中间 .tar）",
                    arch.file_count,
                    arch.dir_count,
                    format_bytes(arch.total_bytes),
                ),
            }
        } else {
            let hidden_part = if arch.hidden_file_count > 0 {
                match app.lang {
                    UiLang::En => format!(" ({} hidden)", arch.hidden_file_count),
                    UiLang::Zh => format!("（含 {} 隐藏）", arch.hidden_file_count),
                }
            } else {
                String::new()
            };
            let skip_part = if arch.skipped_special_count > 0 {
                match app.lang {
                    UiLang::En => format!(", {} special skipped", arch.skipped_special_count),
                    UiLang::Zh => format!("，跳过 {} 特殊文件", arch.skipped_special_count),
                }
            } else {
                String::new()
            };
            match app.lang {
                UiLang::En => format!(
                    "  Archived Stream:    📦 {} file(s){}, {} dir(s), {}{} (PAX/USTAR)",
                    arch.file_count,
                    hidden_part,
                    arch.dir_count,
                    format_bytes(arch.total_bytes),
                    skip_part,
                ),
                UiLang::Zh => format!(
                    "  流式归档统计：      📦 {} 文件{}, {} 目录, {}{}（PAX/USTAR）",
                    arch.file_count,
                    hidden_part,
                    arch.dir_count,
                    format_bytes(arch.total_bytes),
                    skip_part,
                ),
            }
        };
        lines.push(Line::from(Span::styled(arch_line, Style::default().fg(Color::Cyan))));
    }

    if matches!(kind, SummaryKind::DecryptPubenc | SummaryKind::DecryptSymmetric) {
        if let Some(hint) = app.last_decrypted_file_hint {
            let hint_line = match app.lang {
                UiLang::En => format!(
                    "  Detected Type:      💡 {} (.{}) — consider renaming or specifying Output File",
                    hint.label, hint.suggested_ext
                ),
                UiLang::Zh => format!(
                    "  检测文件类型：      💡 {} (.{}) — 建议重命名补全后缀或指定输出路径",
                    hint.label, hint.suggested_ext
                ),
            };
            lines.push(Line::from(Span::styled(hint_line, Style::default().fg(Color::Cyan))));
        }
    }

    push_summary_companion_line(&mut lines, companion_instr, app.lang);
    lines.push(Line::from(""));
    push_summary_guidance_lines(&mut lines, kind, app.lang);
    lines.push(Line::from(""));
    let is_encrypt = matches!(
        kind,
        SummaryKind::EncryptNewKeypair
            | SummaryKind::EncryptExistingSigned
            | SummaryKind::EncryptExistingUnsigned
            | SummaryKind::EncryptSymmetric
    );
    let footer_hint = if is_encrypt {
        app.lang.pick(
            "  [d] Open in Decrypt  |  [Enter / Esc] Close  |  [?] Guide  |  [Shift+L] 中文",
            "  [d] 填入解密页  |  [Enter / Esc] 关闭  |  [?] 文件说明  |  [Shift+L] EN",
        )
    } else {
        app.lang.pick(
            "  [Enter / Esc] Close  |  [?] Full File & Secrecy Guide  |  [Shift+L] 中文",
            "  [Enter / Esc] 关闭  |  [?] 打开完整文件与保密说明手册  |  [Shift+L] EN",
        )
    };
    lines.push(Line::from(Span::styled(
        footer_hint,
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

pub(super) fn render_key_verify_result_modal(
    frame: &mut Frame,
    app: &TuiApp,
    report: &KeyVerifyReport,
) {
    let area = centered_rect_min(90, 90, 74, 21, frame.area());
    frame.render_widget(Clear, area);

    let has_warnings = !report.permission_warnings.is_empty();
    let border_color = if has_warnings { Color::Yellow } else { Color::Green };
    let title = if has_warnings {
        app.lang.pick(
            " ⚠️ Key Backup Self-Check (Permission Warnings) ",
            " ⚠️ 密钥备份自检完成（发现权限告警） ",
        )
    } else {
        app.lang.pick(
            " ✅ Key Backup Integrity & Password Self-Check Passed ",
            " ✅ 密钥备份完好性与口令演练自检通过 ",
        )
    };

    let mut lines = vec![
        Line::from(format!("  {} {}", app.lang.pick("FP:", "指纹:"), report.fingerprint)),
        Line::from(Span::styled(
            format!(
                "  {} ✅ (m={} KiB, t={}, p={}, mode {:04o})",
                app.lang.pick("Ed25519 Private Key:", "Ed25519 私钥解锁："),
                report.ed25519_argon2.0,
                report.ed25519_argon2.1,
                report.ed25519_argon2.2,
                report.ed25519_priv_mode
            ),
            Style::default().fg(Color::Green),
        )),
        Line::from(format!(
            "  {} {}",
            app.lang.pick("Ed25519 Public Key: ", "Ed25519 公钥核验："),
            if report.ed25519_pub_verified {
                app.lang.pick("✅ Matches public_<FP>.asc", "✅ 与 public_<FP>.asc 一致")
            } else {
                app.lang
                    .pick("⚠️ public_<FP>.asc missing", "⚠️ 缺少 public_<FP>.asc（AAD 指纹已验证）")
            }
        )),
        Line::from(Span::styled(
            format!(
                "  {} ✅ (m={} KiB, t={}, p={}, mode {:04o})",
                app.lang.pick("X25519 Private Key: ", "X25519 私钥解锁： "),
                report.x25519_argon2.0,
                report.x25519_argon2.1,
                report.x25519_argon2.2,
                report.x25519_priv_mode
            ),
            Style::default().fg(Color::Green),
        )),
        Line::from(format!(
            "  {} {}",
            app.lang.pick("X25519 Public Key:  ", "X25519 公钥核验： "),
            if report.x25519_pub_verified {
                app.lang
                    .pick("✅ Matches x25519_public_<FP>.asc", "✅ 与 x25519_public_<FP>.asc 一致")
            } else {
                app.lang.pick("⚠️ x25519_public_<FP>.asc missing", "⚠️ 缺少 x25519_public_<FP>.asc")
            }
        )),
        Line::from(format!(
            "  {} {} (mode {:04o}, expected 0700)",
            app.lang.pick("Keystore Directory: ", "密钥库目录权限：  "),
            if report.keystore_dir_strict {
                app.lang.pick("✅ Strict", "✅ 合规")
            } else {
                app.lang.pick("⚠️ Permissive", "⚠️ 偏宽")
            },
            report.keystore_dir_mode
        )),
    ];

    if report.permission_warnings.is_empty() {
        lines.push(Line::from(Span::styled(
            app.lang.pick(
                "  Permissions Audit:   ✅ All checked paths meet 0700/0600 baseline",
                "  权限基线审计：       ✅ 目录与私钥备份均符合 0700/0600 最小权限",
            ),
            Style::default().fg(Color::Green),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            app.lang.pick("  ⚠️ Permission Warnings:", "  ⚠️ 权限基线告警（请收紧权限）："),
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )));
        for warn in &report.permission_warnings {
            let short_name = warn
                .path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| warn.path.display().to_string());
            lines.push(Line::from(Span::styled(
                format!(
                    "    • {} ({:04o} -> chmod {:04o})",
                    sanitize_for_terminal(&short_name),
                    warn.actual_mode,
                    warn.expected_mode
                ),
                Style::default().fg(Color::Yellow),
            )));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        app.lang.pick(
            "  🔒 Read-only: zero plaintext written; keys zeroized in memory.",
            "  🔒 全程只读演练：零明文落盘，私钥材料已在内存中立即清零。",
        ),
        Style::default().fg(Color::Cyan),
    )));
    lines.push(Line::from(Span::styled(
        app.lang.pick(
            "  [Enter / Esc] Close  |  [Shift+L] 中文",
            "  [Enter / Esc] 关闭  |  [Shift+L] EN",
        ),
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
    )));

    let block = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .style(Style::default().fg(border_color))
                .title(title),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(block, area);
}
