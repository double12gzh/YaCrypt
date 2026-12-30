use super::*;
use crate::tui::app::{CompanionInstrStatus, SummaryKind};
use ratatui::{backend::TestBackend, buffer::Buffer, Terminal};
use std::path::PathBuf;
use yacrypt_core::keystore::KeyringEntry;
use zeroize::Zeroizing;

fn buffer_text(buf: &Buffer) -> String {
    let area = buf.area;
    let mut out = String::new();
    for y in area.y..area.bottom() {
        for x in area.x..area.right() {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn render_logical_text(terminal: &mut Terminal<TestBackend>, app: &TuiApp) -> String {
    let mut out = String::new();
    terminal
        .draw(|f| {
            render(f, app);
            let buf = f.buffer_mut();
            let area = buf.area;
            for y in area.y..area.bottom() {
                let mut x = area.x;
                while x < area.right() {
                    let cell = &buf[(x, y)];
                    let sym = cell.symbol();
                    if !cell.skip {
                        out.push_str(sym);
                    }
                    let advance = Line::from(sym).width().max(1) as u16;
                    x = x.saturating_add(advance);
                }
                out.push('\n');
            }
        })
        .unwrap();
    out
}

#[test]
fn headless_render_all_tabs_and_modals_succeeds() {
    let backend = TestBackend::new(100, 30);
    let mut terminal = Terminal::new(backend).unwrap();
    let mut app = TuiApp::new(PathBuf::from("non_existent_keystore_for_test"));

    for tab in [ActiveTab::Keyring, ActiveTab::Encrypt, ActiveTab::Decrypt, ActiveTab::Password] {
        app.switch_tab(tab);
        terminal.draw(|f| render(f, &app)).unwrap();
    }

    app.modal = ModalState::NewKeypair { for_encrypt: false, auto_generate: false, focus_field: 1 };
    terminal.draw(|f| render(f, &app)).unwrap();

    app.modal = ModalState::SymmetricPassword { focus_field: 0 };
    terminal.draw(|f| render(f, &app)).unwrap();

    app.busy_message = Some("Testing busy overlay".into());
    terminal.draw(|f| render(f, &app)).unwrap();
    app.busy_message = None;

    app.open_file_browser(crate::tui::app::FileBrowserTarget::EncryptInput);
    terminal.draw(|f| render(f, &app)).unwrap();
}

#[test]
fn keyring_viewport_scrolling_keeps_bottom_selection_visible_and_plain_copy_has_no_borders() {
    let mut terminal = Terminal::new(TestBackend::new(72, 12)).unwrap();
    let mut app = TuiApp::new(PathBuf::from("non_existent_keystore_for_test"));

    app.keyring = (0..18)
        .map(|idx| KeyringEntry {
            fingerprint: format!("{:064X}", idx + 1),
            label: Some(format!("peer_{idx:02}")),
            ed25519_pub_path: None,
            ed25519_enc_path: None,
            x25519_pub_path: None,
            x25519_enc_path: None,
            instr_path: None,
        })
        .collect();
    app.selected_key_idx = 17;
    terminal.draw(|f| render(f, &app)).unwrap();
    let rendered = buffer_text(terminal.backend().buffer());
    assert!(
        rendered.contains("peer_17"),
        "bottom keyring selection peer_17 scrolled off-screen:\n{}",
        rendered
    );

    // Borderless plain-copy view for 64-char backup password on 72-col viewport
    let pw64 = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdEfGhIjKlMnOpQrStUvWxYz";
    assert_eq!(pw64.len(), 64);
    app.one_time_backup_pass = Some(Zeroizing::new(pw64.to_string()));
    app.modal = ModalState::GeneratedPasswordDisplay {
        fingerprint: "A".repeat(64),
        confirmed_saved: false,
        plain_copy_mode: true,
    };
    terminal.draw(|f| render(f, &app)).unwrap();
    let plain_rendered = buffer_text(terminal.backend().buffer());
    assert!(plain_rendered.contains(pw64), "64-char password missing:\n{}", plain_rendered);
    assert!(
        !plain_rendered.contains('│'),
        "plain copy view must not contain box border '│':\n{}",
        plain_rendered
    );
}

#[test]
fn utf8_password_mask_counts_chars_not_bytes() {
    let mut terminal = Terminal::new(TestBackend::new(90, 24)).unwrap();
    let mut app = TuiApp::new(PathBuf::from("non_existent_keystore_for_test"));
    app.password_buf = Zeroizing::new("密码🔑".into()); // 3 Unicode scalar values, 10 UTF-8 bytes
    app.modal = ModalState::PasswordPrompt {
        title: "UTF-8 Mask Test".into(),
        action: crate::tui::app::PasswordAction::DecryptSymmetricFile,
    };
    terminal.draw(|f| render(f, &app)).unwrap();
    let rendered = buffer_text(terminal.backend().buffer());
    assert!(rendered.contains("> ***_"), "expected 3 asterisks for 3 chars:\n{}", rendered);
    assert!(!rendered.contains("****_"));
}

#[test]
fn backup_password_renders_single_line_on_80x24_and_wraps_without_truncation_on_50x20_plain_copy() {
    let pw64 = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdEfGhIjKlMnOpQrStUvWxYz";
    assert_eq!(pw64.len(), 64);

    // 1. Standard 80x24 bordered modal must keep the entire 64-char password on one line
    let mut term80 = Terminal::new(TestBackend::new(80, 24)).unwrap();
    let mut app = TuiApp::new(PathBuf::from("non_existent_keystore_for_test"));
    app.one_time_backup_pass = Some(Zeroizing::new(pw64.to_string()));
    app.modal = ModalState::GeneratedPasswordDisplay {
        fingerprint: "B".repeat(64),
        confirmed_saved: false,
        plain_copy_mode: false,
    };
    term80.draw(|f| render(f, &app)).unwrap();
    let bordered_80 = buffer_text(term80.backend().buffer());
    assert!(
        bordered_80.lines().any(|line| line.contains(pw64)),
        "expected unbroken 64-char password on a single line in 80x24 bordered dialog:\n{}",
        bordered_80
    );

    // 2. Narrow 50x20 plain-copy view must wrap without clipping tail chars and without '│'
    let mut term50 = Terminal::new(TestBackend::new(50, 20)).unwrap();
    app.modal = ModalState::GeneratedPasswordDisplay {
        fingerprint: "B".repeat(64),
        confirmed_saved: false,
        plain_copy_mode: true,
    };
    term50.draw(|f| render(f, &app)).unwrap();
    let plain_50 = buffer_text(term50.backend().buffer());
    assert!(
        !plain_50.contains('│'),
        "50x20 plain copy view must not contain '│' borders:\n{}",
        plain_50
    );
    let flattened: String = plain_50.lines().map(|l| l.trim_end()).collect::<Vec<_>>().join("");
    assert!(
        flattened.contains(pw64),
        "50x20 plain copy view truncated 64-char password:\n{}",
        plain_50
    );
}

#[test]
fn decrypt_tab_symmetric_file_shows_unsigned_na_instead_of_require_sig_yes() {
    let mut terminal = Terminal::new(TestBackend::new(110, 28)).unwrap();
    let mut app = TuiApp::new(PathBuf::from("non_existent_keystore_for_test"));
    app.switch_tab(ActiveTab::Decrypt);
    app.dec_input_path = "secret.txt.enc".into();
    app.dec_inspected =
        Some(Ok(yacrypt_core::workflow::InspectedFile::Sgpg(yacrypt_core::workflow::SgpgInfo {
            format_version: 3,
            blob_type: Some("file".into()),
            fingerprint: None,
            mem_kib: 65536,
            t_cost: 3,
            p_cost: 4,
            ciphertext_len: 1088,
            padding_enabled: true,
        })));
    terminal.draw(|f| render(f, &app)).unwrap();
    let rendered = buffer_text(terminal.backend().buffer());
    assert!(
        rendered.contains("<N/A — Symmetric (Unsigned)>"),
        "expected symmetric unsigned N/A indicator:\n{}",
        rendered
    );
    assert!(
        !rendered.contains("5. Require Signature:      [x] Yes"),
        "must not mislead user that signature verification is active on SGPGv3:\n{}",
        rendered
    );

    // SCFv3 inspector must indicate concealed AEAD signature and length padding, without false unsigned warning
    app.dec_input_path = "secret.txt.pubenc".into();
    app.dec_require_sig = true;
    app.dec_inspected = Some(Ok(yacrypt_core::workflow::InspectedFile::Pubenc(
        yacrypt_core::workflow::PubencInfo {
            format_version: 3,
            ephemeral_pub_hex: "ab".repeat(32),
            ciphertext_len: 1536,
            padding_enabled: true,
        },
    )));
    let rendered_v3 = render_logical_text(&mut terminal, &app);
    assert!(rendered_v3.contains("SCFv3"), "expected SCFv3 label:\n{}", rendered_v3);
    assert!(
        rendered_v3.contains("Concealed in AEAD"),
        "expected concealed signature info:\n{}",
        rendered_v3
    );
    assert!(
        rendered_v3.contains("Enabled (Random+Padme)"),
        "expected padding info:\n{}",
        rendered_v3
    );
    assert!(
        !rendered_v3.contains("File Is Unsigned"),
        "must not falsely claim SCFv3 file is unsigned:\n{}",
        rendered_v3
    );
}

#[test]
fn chinese_locale_renders_tabs_modals_and_preserves_password_and_file_browser_invariants() {
    let mut terminal = Terminal::new(TestBackend::new(112, 32)).unwrap();
    let mut app =
        TuiApp::new_with_lang(PathBuf::from("non_existent_keystore_for_test"), UiLang::Zh);
    app.keyring = vec![KeyringEntry {
        fingerprint: "A".repeat(64),
        label: Some("alice".into()),
        ed25519_pub_path: Some(PathBuf::from("/tmp/public_A.asc")),
        ed25519_enc_path: Some(PathBuf::from("/tmp/private_A.asc.enc")),
        x25519_pub_path: Some(PathBuf::from("/tmp/x25519_public_A.asc")),
        x25519_enc_path: Some(PathBuf::from("/tmp/x25519_private_A.asc.enc")),
        instr_path: Some(PathBuf::from("/tmp/recovery_instructions_A.txt")),
    }];

    // 1. Keyring tab shows Chinese tabs + inline role & secrecy tags
    let keyring_zh = render_logical_text(&mut terminal, &app);
    assert!(keyring_zh.contains("密钥环"), "missing Chinese tab title:\n{}", keyring_zh);
    assert!(keyring_zh.contains("绝密核心"), "missing Keyring secrecy tag:\n{}", keyring_zh);

    for tab in [ActiveTab::Encrypt, ActiveTab::Decrypt, ActiveTab::Password] {
        app.switch_tab(tab);
        terminal.draw(|f| render(f, &app)).unwrap();
    }

    // 2. OperationSummary in En & Zh
    app.modal = ModalState::OperationSummary {
        kind: SummaryKind::EncryptExistingSigned,
        output_path: PathBuf::from("/tmp/memo.txt.pubenc"),
        key_fingerprint: Some("B".repeat(64)),
        verified_signer_fp: None,
        companion_instr: CompanionInstrStatus::Written(PathBuf::from(
            "/tmp/memo.txt.pubenc.decrypt.txt",
        )),
    };
    let sum_zh = render_logical_text(&mut terminal, &app);
    assert!(sum_zh.contains("加密已完成"), "missing Zh summary title:\n{}", sum_zh);
    app.lang = UiLang::En;
    let sum_en = render_logical_text(&mut terminal, &app);
    assert!(sum_en.contains("Encryption Completed"), "missing En summary title:\n{}", sum_en);

    // 3. HelpGuide scrollable render in En & Zh
    app.modal = ModalState::HelpGuide { scroll: 0 };
    terminal.draw(|f| render(f, &app)).unwrap();
    app.lang = UiLang::Zh;
    app.modal = ModalState::HelpGuide { scroll: 8 };
    let help_zh = render_logical_text(&mut terminal, &app);
    assert!(help_zh.contains("文件全解"), "missing Zh HelpGuide title:\n{}", help_zh);

    // 4. 80x24 Zh GeneratedPasswordDisplay with backup_modal_encrypted_file keeps 64-char password unbroken on 1 line
    let pw64 = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdEfGhIjKlMnOpQrStUvWxYz";
    let mut term80 = Terminal::new(TestBackend::new(80, 24)).unwrap();
    app.one_time_backup_pass = Some(Zeroizing::new(pw64.to_string()));
    app.backup_modal_encrypted_file = Some(PathBuf::from("/tmp/secret.txt.pubenc"));
    app.pending_post_backup_summary = Some(ModalState::OperationSummary {
        kind: SummaryKind::EncryptNewKeypair,
        output_path: PathBuf::from("/tmp/secret.txt.pubenc"),
        key_fingerprint: Some("C".repeat(64)),
        verified_signer_fp: Some("C".repeat(64)),
        companion_instr: CompanionInstrStatus::None,
    });
    app.modal = ModalState::GeneratedPasswordDisplay {
        fingerprint: "C".repeat(64),
        confirmed_saved: false,
        plain_copy_mode: false,
    };
    let pw_zh_80 = render_logical_text(&mut term80, &app);
    assert!(
        pw_zh_80.lines().any(|line| line.contains(pw64)),
        "Zh 80x24 GeneratedPasswordDisplay broke 64-char password:\n{}",
        pw_zh_80
    );
    assert!(
        pw_zh_80.contains("secret.txt.pubenc"),
        "Zh GeneratedPasswordDisplay missing encrypted output path:\n{}",
        pw_zh_80
    );
    assert!(
        pw_zh_80.contains("用途：用于解锁刚生成的"),
        "Zh GeneratedPasswordDisplay missing purpose explanation:\n{}",
        pw_zh_80
    );
    assert!(
        pw_zh_80.contains("清零并查看加密结果"),
        "Zh GeneratedPasswordDisplay missing View Summary Enter hint:\n{}",
        pw_zh_80
    );

    // 5. FileBrowser in Zh on 80x12 keeps parent entry visible
    let fb_dir = std::env::temp_dir().join(format!("yacrypt_ui_zh_fb_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&fb_dir);
    std::fs::create_dir_all(&fb_dir).unwrap();
    std::fs::write(fb_dir.join("note.txt"), b"hi").unwrap();
    app.one_time_backup_pass = None;
    app.backup_modal_encrypted_file = None;
    app.open_file_browser_in_dir(
        crate::tui::app::FileBrowserTarget::EncryptInput,
        fb_dir.clone(),
        false,
    );
    let mut term_fb = Terminal::new(TestBackend::new(80, 12)).unwrap();
    let fb_zh = render_logical_text(&mut term_fb, &app);
    assert!(fb_zh.contains(".. (上级目录)"), "expected Zh parent entry on 80x12:\n{}", fb_zh);
    let _ = std::fs::remove_dir_all(&fb_dir);
}

#[test]
fn recipient_pubkey_browser_title_and_sub_mib_argon2_kib_display() {
    let mut terminal = Terminal::new(TestBackend::new(110, 28)).unwrap();
    let mut app = TuiApp::new(PathBuf::from("non_existent_keystore_for_test"));

    // 1. External recipient public key FileBrowser shows dedicated recipient key title
    app.switch_tab(ActiveTab::Encrypt);
    app.enc_focus = 3;
    app.handle_key_event(crossterm::event::KeyEvent::new(
        crossterm::event::KeyCode::Char('f'),
        crossterm::event::KeyModifiers::NONE,
    ));
    let fb_en = render_logical_text(&mut terminal, &app);
    assert!(
        fb_en.contains("Select Recipient X25519 Public Key (.asc)"),
        "expected dedicated recipient key browser title:\n{}",
        fb_en
    );
    app.modal = ModalState::None;

    // 2. <1024 KiB Argon2 m_cost renders exact KiB instead of truncating to "0 MiB"
    app.switch_tab(ActiveTab::Decrypt);
    app.dec_input_path = "fast_test.enc".into();
    app.dec_inspected =
        Some(Ok(yacrypt_core::workflow::InspectedFile::Sgpg(yacrypt_core::workflow::SgpgInfo {
            format_version: 3,
            blob_type: Some("file".into()),
            fingerprint: None,
            mem_kib: 256,
            t_cost: 1,
            p_cost: 1,
            ciphertext_len: 1088,
            padding_enabled: true,
        })));
    let insp_en = render_logical_text(&mut terminal, &app);
    assert!(insp_en.contains("256 KiB"), "expected 256 KiB instead of 0 MiB:\n{}", insp_en);
    assert!(!insp_en.contains(" 0 MiB,"), "must not render 0 MiB:\n{}", insp_en);
}

#[test]
fn file_browser_renders_modal_error_and_output_space_hint() {
    let fb_dir = std::env::temp_dir().join(format!("yacrypt_ui_fb_err_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&fb_dir);
    std::fs::create_dir_all(&fb_dir).unwrap();
    std::fs::write(fb_dir.join("target.txt"), b"ok").unwrap();

    let mut app = TuiApp::new(fb_dir.join("ks"));
    app.open_file_browser_in_dir(
        crate::tui::app::FileBrowserTarget::EncryptOutput,
        fb_dir.clone(),
        false,
    );
    app.modal_error = Some("⚠️ Cannot read directory: Permission denied".into());

    let mut term_std = Terminal::new(TestBackend::new(110, 24)).unwrap();
    let rendered_en = render_logical_text(&mut term_std, &app);
    assert!(
        rendered_en.contains("Permission denied"),
        "FileBrowser must render modal_error instead of clipping it:\n{}",
        rendered_en
    );
    assert!(
        rendered_en.contains("[Space]"),
        "Output FileBrowser must advertise [Space] directory selection:\n{}",
        rendered_en
    );

    let mut term_80x12 = Terminal::new(TestBackend::new(80, 12)).unwrap();
    let rendered_compact = render_logical_text(&mut term_80x12, &app);
    assert!(
        rendered_compact.contains("Permission denied"),
        "80x12 FileBrowser must still display modal_error:\n{}",
        rendered_compact
    );

    app.lang = UiLang::Zh;
    let rendered_zh = render_logical_text(&mut term_std, &app);
    assert!(
        rendered_zh.contains("[空格]"),
        "Zh Output FileBrowser must advertise [空格] directory selection:\n{}",
        rendered_zh
    );

    let _ = std::fs::remove_dir_all(&fb_dir);
}

#[test]
fn export_import_bundle_and_new_keypair_label_modals_render_in_en_and_zh() {
    let mut terminal = Terminal::new(TestBackend::new(112, 30)).unwrap();
    let mut app = TuiApp::new(PathBuf::from("non_existent_keystore_for_test"));

    app.label_input_buf = "work-laptop".into();
    app.modal = ModalState::NewKeypair { for_encrypt: false, auto_generate: true, focus_field: 3 };
    let nk_en = render_logical_text(&mut terminal, &app);
    assert!(nk_en.contains("Local Label (optional):"), "missing En label field:\n{}", nk_en);
    assert!(nk_en.contains("work-laptop"), "missing typed label:\n{}", nk_en);

    app.modal = ModalState::ExportKeyBundle {
        fingerprint: "A".repeat(64),
        display_name: "alice".into(),
        output_path: "alice.bundle.asc".into(),
        force: false,
        focus_field: 1,
    };
    let exp_en = render_logical_text(&mut terminal, &app);
    assert!(
        exp_en.contains("Export Signed Public Key Bundle"),
        "missing En export title:\n{}",
        exp_en
    );
    assert!(exp_en.contains("alice.bundle.asc"));

    app.lang = UiLang::Zh;
    let exp_zh = render_logical_text(&mut terminal, &app);
    assert!(exp_zh.contains("导出自签名公钥包"), "missing Zh export title:\n{}", exp_zh);

    app.modal = ModalState::ImportKeyBundle {
        bundle_path: "peer.bundle.asc".into(),
        label: "bob".into(),
        force: true,
        focus_field: 0,
    };
    let imp_zh = render_logical_text(&mut terminal, &app);
    assert!(imp_zh.contains("导入对端公钥包"), "missing Zh import title:\n{}", imp_zh);
    assert!(imp_zh.contains("peer.bundle.asc"));
}

#[test]
fn help_guide_max_scroll_matches_exact_ratatui_wrapped_bottom_row() {
    use crate::tui::i18n::help_guide_lines;
    use ratatui::widgets::{Block, Borders, Paragraph, Wrap};

    let ks = PathBuf::from("/tmp/yacrypt_help_wrap_exact_test/keystore");
    for (w, h) in [(120u16, 36u16), (80, 12)] {
        for lang in [UiLang::En, UiLang::Zh] {
            let max_scroll = super::help_guide_max_scroll(lang, &ks, w, h);
            let lines = help_guide_lines(lang, &ks);
            let help_area = super::centered_rect_min(86, 84, 72, 18, Rect::new(0, 0, w, h));
            let bottom_y = help_area.y + help_area.height - 2;
            let x_start = help_area.x + 1;
            let x_end = help_area.x + help_area.width - 1;

            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            term.draw(|f| {
                let p = Paragraph::new(lines.clone())
                    .block(Block::default().borders(Borders::ALL))
                    .wrap(Wrap { trim: false })
                    .scroll((max_scroll, 0));
                f.render_widget(p, help_area);
            })
            .unwrap();
            let row_at_max: String = (x_start..x_end)
                .map(|x| term.backend().buffer().cell((x, bottom_y)).unwrap().symbol())
                .collect();
            assert!(
                !row_at_max.trim().is_empty(),
                "viewport {}x{} {:?}: bottom row should contain final wrapped line at max_scroll={}",
                w,
                h,
                lang,
                max_scroll
            );

            term.draw(|f| {
                let p = Paragraph::new(lines.clone())
                    .block(Block::default().borders(Borders::ALL))
                    .wrap(Wrap { trim: false })
                    .scroll((max_scroll.saturating_add(1), 0));
                f.render_widget(p, help_area);
            })
            .unwrap();
            let row_past_max: String = (x_start..x_end)
                .map(|x| term.backend().buffer().cell((x, bottom_y)).unwrap().symbol())
                .collect();
            assert!(
                row_past_max.trim().is_empty(),
                "viewport {}x{} {:?}: bottom row should be blank at max_scroll+1 ({}), got {:?}",
                w,
                h,
                lang,
                max_scroll + 1,
                row_past_max
            );
        }
    }
}

#[test]
fn bundle_default_placeholders_match_backend_and_ui_sanitizes_bidi_and_zero_width() {
    let mut terminal = Terminal::new(TestBackend::new(112, 30)).unwrap();
    let ks_bidi = PathBuf::from("/tmp/ks_\u{202e}evil\u{200b}dir");
    let mut app = TuiApp::new(ks_bidi);

    // 1. Export/Import default empty placeholders MUST advertise yacrypt_pubkey_<FP16>.asc (never <label|fp>.bundle.asc)
    let fp = "0123456789ABCDEF".repeat(4);
    app.modal = ModalState::ExportKeyBundle {
        fingerprint: fp.clone(),
        display_name: "alice".into(),
        output_path: String::new(),
        force: false,
        focus_field: 0,
    };
    let exp_default_en = render_logical_text(&mut terminal, &app);
    assert!(
        exp_default_en.contains("yacrypt_pubkey_0123456789ABCDEF.asc"),
        "export placeholder should show actual backend default filename:\n{}",
        exp_default_en
    );
    assert!(
        !exp_default_en.contains(".bundle.asc") && !exp_default_en.contains("<label"),
        "export modal must not reference stale .bundle.asc or <label>:\n{}",
        exp_default_en
    );

    app.modal = ModalState::ImportKeyBundle {
        bundle_path: String::new(),
        label: String::new(),
        force: false,
        focus_field: 0,
    };
    let imp_default_en = render_logical_text(&mut terminal, &app);
    assert!(
        imp_default_en.contains("yacrypt_pubkey_*.asc"),
        "import placeholder should reference yacrypt_pubkey_*.asc:\n{}",
        imp_default_en
    );
    assert!(
        !imp_default_en.contains(".bundle.asc"),
        "import modal must not reference stale .bundle.asc:\n{}",
        imp_default_en
    );

    // 2. Footer, modal_error, OperationSummary, HelpGuide, and file_browser_single_line MUST escape BiDi/zero-width/ANSI
    app.status_msg = "bad_\x1b[31m_\u{202e}rlo_\u{200b}zw".into();
    app.modal = ModalState::OperationSummary {
        kind: SummaryKind::EncryptSymmetric,
        output_path: PathBuf::from("/tmp/out_\u{202e}txt\u{200b}.enc"),
        key_fingerprint: None,
        verified_signer_fp: None,
        companion_instr: CompanionInstrStatus::None,
    };
    let sum_rendered = render_logical_text(&mut terminal, &app);
    assert!(!sum_rendered.contains('\u{202e}'), "BiDi RLO leaked:\n{}", sum_rendered);
    assert!(!sum_rendered.contains('\u{200b}'), "ZWSP leaked:\n{}", sum_rendered);
    assert!(!sum_rendered.contains('\x1b'), "ESC leaked:\n{}", sum_rendered);
    assert!(sum_rendered.contains("\\u{202e}"), "expected escaped RLO:\n{}", sum_rendered);

    app.modal = ModalState::HelpGuide { scroll: 20 };
    let help_rendered = render_logical_text(&mut terminal, &app);
    assert!(
        !help_rendered.contains('\u{202e}'),
        "BiDi RLO leaked in HelpGuide:\n{}",
        help_rendered
    );
    assert!(!help_rendered.contains('\u{200b}'), "ZWSP leaked in HelpGuide:\n{}", help_rendered);

    let single = super::file_browser_single_line("file_\u{202e}txt\u{200b}_👩🏽‍💻\nnext");
    assert!(!single.contains('\u{202e}'));
    assert!(!single.contains('\u{200b}'));
    assert!(single.contains("\\u{202e}"));
    assert!(single.contains("👩🏽‍💻"), "emoji ZWJ must remain intact: {}", single);
    assert!(single.ends_with(" next"));
}
