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

#[test]
fn p0_renders_pubkey_copy_view_verify_result_sym_autogen_and_live_progress_overlay() {
    use crate::tui::app::BackgroundJobKind;
    use std::sync::{atomic::AtomicBool, mpsc, Arc};
    use std::time::Instant;
    use yacrypt_core::{
        keystore::{KeyVerifyReport, PermissionWarning},
        progress::{ProgressStage, ProgressUpdate},
        pubkey::{encode_ed25519_pubkey, encode_x25519_pubkey},
    };

    let mut terminal = Terminal::new(TestBackend::new(90, 26)).unwrap();
    let mut app = TuiApp::new(PathBuf::from("non_existent_keystore_for_test"));

    let x_bech = encode_x25519_pubkey(&[0x11u8; 32]);
    let ed_bech = encode_ed25519_pubkey(&[0x22u8; 32]);
    let fp = "A".repeat(64);

    // 1. Borderless PublicKeyCopyView renders both Bech32m keys cleanly with zero '│' borders
    app.modal = ModalState::PublicKeyCopyView {
        fingerprint: fp.clone(),
        display_name: "[alice] AAAA…AAAA".into(),
        x25519_bech32: Some(x_bech.clone()),
        ed25519_bech32: Some(ed_bech.clone()),
    };
    let copy_rendered = render_logical_text(&mut terminal, &app);
    assert!(copy_rendered.contains(&x_bech), "missing ycxpub1 in copy view:\n{}", copy_rendered);
    assert!(copy_rendered.contains(&ed_bech), "missing ycedpub1 in copy view:\n{}", copy_rendered);
    assert!(!copy_rendered.contains('│'), "copy view must be borderless:\n{}", copy_rendered);

    // 2. KeyVerifyResult renders both strict & warning reports in En and Zh
    let warn_report = KeyVerifyReport {
        fingerprint: fp.clone(),
        label: Some("alice".into()),
        keystore_dir_mode: 0o755,
        keystore_dir_strict: false,
        ed25519_priv_mode: 0o600,
        x25519_priv_mode: 0o644,
        ed25519_pub_verified: true,
        x25519_pub_verified: true,
        ed25519_argon2: (65536, 3, 4),
        x25519_argon2: (65536, 3, 4),
        permission_warnings: vec![PermissionWarning {
            path: PathBuf::from("/tmp/ks/x25519_private.asc.enc"),
            actual_mode: 0o644,
            expected_mode: 0o600,
        }],
    };
    app.modal = ModalState::KeyVerifyResult { report: warn_report };
    let verify_en = render_logical_text(&mut terminal, &app);
    assert!(verify_en.contains("0644 -> chmod 0600"), "verify_en:\n{}", verify_en);
    assert!(verify_en.contains("zero plaintext written"), "verify_en:\n{}", verify_en);
    app.lang = UiLang::Zh;
    let verify_zh = render_logical_text(&mut terminal, &app);
    assert!(verify_zh.contains("零明文落盘"), "verify_zh:\n{}", verify_zh);

    // 3. SymmetricPassword modal displays field 3 auto-generate & Ctrl+G; symmetric GeneratedPasswordDisplay omits Key Fingerprint
    app.modal = ModalState::SymmetricPassword { focus_field: 3 };
    let sym_zh = render_logical_text(&mut terminal, &app);
    assert!(sym_zh.contains("Ctrl+G"), "sym_zh:\n{}", sym_zh);

    app.one_time_backup_pass = Some(Zeroizing::new("X".repeat(64)));
    app.modal = ModalState::GeneratedPasswordDisplay {
        fingerprint: String::new(),
        confirmed_saved: false,
        plain_copy_mode: false,
    };
    let gen_sym_zh = render_logical_text(&mut terminal, &app);
    assert!(gen_sym_zh.contains("对称加密口令"), "gen_sym_zh:\n{}", gen_sym_zh);
    assert!(
        !gen_sym_zh.contains("密钥指纹:"),
        "symmetric modal should omit fingerprint:\n{}",
        gen_sym_zh
    );

    // 4. Live progress overlay renders stage pipeline, progress bar, MiB, and Esc cancel hint in Zh & En
    app.modal = ModalState::None;
    let (_tx, rx) = mpsc::channel();
    let progress = Arc::new(crate::tui::app::worker_test_progress(ProgressUpdate {
        stage: ProgressStage::Decrypting,
        processed_bytes: 64 * 1024 * 1024,
        total_bytes: 128 * 1024 * 1024,
    }));
    app.install_test_active_job(
        BackgroundJobKind::DecryptPubenc,
        "Decrypting archive.pubenc...",
        Instant::now(),
        Arc::new(AtomicBool::new(false)),
        progress,
        rx,
    );
    let prog_zh = render_logical_text(&mut terminal, &app);
    assert!(
        prog_zh.contains("Argon2id 解锁")
            && prog_zh.contains("流式解密")
            && prog_zh.contains("校验 CTX 与 Ed25519 签名")
            && prog_zh.contains("原子发布"),
        "prog_zh missing stage pipeline:\n{}",
        prog_zh
    );
    assert!(prog_zh.contains("50%"), "prog_zh missing 50%:\n{}", prog_zh);
    assert!(prog_zh.contains("Esc"), "prog_zh missing Esc cancel hint:\n{}", prog_zh);

    app.lang = UiLang::En;
    let prog_en = render_logical_text(&mut terminal, &app);
    assert!(
        prog_en.contains("Argon2id Unlock") && prog_en.contains("Atomic Publish"),
        "prog_en missing En stage pipeline:\n{}",
        prog_en
    );
}

#[test]
fn p0_80x24_live_progress_overlay_key_verify_and_symmetric_copy_do_not_clip() {
    use crate::tui::app::BackgroundJobKind;
    use std::sync::{atomic::AtomicBool, mpsc, Arc};
    use std::time::{Duration, Instant};
    use yacrypt_core::{
        keystore::{KeyVerifyReport, PermissionWarning},
        progress::{ProgressStage, ProgressUpdate},
    };

    assert_eq!(super::format_bytes(2 * 1024 * 1024 * 1024), "2.00 GiB");

    let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
    let mut app = TuiApp::new(PathBuf::from("non_existent_keystore_for_test"));

    // 1. Live progress overlay on standard 80x24 with long real Zh message + throughput rate + Esc hint
    app.lang = UiLang::Zh;
    let (_tx1, rx1) = mpsc::channel();
    let progress = Arc::new(crate::tui::app::worker_test_progress(ProgressUpdate {
        stage: ProgressStage::Decrypting,
        processed_bytes: 64 * 1024 * 1024,
        total_bytes: 128 * 1024 * 1024,
    }));
    app.install_test_active_job(
        BackgroundJobKind::DecryptPubenc,
        "⏳ 正在解锁 X25519 私钥（Argon2id 64 MiB）、验签并解密...",
        Instant::now() - Duration::from_secs(1),
        Arc::new(AtomicBool::new(false)),
        progress,
        rx1,
    );
    let zh_80x24 = render_logical_text(&mut terminal, &app);
    assert!(zh_80x24.contains("Argon2id 解锁"), "zh_80x24:\n{}", zh_80x24);
    assert!(zh_80x24.contains("原子发布"), "zh_80x24:\n{}", zh_80x24);
    assert!(zh_80x24.contains("50%"), "zh_80x24:\n{}", zh_80x24);
    assert!(
        zh_80x24.contains("[Esc]") && zh_80x24.contains("安全取消"),
        "80x24 Zh progress overlay must NOT clip Esc cancel hint:\n{}",
        zh_80x24
    );

    // Trigger cancel_requested -> red Cancelling line must also stay visible on 80x24!
    app.request_cancel_active_job();
    let zh_cancelling = render_logical_text(&mut terminal, &app);
    assert!(
        zh_cancelling.contains("正在安全取消"),
        "80x24 Zh cancelling notice must NOT be clipped:\n{}",
        zh_cancelling
    );

    app.lang = UiLang::En;
    let (_tx2, rx2) = mpsc::channel();
    let gen_prog = Arc::new(crate::tui::app::worker_test_progress(ProgressUpdate {
        stage: ProgressStage::DerivingKey,
        processed_bytes: 0,
        total_bytes: 0,
    }));
    app.install_test_active_job(
        BackgroundJobKind::GenerateKeypair,
        "⏳ Generating Ed25519+X25519 keypair & encrypting backups (Argon2id 2×64 MiB)...",
        Instant::now() - Duration::from_secs(1),
        Arc::new(AtomicBool::new(false)),
        gen_prog,
        rx2,
    );
    app.request_cancel_active_job();
    let en_cancelling = render_logical_text(&mut terminal, &app);
    assert!(
        en_cancelling.contains("Cancelling safely"),
        "80x24 En GenerateKeypair cancelling notice must NOT be clipped:\n{}",
        en_cancelling
    );
    app.active_job = None;

    // 2. KeyVerifyResult with 3 permission warnings on 80x24 must keep warnings, read-only note & Close visible
    let multi_warn_report = KeyVerifyReport {
        fingerprint: "A".repeat(64),
        label: Some("alice".into()),
        keystore_dir_mode: 0o755,
        keystore_dir_strict: false,
        ed25519_priv_mode: 0o644,
        x25519_priv_mode: 0o644,
        ed25519_pub_verified: true,
        x25519_pub_verified: true,
        ed25519_argon2: (65536, 3, 4),
        x25519_argon2: (65536, 3, 4),
        permission_warnings: vec![
            PermissionWarning {
                path: PathBuf::from("/Users/test/.yacrypt"),
                actual_mode: 0o755,
                expected_mode: 0o700,
            },
            PermissionWarning {
                path: PathBuf::from("/Users/test/.yacrypt/keystore"),
                actual_mode: 0o755,
                expected_mode: 0o700,
            },
            PermissionWarning {
                path: PathBuf::from("/Users/test/.yacrypt/keystore/x25519_private_AAAA.asc.enc"),
                actual_mode: 0o644,
                expected_mode: 0o600,
            },
        ],
    };
    app.modal = ModalState::KeyVerifyResult { report: multi_warn_report };
    let ver_en_80x24 = render_logical_text(&mut terminal, &app);
    assert!(ver_en_80x24.contains("0644 -> chmod 0600"), "ver_en_80x24:\n{}", ver_en_80x24);
    assert!(ver_en_80x24.contains("zero plaintext written"), "ver_en_80x24:\n{}", ver_en_80x24);
    assert!(
        ver_en_80x24.contains("[Enter / Esc] Close"),
        "80x24 KeyVerifyResult clipped Close hint:\n{}",
        ver_en_80x24
    );

    app.lang = UiLang::Zh;
    let ver_zh_80x24 = render_logical_text(&mut terminal, &app);
    assert!(ver_zh_80x24.contains("零明文落盘"), "ver_zh_80x24:\n{}", ver_zh_80x24);
    assert!(
        ver_zh_80x24.contains("[Enter / Esc] 关闭"),
        "80x24 Zh KeyVerifyResult clipped Close hint:\n{}",
        ver_zh_80x24
    );

    // 3. Symmetric GeneratedPasswordDisplay checkbox uses encryption password copy (never backup password)
    app.one_time_backup_pass = Some(Zeroizing::new("Y".repeat(64)));
    app.modal = ModalState::GeneratedPasswordDisplay {
        fingerprint: String::new(),
        confirmed_saved: false,
        plain_copy_mode: false,
    };
    let sym_zh_box = render_logical_text(&mut terminal, &app);
    assert!(sym_zh_box.contains("该加密口令"), "sym_zh_box:\n{}", sym_zh_box);
    assert!(!sym_zh_box.contains("备份口令"), "symmetric modal leaked 备份口令:\n{}", sym_zh_box);

    app.lang = UiLang::En;
    let sym_en_box = render_logical_text(&mut terminal, &app);
    assert!(sym_en_box.contains("this encryption password"), "sym_en_box:\n{}", sym_en_box);
    assert!(
        !sym_en_box.contains("backup password"),
        "symmetric modal leaked backup password:\n{}",
        sym_en_box
    );
}

#[test]
fn keyring_tab_80x24_displays_shortcuts_bech32m_pubkeys_and_file_roles_without_clipping() {
    use yacrypt_core::pubkey::{encode_ed25519_pubkey, encode_x25519_pubkey};

    let ks_dir = PathBuf::from("/Users/test/.yacrypt/keystore");
    let fp = "A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90".to_string();
    let x_bech = encode_x25519_pubkey(&[0x33u8; 32]);
    let ed_bech = encode_ed25519_pubkey(&[0x44u8; 32]);

    let mut app = TuiApp::new(ks_dir.clone());
    app.keyring = vec![KeyringEntry {
        fingerprint: fp.clone(),
        label: Some("alice".into()),
        ed25519_pub_path: Some(ks_dir.join(format!("public_{fp}.asc"))),
        ed25519_enc_path: Some(ks_dir.join(format!("private_{fp}.asc.enc"))),
        x25519_pub_path: Some(ks_dir.join(format!("x25519_public_{fp}.asc"))),
        x25519_enc_path: Some(ks_dir.join(format!("x25519_private_{fp}.asc.enc"))),
        instr_path: Some(ks_dir.join(format!("recovery_instructions_{fp}.txt"))),
    }];
    app.keyring_bech32.insert(fp, (Some(x_bech.clone()), Some(ed_bech.clone())));

    let mut term80 = Terminal::new(TestBackend::new(80, 24)).unwrap();

    // 1. English 80x24: left pane title & footer shortcuts + right pane full Bech32m keys, file roles, Cross-Machine & Keystore dir
    let en_80 = render_logical_text(&mut term80, &app);
    assert!(en_80.contains("Keyring (1)"), "missing concise left title:\n{}", en_80);
    for shortcut in
        ["Enter:Use", "n:New", "y:Copy", "v:Verify", "e:Exp", "i:Imp", "l:Lbl", "p:Pw", "r:Ref"]
    {
        assert!(
            en_80.contains(shortcut),
            "80x24 En Keyring left footer missing shortcut {shortcut:?}:\n{}",
            en_80
        );
    }
    assert!(
        en_80.contains(&x_bech[..34]) && en_80.contains(&x_bech[34..]),
        "80x24 En Keyring clipped X25519 Bech32m key {x_bech}:\n{}",
        en_80
    );
    assert!(
        en_80.contains(&ed_bech[..34]) && en_80.contains(&ed_bech[34..]),
        "80x24 En Keyring clipped Ed25519 Bech32m key {ed_bech}:\n{}",
        en_80
    );
    for expected in [
        "Keystore Files (Role & Secrecy):",
        "Ed25519 Pub",
        "Ed25519 Priv",
        "X25519  Pub",
        "X25519  Priv",
        "Recovery Note",
        "Cross-Machine:",
        "Keystore: /Users/test/.yacrypt/keystore",
    ] {
        assert!(
            en_80.contains(expected),
            "80x24 En Keyring right pane clipped {expected:?}:\n{}",
            en_80
        );
    }

    // 2. Chinese 80x24: left pane shortcuts + right pane full Bech32m keys, file roles, Cross-Machine & Keystore dir
    app.lang = UiLang::Zh;
    let zh_80 = render_logical_text(&mut term80, &app);
    assert!(zh_80.contains("密钥环 (1)"), "missing Zh left title:\n{}", zh_80);
    for shortcut in
        ["Enter:用", "n:新建", "y:复制", "v:自检", "e:导出", "i:导入", "l:别名", "p:改密", "r:刷"]
    {
        assert!(
            zh_80.contains(shortcut),
            "80x24 Zh Keyring left footer missing shortcut {shortcut:?}:\n{}",
            zh_80
        );
    }
    assert!(
        zh_80.contains(&x_bech[..34]) && zh_80.contains(&x_bech[34..]),
        "80x24 Zh Keyring clipped X25519 Bech32m key {x_bech}:\n{}",
        zh_80
    );
    assert!(
        zh_80.contains(&ed_bech[..34]) && zh_80.contains(&ed_bech[34..]),
        "80x24 Zh Keyring clipped Ed25519 Bech32m key {ed_bech}:\n{}",
        zh_80
    );
    for expected in [
        "关联密钥文件",
        "Ed25519 公钥",
        "Ed25519 私钥",
        "X25519  公钥",
        "绝密核心",
        "恢复说明卡",
        "跨机解密:",
        "密钥库: /Users/test/.yacrypt/keystore",
    ] {
        assert!(
            zh_80.contains(expected),
            "80x24 Zh Keyring right pane clipped {expected:?}:\n{}",
            zh_80
        );
    }

    // 3. Wide & tall 140x36 renders full verbose layout with complete 64-hex fingerprint & full file paths
    let mut term_wide = Terminal::new(TestBackend::new(140, 36)).unwrap();
    app.lang = UiLang::En;
    let en_wide = render_logical_text(&mut term_wide, &app);
    assert!(en_wide.contains(&x_bech), "wide viewport missing full X25519 key:\n{}", en_wide);
    assert!(en_wide.contains(&ed_bech), "wide viewport missing full Ed25519 key:\n{}", en_wide);
    assert!(
        en_wide.contains("Associated Keystore Files (Role & Secrecy):"),
        "wide viewport missing verbose files header:\n{}",
        en_wide
    );
    assert!(
        en_wide.contains("Keystore Directory: /Users/test/.yacrypt/keystore"),
        "wide viewport missing verbose keystore directory:\n{}",
        en_wide
    );

    // 4. Long alias & narrow/short viewports (60x24, 72x12, 30x10) and missing Bech32m keys render cleanly
    app.keyring[0].label = Some("very-long-local-petname-alias-for-testing-truncation".into());
    let long_alias_80 = render_logical_text(&mut term80, &app);
    assert!(
        long_alias_80.contains("Keystore: /Users/test/.yacrypt/keystore"),
        "long alias must not wrap row 1 and push Keystore off 80x24:\n{}",
        long_alias_80
    );

    app.keyring_bech32.clear();
    for (w, h) in [(80, 24), (60, 24), (72, 12), (30, 10)] {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        let out = render_logical_text(&mut t, &app);
        if (w, h) == (80, 24) {
            assert!(out.contains("Missing"), "missing Bech32m fallback not shown:\n{}", out);
        }
    }
}

#[test]
fn keyring_80x24_empty_peer_scroll_and_ctrl_c_race_warning_do_not_clip() {
    use yacrypt_core::pubkey::{encode_ed25519_pubkey, encode_x25519_pubkey};

    let ks_dir = PathBuf::from("/Users/test/.yacrypt/keystore");
    let x_bech = encode_x25519_pubkey(&[0x33u8; 32]);
    let ed_bech = encode_ed25519_pubkey(&[0x44u8; 32]);
    let mut term80 = Terminal::new(TestBackend::new(80, 24)).unwrap();

    // 1. Empty keyring on 80x24 shows complete two-line creation prompt without mid-word clipping in En & Zh
    let mut empty_app = TuiApp::new(ks_dir.clone());
    empty_app.keyring.clear();
    empty_app.keyring_bech32.clear();
    let empty_en = render_logical_text(&mut term80, &empty_app);
    assert!(
        empty_en.contains("(No keypairs in keystore)")
            && empty_en.contains("Press 'n' or Enter to create"),
        "80x24 En empty keyring clipped creation hint:\n{}",
        empty_en
    );
    empty_app.lang = UiLang::Zh;
    let empty_zh = render_logical_text(&mut term80, &empty_app);
    assert!(
        empty_zh.contains("(本地密钥库暂无密钥)")
            && empty_zh.contains("按 'n' 或 Enter 生成新密钥对"),
        "80x24 Zh empty keyring clipped creation hint:\n{}",
        empty_zh
    );

    // 2. Peer-only keypair (missing private keys + recovery note) and 20-key bottom scroll fit cleanly at 80x24
    let peer_fp = "B".repeat(64);
    let mut peer_app = TuiApp::new(ks_dir.clone());
    peer_app.keyring = (0..20)
        .map(|idx| KeyringEntry {
            fingerprint: if idx == 19 { peer_fp.clone() } else { format!("{:064X}", idx + 1) },
            label: Some(format!("peer-{idx:02}")),
            ed25519_pub_path: Some(ks_dir.join("public.asc")),
            ed25519_enc_path: None,
            x25519_pub_path: Some(ks_dir.join("x25519_public.asc")),
            x25519_enc_path: None,
            instr_path: None,
        })
        .collect();
    peer_app.selected_key_idx = 19;
    peer_app.keyring_bech32.insert(peer_fp, (Some(x_bech), Some(ed_bech)));
    for lang in [UiLang::En, UiLang::Zh] {
        peer_app.lang = lang;
        let out = render_logical_text(&mut term80, &peer_app);
        assert!(
            out.contains("peer-19"),
            "80x24 {:?} scrolled keyring must show bottom entry peer-19:\n{}",
            lang,
            out
        );
        let expect_footer = if lang == UiLang::En { "v:Verify" } else { "v:自检" };
        let expect_dir = if lang == UiLang::En {
            "Keystore: /Users/test/.yacrypt/keystore"
        } else {
            "密钥库: /Users/test/.yacrypt/keystore"
        };
        assert!(out.contains(expect_footer), "80x24 {:?} clipped footer:\n{}", lang, out);
        assert!(
            out.contains(expect_dir),
            "80x24 {:?} peer-only clipped keystore dir:\n{}",
            lang,
            out
        );
    }

    // 3. Ctrl+C race deferred warning fits inside 80x24 footer AND modal/plain-copy view without clipping (En & Zh)
    for lang in [UiLang::En, UiLang::Zh] {
        let mut race_app = TuiApp::new_with_lang(ks_dir.clone(), lang);
        let warn = lang.pick(
            "⚠️ Committed before Ctrl+C — save password first (Ctrl+C again to quit)",
            "⚠️ 已在 Ctrl+C 前落盘 — 请先保存一次性口令（再按 Ctrl+C 强制退出）",
        );
        race_app.one_time_backup_pass = Some(Zeroizing::new("P".repeat(64)));
        race_app.backup_modal_encrypted_file = Some(PathBuf::from("/tmp/out.pubenc"));
        race_app.modal_error = Some(warn.into());
        race_app.set_status(crate::tui::app::StatusKind::Warning, warn);
        race_app.modal = ModalState::GeneratedPasswordDisplay {
            fingerprint: "C".repeat(64),
            confirmed_saved: false,
            plain_copy_mode: false,
        };
        let bordered = render_logical_text(&mut term80, &race_app);
        let tail_token = if lang == UiLang::En {
            "(Ctrl+C again to quit)"
        } else {
            "再按 Ctrl+C 强制退出）"
        };
        // Footer is row 22 (inside rows 21..24) and must NOT clip the warning tail!
        let footer_row = bordered.lines().nth(22).unwrap_or("");
        assert!(
            footer_row.contains(tail_token),
            "80x24 {:?} footer clipped Ctrl+C race warning:\nfooter={:?}\nfull:\n{}",
            lang,
            footer_row,
            bordered
        );
        // Plain copy mode hides footer, so modal_error must still display the warning!
        race_app.modal = ModalState::GeneratedPasswordDisplay {
            fingerprint: "C".repeat(64),
            confirmed_saved: false,
            plain_copy_mode: true,
        };
        let plain_out = render_logical_text(&mut term80, &race_app);
        assert!(
            plain_out.contains(tail_token),
            "80x24 {:?} plain-copy mode missing Ctrl+C race warning:\n{}",
            lang,
            plain_out
        );
    }
}

#[test]
fn p1_renders_encrypt_preflight_decrypt_edit_noise_reduction_and_na_dimming() {
    use yacrypt_core::pubkey::{encode_ed25519_pubkey, encode_x25519_pubkey};

    let dir = std::env::temp_dir().join(format!("yacrypt_ui_p1_preflight_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sample = dir.join("memo.txt");
    std::fs::write(&sample, vec![b'A'; 4096]).unwrap();
    let existing_out = dir.join("exists.pubenc");
    std::fs::write(&existing_out, b"occupied").unwrap();
    let subdir = dir.join("my_folder");
    std::fs::create_dir_all(&subdir).unwrap();

    let mut term = Terminal::new(TestBackend::new(110, 26)).unwrap();
    let mut app = TuiApp::new(dir.join("ks"));
    app.switch_tab(ActiveTab::Encrypt);

    // 1. Live preflight: file size, SCFv3, output conflict warning, and instant Bech32m validation
    app.enc_input_path = sample.to_string_lossy().to_string();
    app.enc_output_path = existing_out.to_string_lossy().to_string();
    app.enc_key_choice = app.external_recipient_choice_idx();
    let valid_x = encode_x25519_pubkey(&[0x42u8; 32]);
    app.enc_external_pub_path = valid_x.clone();

    let out_ok = render_logical_text(&mut term, &app);
    assert!(out_ok.contains("SCFv3"), "missing SCFv3 protocol:\n{}", out_ok);
    assert!(out_ok.contains("4.0 KiB"), "missing live file size:\n{}", out_ok);
    assert!(out_ok.contains("Already exists"), "missing output conflict warning:\n{}", out_ok);
    assert!(
        out_ok.contains("Valid Bech32m X25519"),
        "missing live Bech32m validation OK:\n{}",
        out_ok
    );

    // Wrong algorithm Ed25519 key pasted into external X25519 field triggers immediate error
    app.enc_external_pub_path = encode_ed25519_pubkey(&[0x11u8; 32]);
    let out_wrong_algo = render_logical_text(&mut term, &app);
    assert!(
        out_wrong_algo.contains("Ed25519 signing public key"),
        "missing cross-algorithm Bech32m error:\n{}",
        out_wrong_algo
    );

    // 1-char typo triggers Bech32m checksum error immediately
    let mut typo = valid_x.into_bytes();
    let last = typo.len() - 1;
    typo[last] = if typo[last] == b'q' { b'p' } else { b'q' };
    app.enc_external_pub_path = String::from_utf8(typo).unwrap();
    let out_typo = render_logical_text(&mut term, &app);
    assert!(out_typo.contains("Invalid Bech32m"), "missing Bech32m checksum error:\n{}", out_typo);

    // Empty directory input shows live directory archive empty warning in preflight (P2 native directory streaming)
    app.enc_input_path = subdir.to_string_lossy().to_string();
    let out_dir = render_logical_text(&mut term, &app);
    assert!(
        out_dir.contains("Directory:") && out_dir.contains("no regular files found"),
        "expected live empty-archive directory preflight:\n{}",
        out_dir
    );

    // 2. [3] Decrypt path editing noise reduction: muted gray typing hint while NotFound in edit mode,
    //    then full red error once edit mode finishes
    app.switch_tab(ActiveTab::Decrypt);
    app.dec_focus = 0;
    app.dec_editing = true;
    app.dec_input_path = dir.join("not_finished_typing").to_string_lossy().to_string();
    app.update_decrypt_inspection();
    assert!(app.dec_inspect_is_not_found);
    let typing_render = render_logical_text(&mut term, &app);
    assert!(
        typing_render.contains("Typing path"),
        "expected gentle typing hint while editing missing path:\n{}",
        typing_render
    );
    assert!(
        !typing_render.contains("❌"),
        "must not flash red ❌ while user is still typing a non-existent path:\n{}",
        typing_render
    );

    app.dec_editing = false;
    let done_render = render_logical_text(&mut term, &app);
    assert!(
        done_render.contains("❌"),
        "should show full error after exiting edit mode:\n{}",
        done_render
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn p1_renders_password_badges_ctrl_r_browser_highlights_summary_and_keyring_scroll() {
    use yacrypt_core::utils::FileTypeHint;

    let mut term = Terminal::new(TestBackend::new(100, 26)).unwrap();
    let mut app = TuiApp::new(PathBuf::from("non_existent_keystore_for_test"));

    // 1. Live password length badges (8/12 -> 14 chars ✓) and Ctrl+R zero-copy reveal
    app.password_buf = Zeroizing::new("short123".into()); // 8 chars
    app.confirm_buf = Zeroizing::new("short123".into());
    app.modal = ModalState::SymmetricPassword { focus_field: 0 };
    let sym_short = render_logical_text(&mut term, &app);
    assert!(sym_short.contains("8/12 chars"), "missing 8/12 badge:\n{}", sym_short);
    assert!(!sym_short.contains("short123"), "password must be hidden by default:\n{}", sym_short);

    app.password_buf = Zeroizing::new("VeryStrongPass".into()); // 14 chars
    app.confirm_buf = Zeroizing::new("VeryStrongPass".into());
    app.modal_password_reveal = true;
    app.modal = ModalState::NewKeypair { for_encrypt: false, auto_generate: false, focus_field: 1 };
    let nk_revealed = render_logical_text(&mut term, &app);
    assert!(nk_revealed.contains("14 chars ✓"), "missing green 14 chars ✓ badge:\n{}", nk_revealed);
    assert!(
        nk_revealed.contains("VeryStrongPass"),
        "Ctrl+R reveal must display password text:\n{}",
        nk_revealed
    );

    app.modal = ModalState::ChangeKeyPassword {
        fingerprint: "A".repeat(64),
        display_name: "alice".into(),
        focus_field: 1,
    };
    let ch_revealed = render_logical_text(&mut term, &app);
    assert!(ch_revealed.contains("14 chars ✓") && ch_revealed.contains("Ctrl+R"));
    app.modal_password_reveal = false;

    // 2. OperationSummary shows [d] on encrypt and detected file type hint on decrypt
    app.modal = ModalState::OperationSummary {
        kind: SummaryKind::EncryptSymmetric,
        output_path: PathBuf::from("/tmp/a1b2c3d4e5f60718.enc"),
        key_fingerprint: None,
        verified_signer_fp: None,
        companion_instr: CompanionInstrStatus::None,
    };
    let enc_sum = render_logical_text(&mut term, &app);
    assert!(enc_sum.contains("[d] Open in Decrypt"), "enc summary missing [d] hint:\n{}", enc_sum);

    app.last_decrypted_file_hint =
        Some(FileTypeHint { label: "PDF document", suggested_ext: "pdf" });
    app.modal = ModalState::OperationSummary {
        kind: SummaryKind::DecryptPubenc,
        output_path: PathBuf::from("/tmp/a1b2c3d4e5f60718"),
        key_fingerprint: Some("A".repeat(64)),
        verified_signer_fp: Some("A".repeat(64)),
        companion_instr: CompanionInstrStatus::None,
    };
    let dec_sum = render_logical_text(&mut term, &app);
    assert!(
        dec_sum.contains("PDF document (.pdf)"),
        "decrypt summary missing detected file type hint:\n{}",
        dec_sum
    );
    app.last_decrypted_file_hint = None;

    // 3. FileBrowser highlights .pubenc/.enc in bold green on DecryptInput and renders filter bar
    app.modal = ModalState::FileBrowser {
        target: crate::tui::app::FileBrowserTarget::DecryptInput,
        current_dir: PathBuf::from("/tmp/fb"),
        entries: vec![
            crate::tui::app::FileBrowserEntry {
                name: "readme.txt".into(),
                path: PathBuf::from("/tmp/fb/readme.txt"),
                is_dir: false,
                is_parent: false,
                is_symlink: false,
                size: 10,
            },
            crate::tui::app::FileBrowserEntry {
                name: "secret.pubenc".into(),
                path: PathBuf::from("/tmp/fb/secret.pubenc"),
                is_dir: false,
                is_parent: false,
                is_symlink: false,
                size: 1200,
            },
        ],
        selected_idx: 0,
        show_hidden: false,
    };
    term.draw(|f| render(f, &app)).unwrap();
    let buf = term.backend().buffer();
    let mut found_green_pubenc = false;
    for y in buf.area.y..buf.area.bottom() {
        let mut row = String::new();
        let mut has_green_bold = false;
        for x in buf.area.x..buf.area.right() {
            let cell = &buf[(x, y)];
            row.push_str(cell.symbol());
            if cell.fg == Color::Green && cell.modifier.contains(Modifier::BOLD) {
                has_green_bold = true;
            }
        }
        if row.contains("secret.pubenc") && has_green_bold {
            found_green_pubenc = true;
        }
    }
    assert!(found_green_pubenc, "DecryptInput FileBrowser must highlight .pubenc in bold green");

    app.browser_filter = "pub".into();
    app.browser_filter_editing = true;
    let fb_filtered = render_logical_text(&mut term, &app);
    assert!(fb_filtered.contains("Filter:") && fb_filtered.contains("secret.pubenc"));
    assert!(!fb_filtered.contains("readme.txt"));
    app.browser_filter.clear();
    app.browser_filter_editing = false;

    // 4. [1] Keyring narrow split viewport (60x14) shows scroll indicator and scrolls to bottom line
    app.modal = ModalState::None;
    app.switch_tab(ActiveTab::Keyring);
    app.keyring = vec![KeyringEntry {
        fingerprint: "A".repeat(64),
        label: Some("alice".into()),
        ed25519_pub_path: Some(PathBuf::from("/tmp/ks/public.asc")),
        ed25519_enc_path: Some(PathBuf::from("/tmp/ks/private.asc.enc")),
        x25519_pub_path: Some(PathBuf::from("/tmp/ks/x25519_public.asc")),
        x25519_enc_path: Some(PathBuf::from("/tmp/ks/x25519_private.asc.enc")),
        instr_path: Some(PathBuf::from("/tmp/ks/recovery.txt")),
    }];
    let mut term_narrow = Terminal::new(TestBackend::new(60, 14)).unwrap();
    app.set_viewport_size(60, 14);
    let max_scroll = super::keyring_detail_max_scroll(&app, 60, 14);
    assert!(max_scroll > 0, "expected overflow scrolling in 60x14 Keyring details");
    app.keyring_detail_scroll = max_scroll;
    let scrolled = render_logical_text(&mut term_narrow, &app);
    assert!(
        scrolled.contains(&format!("({}/{}", max_scroll, max_scroll)),
        "narrow Keyring details missing scroll counter in title:\n{}",
        scrolled
    );
    assert!(
        scrolled.contains("Keystore:"),
        "scrolling to max_scroll must reveal bottom Keystore line:\n{}",
        scrolled
    );
}

fn row_has_green_bold(buf: &ratatui::buffer::Buffer, needle: &str) -> bool {
    for y in buf.area.y..buf.area.bottom() {
        let mut row = String::new();
        let mut green_bold = false;
        for x in buf.area.x..buf.area.right() {
            let cell = &buf[(x, y)];
            row.push_str(cell.symbol());
            if cell.fg == Color::Green && cell.modifier.contains(Modifier::BOLD) {
                green_bold = true;
            }
        }
        if row.contains(needle) && green_bold {
            return true;
        }
    }
    false
}

#[test]
fn p1_80x24_encrypt_decrypt_tabs_and_focus_scroll_never_clip() {
    let dir = std::env::temp_dir().join(format!("yacrypt_ui_p1_80x24_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 1. Standard 80x24 in BOTH En & Zh MUST keep Overwrite + Action buttons visible on [2] Encrypt and [3] Decrypt
    let mut term80 = Terminal::new(TestBackend::new(80, 24)).unwrap();
    let mut app = TuiApp::new(dir.join("ks"));
    for (lang, enc_ovr, enc_btn, dec_ovr, dec_btn) in [
        (
            UiLang::En,
            "7. Overwrite:",
            "[ 🚀 Execute Encryption ]",
            "6. Overwrite:",
            "[ 🔓 Decrypt & Verify ]",
        ),
        (
            UiLang::Zh,
            "7. 覆盖输出:",
            "[ 🚀 开始加密 (Enter) ]",
            "6. 覆盖输出:",
            "[ 🔓 解密并验签 ]",
        ),
    ] {
        app.lang = lang;
        app.switch_tab(ActiveTab::Encrypt);
        let enc_80 = render_logical_text(&mut term80, &app);
        assert!(
            enc_80.contains(enc_ovr),
            "80x24 {:?} Encrypt clipped Overwrite:\n{}",
            lang,
            enc_80
        );
        assert!(enc_80.contains(enc_btn), "80x24 {:?} Encrypt clipped Action:\n{}", lang, enc_80);
        assert!(enc_80.contains("SCFv3"), "80x24 {:?} Encrypt missing SCFv3:\n{}", lang, enc_80);

        // Symmetric mode Field 4 must display N/A — Symmetric (never misleading "press Enter or 'f'")
        app.enc_key_choice = 1;
        let sym_80 = render_logical_text(&mut term80, &app);
        assert!(!sym_80.contains("press Enter or 'f'"), "symmetric Field 4 misled:\n{}", sym_80);
        assert!(
            sym_80.contains("SGPGv3"),
            "80x24 {:?} symmetric missing SGPGv3:\n{}",
            lang,
            sym_80
        );
        app.enc_key_choice = 0;

        app.switch_tab(ActiveTab::Decrypt);
        let dec_80 = render_logical_text(&mut term80, &app);
        assert!(
            dec_80.contains(dec_ovr),
            "80x24 {:?} Decrypt clipped Overwrite:\n{}",
            lang,
            dec_80
        );
        assert!(dec_80.contains(dec_btn), "80x24 {:?} Decrypt clipped Action:\n{}", lang, dec_80);
    }

    // 2. Focus-tracking scroll keeps Action button visible on tiny 60x14 tmux pane with long wrapped paths
    app.lang = UiLang::En;
    app.switch_tab(ActiveTab::Encrypt);
    app.enc_input_path = "/tmp/".to_string() + &"very_long_segment/".repeat(8) + "report.pdf";
    app.enc_focus = 7;
    let mut term_tiny = Terminal::new(TestBackend::new(60, 14)).unwrap();
    let tiny_enc = render_logical_text(&mut term_tiny, &app);
    assert!(
        tiny_enc.contains("▶ Action:")
            && tiny_enc.contains("Execute")
            && tiny_enc.contains("Encryption ]"),
        "60x14 focus-scroll must keep focused Action button visible:\n{}",
        tiny_enc
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn p1_edit_dir_noise_fifo_preflight_and_browser_asc_highlight() {
    let dir = std::env::temp_dir().join(format!("yacrypt_ui_p1_edge_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let sub = dir.join("nested_folder");
    std::fs::create_dir_all(&sub).unwrap();

    let mut term = Terminal::new(TestBackend::new(110, 26)).unwrap();
    let mut app = TuiApp::new(dir.join("ks"));

    // 1. Edit-mode directory prefix noise reduction on [3] Decrypt & [2] Encrypt
    app.switch_tab(ActiveTab::Decrypt);
    app.dec_focus = 0;
    app.dec_editing = true;
    app.dec_input_path = sub.to_string_lossy().to_string();
    app.update_decrypt_inspection();
    assert!(app.dec_inspect_is_dir);
    let dec_dir_editing = render_logical_text(&mut term, &app);
    assert!(
        dec_dir_editing.contains("Typing path") && !dec_dir_editing.contains("❌"),
        "Decrypt editing directory prefix must stay muted gray:\n{}",
        dec_dir_editing
    );
    app.dec_editing = false;
    let dec_dir_done = render_logical_text(&mut term, &app);
    assert!(
        dec_dir_done.contains("❌") && dec_dir_done.contains("tar -cf"),
        "Decrypt finished editing directory must show red error + tar hint:\n{}",
        dec_dir_done
    );

    app.switch_tab(ActiveTab::Encrypt);
    app.enc_focus = 0;
    app.enc_editing = true;
    app.enc_input_path = sub.to_string_lossy().to_string();
    assert!(!render_logical_text(&mut term, &app).contains("❌ Directory"));
    app.enc_focus = 3;
    app.enc_key_choice = app.external_recipient_choice_idx();
    app.enc_external_pub_path = sub.to_string_lossy().to_string();
    let enc_ext_dir_editing = render_logical_text(&mut term, &app);
    assert!(
        enc_ext_dir_editing.contains("typing ycxpub1")
            && !enc_ext_dir_editing.contains("External Key: ❌"),
        "Encrypt editing external pubkey directory prefix must stay muted gray:\n{}",
        enc_ext_dir_editing
    );
    app.enc_editing = false;

    // 2. [2] Encrypt preflight MUST NOT block on FIFO in input or external pubkey path
    #[cfg(unix)]
    {
        let fifo = dir.join("trap_preflight.fifo");
        let c_fifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        app.enc_input_path = fifo.to_string_lossy().to_string();
        app.enc_external_pub_path = fifo.to_string_lossy().to_string();
        let fifo_render = render_logical_text(&mut term, &app);
        assert!(fifo_render.contains("Non-regular file"), "FIFO input preflight:\n{}", fifo_render);
        assert!(fifo_render.contains("non-regular file"), "FIFO ext key:\n{}", fifo_render);
    }

    // 3. FileBrowser highlights .asc on KeyImportBundle & excludes .asc.enc on DecryptInput
    app.modal = ModalState::FileBrowser {
        target: crate::tui::app::FileBrowserTarget::KeyImportBundle,
        current_dir: dir.clone(),
        entries: vec![
            crate::tui::app::FileBrowserEntry {
                name: "other.txt".into(),
                path: dir.join("other.txt"),
                is_dir: false,
                is_parent: false,
                is_symlink: false,
                size: 10,
            },
            crate::tui::app::FileBrowserEntry {
                name: "peer_bundle.asc".into(),
                path: dir.join("peer_bundle.asc"),
                is_dir: false,
                is_parent: false,
                is_symlink: false,
                size: 200,
            },
        ],
        selected_idx: 0,
        show_hidden: false,
    };
    term.draw(|f| render(f, &app)).unwrap();
    assert!(
        row_has_green_bold(term.backend().buffer(), "peer_bundle.asc"),
        "KeyImportBundle FileBrowser must highlight .asc in bold green"
    );

    app.modal = ModalState::FileBrowser {
        target: crate::tui::app::FileBrowserTarget::DecryptInput,
        current_dir: dir.clone(),
        entries: vec![
            crate::tui::app::FileBrowserEntry {
                name: "other.txt".into(),
                path: dir.join("other.txt"),
                is_dir: false,
                is_parent: false,
                is_symlink: false,
                size: 10,
            },
            crate::tui::app::FileBrowserEntry {
                name: "private_AAAA.asc.enc".into(),
                path: dir.join("private_AAAA.asc.enc"),
                is_dir: false,
                is_parent: false,
                is_symlink: false,
                size: 200,
            },
        ],
        selected_idx: 0,
        show_hidden: false,
    };
    term.draw(|f| render(f, &app)).unwrap();
    assert!(
        !row_has_green_bold(term.backend().buffer(), "private_AAAA.asc.enc"),
        "DecryptInput must NOT highlight .asc.enc private key backups"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn p2_renders_dir_archive_preflight_extract_mode_progress_and_summary_in_en_and_zh() {
    use std::sync::{atomic::AtomicBool, mpsc, Arc};
    use std::time::Instant;
    use yacrypt_core::progress::{ProgressStage, ProgressUpdate};

    let dir = std::env::temp_dir().join(format!("yacrypt_ui_p2_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let src = dir.join("project");
    std::fs::create_dir_all(src.join("sub")).unwrap();
    std::fs::write(src.join("a.txt"), b"alpha").unwrap();
    std::fs::write(src.join(".hidden"), b"secret").unwrap();
    std::fs::write(src.join("sub/b.txt"), b"beta").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(src.join("a.txt"), src.join("link.txt")).unwrap();

    let mut term = Terminal::new(TestBackend::new(136, 28)).unwrap();
    let mut app = TuiApp::new(dir.join("ks"));
    app.switch_tab(ActiveTab::Encrypt);
    app.enc_input_path = src.to_string_lossy().to_string();
    app.refresh_encrypt_preflight();

    // 1. Default fail-closed shows special file error in preflight
    let fail_closed_out = render_logical_text(&mut term, &app);
    assert!(
        fail_closed_out.contains("--skip-special") && fail_closed_out.contains("Fail-closed"),
        "expected fail-closed symlink error and Skip Special toggle:\n{}",
        fail_closed_out
    );

    // 2. Enabling skip_special displays file/dir/hidden counts, PAX/USTAR stream mode, and skipped count
    app.enc_skip_special = true;
    app.refresh_encrypt_preflight();
    let ok_en = render_logical_text(&mut term, &app);
    assert!(ok_en.contains("3 file(s) (1 hidden), 2 dir(s), 15 B"), "ok_en:\n{}", ok_en);
    assert!(ok_en.contains("PAX/USTAR"), "ok_en:\n{}", ok_en);
    assert!(ok_en.contains("Skipped 1 special"), "ok_en:\n{}", ok_en);

    // Output inside input dir triggers live red warning
    app.enc_output_path = src.join("inside.pubenc").to_string_lossy().to_string();
    let inside_out = render_logical_text(&mut term, &app);
    assert!(
        inside_out.contains("outside input"),
        "expected output-inside-dir live warning:\n{}",
        inside_out
    );
    app.enc_output_path.clear();

    // 3. [3] Decrypt Extract Archive (-x) toggle updates field 2, Action button, and inspector in En & Zh
    app.switch_tab(ActiveTab::Decrypt);
    app.dec_extract_archive = true;
    let dec_en = render_logical_text(&mut term, &app);
    assert!(dec_en.contains("2. Extract Dir (-x):"), "dec_en:\n{}", dec_en);
    assert!(dec_en.contains("[ 📦 Decrypt & Extract ]"), "dec_en:\n{}", dec_en);
    assert!(dec_en.contains("Extract Mode (-x):"), "dec_en:\n{}", dec_en);

    app.lang = UiLang::Zh;
    let dec_zh = render_logical_text(&mut term, &app);
    assert!(dec_zh.contains("2. 解包目录 (-x):"), "dec_zh:\n{}", dec_zh);
    assert!(dec_zh.contains("[ 📦 解密验签并解包 ]"), "dec_zh:\n{}", dec_zh);
    assert!(dec_zh.contains("解包模式 (-x):"), "dec_zh:\n{}", dec_zh);

    // 4. OperationSummary renders archive extraction stats in En & Zh
    app.last_archive_summary = Some(crate::tui::app::ArchiveSummaryInfo {
        file_count: 3,
        dir_count: 2,
        hidden_file_count: 0,
        total_bytes: 2048,
        skipped_special_count: 0,
        is_extract: true,
    });
    app.modal = ModalState::OperationSummary {
        kind: SummaryKind::DecryptPubenc,
        output_path: dir.join("restored"),
        key_fingerprint: Some("A".repeat(64)),
        verified_signer_fp: Some("A".repeat(64)),
        companion_instr: CompanionInstrStatus::None,
    };
    let sum_zh = render_logical_text(&mut term, &app);
    assert!(sum_zh.contains("3 文件, 2 目录"), "sum_zh:\n{}", sum_zh);
    app.lang = UiLang::En;
    let sum_en = render_logical_text(&mut term, &app);
    assert!(sum_en.contains("3 file(s), 2 dir(s)"), "sum_en:\n{}", sum_en);
    app.modal = ModalState::None;

    // 5. Progress overlay renders DecryptPubencExtract with Safe Extract stage bar
    let (_tx, rx) = mpsc::channel();
    let progress = Arc::new(crate::tui::app::worker_test_progress(ProgressUpdate {
        stage: ProgressStage::Extracting,
        processed_bytes: 512 * 1024,
        total_bytes: 1024 * 1024,
    }));
    app.install_test_active_job(
        crate::tui::app::BackgroundJobKind::DecryptPubencExtract,
        "Extracting archive...",
        Instant::now(),
        Arc::new(AtomicBool::new(false)),
        progress,
        rx,
    );
    let prog_en = render_logical_text(&mut term, &app);
    assert!(prog_en.contains("Safe Extract") && prog_en.contains("50%"), "prog_en:\n{}", prog_en);

    // 6. Review regressions:
    //    - `.` with empty Output in [2] Encrypt shows red outside-dir alert (not false-green Anonymous)
    //    - [3] Decrypt Extract mode with empty Output warns when default stripped target conflicts with existing file
    let mut app2 = TuiApp::new(dir.join("ks"));
    app2.switch_tab(ActiveTab::Encrypt);
    app2.enc_input_path = ".".into();
    app2.enc_output_path.clear();
    let dot_render = render_logical_text(&mut term, &app2);
    assert!(
        dot_render.contains("outside it"),
        "expected red default-output-inside-dir alert for '.':\n{}",
        dot_render
    );

    let enc_file = dir.join("sample_arch.enc");
    let conflict_file = dir.join("sample_arch");
    std::fs::write(&conflict_file, b"existing regular file").unwrap();
    yacrypt_core::file_ops::encrypt_file_symmetric(
        &conflict_file,
        "Strong-Ui-Conflict-Pass-2026",
        Some(&enc_file),
        true,
    )
    .unwrap();
    app2.switch_tab(ActiveTab::Decrypt);
    app2.dec_input_path = enc_file.to_string_lossy().to_string();
    app2.dec_output_path.clear();
    app2.dec_extract_archive = true;
    app2.update_decrypt_inspection();
    let conflict_render = render_logical_text(&mut term, &app2);
    assert!(
        conflict_render.contains("Extract target exists") && conflict_render.contains("directory:"),
        "expected default extract dir conflict alert when Output is empty:\n{}",
        conflict_render
    );

    let _ = std::fs::remove_dir_all(&dir);
}
