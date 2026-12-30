use super::*;
use crate::tui::i18n::UiLang;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::path::PathBuf;
use yacrypt_core::constants::MAX_PASSWORD_LENGTH;
use yacrypt_core::file_ops::encrypt_file_symmetric;
use yacrypt_core::keystore::{
    export_public_key_bundle, generate_and_store_keys_in_dir, import_public_key_bundle,
};
use yacrypt_core::workflow::InspectedFile;

#[test]
fn tab_switching_and_password_buffer_zeroization() {
    let dir = std::env::temp_dir().join(format!("yacrypt_tui_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut app = TuiApp::new(dir.join("keystore"));

    assert_eq!(app.active_tab, ActiveTab::Keyring);

    app.handle_key_event(KeyEvent::new(KeyCode::Char('4'), KeyModifiers::NONE));
    assert_eq!(app.active_tab, ActiveTab::Password);

    app.handle_key_event(KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE));
    assert!(app.generated_password.is_some());
    assert_eq!(app.generated_password.as_ref().unwrap().len(), 32);

    app.handle_key_event(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
    assert_eq!(app.active_tab, ActiveTab::Keyring);
    assert!(app.generated_password.is_none());

    app.handle_key_event(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE));
    assert!(matches!(
        app.modal,
        ModalState::NewKeypair { auto_generate: true, focus_field: 0, .. }
    ));
    // Toggle auto-generate off (Space) and move to Backup Password field (Down)
    app.handle_key_event(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
    app.handle_key_event(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    app.handle_key_event(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE));
    app.handle_key_event(KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE));
    assert_eq!(app.password_buf.as_str(), "se");

    // Ctrl+V / Alt+X must NOT append 'v' or 'x'; Ctrl+H backspaces; Ctrl+U wipes buffer
    app.handle_key_event(KeyEvent::new(KeyCode::Char('v'), KeyModifiers::CONTROL));
    app.handle_key_event(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::ALT));
    assert_eq!(app.password_buf.as_str(), "se");
    app.handle_key_event(KeyEvent::new(KeyCode::Char('h'), KeyModifiers::CONTROL));
    assert_eq!(app.password_buf.as_str(), "s");
    app.handle_key_event(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    assert!(app.password_buf.is_empty());

    app.handle_key_event(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::None);
    assert!(app.password_buf.is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn generated_backup_password_requires_confirmation_checkbox_before_closing() {
    let dir = std::env::temp_dir().join(format!("yacrypt_tui_pwlock_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut app = TuiApp::new(dir.join("keystore"));
    app.one_time_backup_pass = Some(Zeroizing::new("A".repeat(64)));
    app.modal = ModalState::GeneratedPasswordDisplay {
        fingerprint: "F".repeat(64),
        confirmed_saved: false,
        plain_copy_mode: false,
    };

    // Enter & Esc while unchecked MUST NOT close or erase the backup password
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(app.one_time_backup_pass.is_some());
    assert!(app.modal_error.is_some());

    app.handle_key_event(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(app.one_time_backup_pass.is_some());

    // Toggle plain copy view with 'p' and back with Esc
    app.handle_key_event(KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE));
    assert!(matches!(
        app.modal,
        ModalState::GeneratedPasswordDisplay { plain_copy_mode: true, .. }
    ));
    app.handle_key_event(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(matches!(
        app.modal,
        ModalState::GeneratedPasswordDisplay { plain_copy_mode: false, .. }
    ));

    // Check confirmation with Space -> Enter closes and zeroizes
    app.handle_key_event(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::None);
    assert!(app.one_time_backup_pass.is_none());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn symmetric_dual_box_and_unedited_path_quit_guard_and_preflight_conflict() {
    let dir = std::env::temp_dir().join(format!("yacrypt_tui_sym_guard_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let input = dir.join("doc.txt");
    let existing_out = dir.join("doc.txt.enc");
    std::fs::write(&input, b"secret").unwrap();
    std::fs::write(&existing_out, b"already here").unwrap();

    let mut app = TuiApp::new(dir.join("keystore"));
    app.switch_tab(ActiveTab::Encrypt);
    app.enc_input_path = input.to_string_lossy().to_string();
    app.enc_key_choice = 1; // Symmetric

    // 1. Single 'q' on unedited Input File field warns instead of instant-quitting
    app.enc_focus = 0;
    app.handle_key_event(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE));
    assert!(!app.should_quit);
    assert_eq!(app.status_kind, StatusKind::Warning);
    // Second 'q' quits
    app.handle_key_event(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE));
    assert!(app.should_quit);
    app.should_quit = false;

    // 2. Preflight conflict blocks BEFORE opening SymmetricPassword modal
    app.enc_output_path = existing_out.to_string_lossy().to_string();
    app.trigger_encrypt_action();
    assert_eq!(app.modal, ModalState::None);
    assert_eq!(app.status_kind, StatusKind::Error);

    // 3. With force=true, opens dual-box SymmetricPassword modal (unless same inode!)
    app.enc_output_path = input.to_string_lossy().to_string();
    app.enc_force = true;
    app.trigger_encrypt_action();
    assert_eq!(app.modal, ModalState::None, "same-inode overwrite must be blocked even with force");

    app.enc_output_path.clear();
    app.trigger_encrypt_action();
    assert_eq!(app.modal, ModalState::SymmetricPassword { focus_field: 0 });

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::cognitive_complexity)] // 多步骤 TUI 状态机断言复用单套密钥夹具以控制 Argon2id 测试耗时
fn peer_key_decoupling_h1_safe_anchor_and_stale_badge_clearing() {
    let dir = std::env::temp_dir().join(format!("yacrypt_tui_peer_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let alice_ks = dir.join("alice_ks");
    let bob_ks = dir.join("bob_ks");
    let pw = "peer-test-pass-1234";
    let alice_keys = generate_and_store_keys_in_dir(&alice_ks, Some(pw)).unwrap();
    let bob_keys = generate_and_store_keys_in_dir(&bob_ks, Some(pw)).unwrap();

    // Export Bob's public bundle and import into Alice's keystore (public-only peer entry!)
    let bundle_path = dir.join("bob_bundle.asc");
    export_public_key_bundle(&bob_ks, &bob_keys.fingerprint, pw, Some(&bundle_path), false)
        .unwrap();
    import_public_key_bundle(&alice_ks, &bundle_path, Some("bob"), false).unwrap();

    let mut alice_app = TuiApp::new(alice_ks.clone());
    // Alice's keystore has 2 recipient keys (Alice + Bob), 1 own signing key (Alice), 1 own decrypt key (Alice)
    assert_eq!(alice_app.recipient_keyring_entries().len(), 2);
    assert_eq!(alice_app.own_signing_keys().len(), 1);
    assert_eq!(alice_app.own_decrypt_keys().len(), 1);
    assert_eq!(alice_app.own_signing_keys()[0].fingerprint, alice_keys.fingerprint);

    // Encrypt a file TO Bob signed BY Alice via TUI state machine
    let msg_path = dir.join("for_bob.txt");
    std::fs::write(&msg_path, b"hello bob from alice").unwrap();
    let bob_rec_idx = alice_app
        .recipient_keyring_entries()
        .iter()
        .position(|k| k.fingerprint == bob_keys.fingerprint)
        .unwrap();
    alice_app.enc_input_path = msg_path.to_string_lossy().to_string();
    alice_app.enc_key_choice = 2 + bob_rec_idx;
    alice_app.enc_sign_file = true;
    alice_app.enc_sign_key_idx = 0; // Alice's own signing key!
    alice_app.trigger_encrypt_action();
    assert!(matches!(
        alice_app.modal,
        ModalState::PasswordPrompt { action: PasswordAction::SignAndEncrypt, .. }
    ));

    // Wrong signing password keeps modal open and wipes password_buf
    alice_app.password_buf = Zeroizing::new("wrong-password-999".into());
    alice_app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(matches!(alice_app.modal, ModalState::PasswordPrompt { .. }));
    assert!(alice_app.password_buf.is_empty());
    assert!(alice_app.modal_error.is_some());

    // Correct signing password encrypts to for_bob.txt.pubenc
    let mut saw_busy = false;
    alice_app.password_buf = Zeroizing::new(pw.into());
    alice_app.handle_key_event_with_hook(
        KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
        |busy_state| {
            if busy_state.busy_message.is_some() {
                saw_busy = true;
            }
        },
    );
    assert!(saw_busy, "Argon2id busy overlay hook must fire before heavy KDF");
    assert!(alice_app.take_drain_events_flag());
    let pubenc_path = match &alice_app.modal {
        ModalState::OperationSummary {
            kind: SummaryKind::EncryptExistingSigned,
            output_path,
            companion_instr: CompanionInstrStatus::Skipped,
            ..
        } => output_path.clone(),
        other => panic!(
            "expected EncryptExistingSigned OperationSummary with Skipped instructions, got {:?}",
            other
        ),
    };
    alice_app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(alice_app.modal, ModalState::None);
    assert!(pubenc_path.exists());
    assert_eq!(pubenc_path.parent(), Some(dir.as_path()));
    assert_eq!(pubenc_path.extension().and_then(|s| s.to_str()), Some("pubenc"));
    assert!(
        !pubenc_path.file_name().unwrap().to_string_lossy().contains("for_bob.txt"),
        "default TUI output must not leak original filename: {:?}",
        pubenc_path
    );
    assert!(!dir
        .join(format!("{}.decrypt.txt", pubenc_path.file_name().unwrap().to_string_lossy()))
        .exists());

    // Import Alice's public bundle into Bob's keystore and inspect in Bob's TUI
    let alice_bundle = dir.join("alice_bundle.asc");
    export_public_key_bundle(&alice_ks, &alice_keys.fingerprint, pw, Some(&alice_bundle), false)
        .unwrap();
    import_public_key_bundle(&bob_ks, &alice_bundle, Some("alice"), false).unwrap();

    let mut bob_app = TuiApp::new(bob_ks.clone());
    assert_eq!(bob_app.own_decrypt_keys().len(), 1);
    assert_eq!(bob_app.own_decrypt_keys()[0].fingerprint, bob_keys.fingerprint);

    bob_app.dec_last_verified_fp = Some("STALE_FP".into());
    bob_app.dec_input_path = pubenc_path.to_string_lossy().to_string();
    bob_app.update_decrypt_inspection();
    // Stale verified badge cleared immediately AND Expected Signer NOT auto-changed from header!
    assert!(bob_app.dec_last_verified_fp.is_none());
    assert_eq!(bob_app.dec_signer_choice, 0);
    assert_eq!(bob_app.effective_expected_signer_fp(), Some(bob_keys.fingerprint.clone()));

    // Passing SGPGv1 private key backup to Decrypt tab gives immediate zero-password guidance
    bob_app.dec_input_path = bob_keys.enc_path.to_string_lossy().to_string();
    bob_app.trigger_decrypt_action();
    assert_eq!(bob_app.modal, ModalState::None);
    assert!(bob_app.status_msg.contains("type=ed25519"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn file_browser_navigation_selection_and_tab_completion() {
    let dir = std::env::temp_dir().join(format!("yacrypt_tui_fb_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("alpha_doc.txt"), b"hello").unwrap();
    std::fs::write(dir.join(".hidden_secret"), b"hidden").unwrap();

    // 1. Test Tab path prefix completion
    let prefix = dir.join("alp").to_string_lossy().to_string();
    let (completed, count) = TuiApp::complete_path_prefix(&prefix).unwrap();
    assert_eq!(count, 1);
    assert!(completed.ends_with("alpha_doc.txt"));

    // 2. Test FileBrowser directory loading, hidden toggle, and file selection
    let mut app = TuiApp::new(dir.join("keystore"));
    app.switch_tab(ActiveTab::Encrypt);
    app.open_file_browser_in_dir(FileBrowserTarget::EncryptInput, dir.clone(), false);

    if let ModalState::FileBrowser { ref entries, .. } = app.modal {
        assert!(entries.iter().any(|e| e.name == "alpha_doc.txt"));
        assert!(!entries.iter().any(|e| e.name == ".hidden_secret"));
    } else {
        panic!("expected FileBrowser modal");
    }

    // Toggle hidden files with '.'
    app.handle_key_event(KeyEvent::new(KeyCode::Char('.'), KeyModifiers::NONE));
    if let ModalState::FileBrowser { ref entries, show_hidden, .. } = app.modal {
        assert!(show_hidden);
        assert!(entries.iter().any(|e| e.name == ".hidden_secret"));
    } else {
        panic!("expected FileBrowser modal");
    }

    // Move selection to alpha_doc.txt and press Enter
    if let ModalState::FileBrowser { ref entries, .. } = app.modal.clone() {
        let target_idx = entries.iter().position(|e| e.name == "alpha_doc.txt").unwrap();
        for _ in 0..target_idx {
            app.handle_key_event(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
        }
    }
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::None);
    assert!(app.enc_input_path.ends_with("alpha_doc.txt"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn refresh_keyring_preserves_selections_and_symmetric_rejects_explicit_signer_and_short_utf8() {
    let dir = std::env::temp_dir().join(format!("yacrypt_tui_preserve_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let ks_dir = dir.join("keystore");
    std::fs::create_dir_all(&ks_dir).unwrap();
    // Create recipient entry sorting late ("FF...") first
    let late_fp = "FF".repeat(32);
    std::fs::write(ks_dir.join(format!("public_{}.asc", late_fp)), "AAAA").unwrap();
    std::fs::write(ks_dir.join(format!("x25519_public_{}.asc", late_fp)), "BBBB").unwrap();

    let mut app = TuiApp::new(ks_dir.clone());
    assert_eq!(app.keyring.len(), 1);
    app.selected_key_idx = 0;
    app.enc_key_choice = 2; // Keyring recipient late_fp
    app.dec_signer_choice = 1; // Explicit Expected Signer = late_fp

    // Insert an earlier-sorting fingerprint ("00...") into keystore and refresh
    let early_fp = "00".repeat(32);
    std::fs::write(ks_dir.join(format!("public_{}.asc", early_fp)), "CCCC").unwrap();
    std::fs::write(ks_dir.join(format!("x25519_public_{}.asc", early_fp)), "DDDD").unwrap();
    app.refresh_keyring();

    assert_eq!(app.keyring.len(), 2);
    assert_eq!(app.keyring[app.selected_key_idx].fingerprint, late_fp);
    assert_eq!(app.recipient_keyring_entries()[app.enc_key_choice - 2].fingerprint, late_fp);
    assert_eq!(app.keyring[app.dec_signer_choice - 1].fingerprint, late_fp);

    // External .asc recipient mode also stays on External after another key is added
    app.enc_key_choice = app.external_recipient_choice_idx();
    let mid_fp = "88".repeat(32);
    std::fs::write(ks_dir.join(format!("x25519_public_{}.asc", mid_fp)), "EEEE").unwrap();
    app.refresh_keyring();
    assert_eq!(app.enc_key_choice, app.external_recipient_choice_idx());

    // SUPER modifier (Cmd+V) must NOT append 'v'; CONTROL|SHIFT backspace/clear must work
    app.modal = ModalState::SymmetricPassword { focus_field: 0 };
    app.handle_key_event(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE));
    app.handle_key_event(KeyEvent::new(KeyCode::Char('b'), KeyModifiers::NONE));
    app.handle_key_event(KeyEvent::new(KeyCode::Char('v'), KeyModifiers::SUPER));
    assert_eq!(app.password_buf.as_str(), "ab");
    app.handle_key_event(KeyEvent::new(
        KeyCode::Char('H'),
        KeyModifiers::CONTROL | KeyModifiers::SHIFT,
    ));
    assert_eq!(app.password_buf.as_str(), "a");
    app.handle_key_event(KeyEvent::new(
        KeyCode::Char('U'),
        KeyModifiers::CONTROL | KeyModifiers::SHIFT,
    ));
    assert!(app.password_buf.is_empty());

    // 3-char multi-byte UTF-8 password ("🔑🔑🔑", 12 bytes) MUST be rejected as < 12 chars
    app.password_buf = Zeroizing::new("🔑🔑🔑".into());
    app.confirm_buf = Zeroizing::new("🔑🔑🔑".into());
    assert!(app.validate_confirmed_buffers().is_err());
    app.clear_secret_buffers();
    app.modal = ModalState::None;

    // Symmetric .enc file in [3] Decrypt MUST refuse when an explicit Expected Signer is set
    let plain = dir.join("note.txt");
    std::fs::write(&plain, b"sym data").unwrap();
    let sym_enc = encrypt_file_symmetric(&plain, "valid-sym-pass-123", None, false).unwrap();
    app.dec_input_path = sym_enc.to_string_lossy().to_string();
    app.dec_output_path = dir.join("note_out.txt").to_string_lossy().to_string();
    app.dec_signer_choice = 1; // Explicit Expected Signer active!
    app.trigger_decrypt_action();
    assert_eq!(app.modal, ModalState::None);
    assert_eq!(app.status_kind, StatusKind::Error);
    assert!(app.status_msg.contains("no Ed25519 signature"));

    // Resetting Expected Signer to default (0) allows opening symmetric PasswordPrompt
    app.dec_signer_choice = 0;
    app.trigger_decrypt_action();
    assert!(matches!(
        app.modal,
        ModalState::PasswordPrompt { action: PasswordAction::DecryptSymmetricFile, .. }
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::cognitive_complexity)] // 多步骤 TUI 状态机断言复用单套密钥夹具以控制 Argon2id 测试耗时
fn operation_summary_and_help_guide_across_encrypt_decrypt_flows() {
    let dir = std::env::temp_dir().join(format!("yacrypt_tui_summary_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ks_dir = dir.join("keystore");
    let pw = "strong-test-pass-123";
    let keys = yacrypt_core::keystore::generate_and_store_keys_in_dir(&ks_dir, Some(pw)).unwrap();

    let src = dir.join("memo.txt");
    std::fs::write(&src, b"confidential summary flow").unwrap();

    let mut app = TuiApp::new(ks_dir.clone());
    assert_eq!(app.lang, UiLang::En);

    // 1. Unsigned existing-key encrypt -> OperationSummary(EncryptExistingUnsigned) -> ? opens HelpGuide
    app.switch_tab(ActiveTab::Encrypt);
    app.enc_input_path = src.to_string_lossy().to_string();
    let unsigned_out = dir.join("memo_unsigned.pubenc");
    app.enc_output_path = unsigned_out.to_string_lossy().to_string();
    app.enc_key_choice = 2; // first own keyring entry
    app.enc_sign_file = false;
    app.trigger_encrypt_action();
    assert!(matches!(
        app.modal,
        ModalState::OperationSummary { kind: SummaryKind::EncryptExistingUnsigned, .. }
    ));

    app.handle_key_event(KeyEvent::new(KeyCode::Char('?'), KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::HelpGuide { scroll: 0 });
    app.handle_key_event(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::HelpGuide { scroll: 1 });
    app.handle_key_event(KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::HelpGuide { scroll: 9 });
    app.handle_key_event(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::HelpGuide { scroll: 8 });
    app.handle_key_event(KeyEvent::new(KeyCode::Home, KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::HelpGuide { scroll: 0 });
    app.handle_key_event(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::None);

    // 2. Symmetric encrypt -> OperationSummary(EncryptSymmetric)
    let sym_out = dir.join("memo_sym.enc");
    app.enc_output_path = sym_out.to_string_lossy().to_string();
    app.enc_key_choice = 1; // Symmetric SGPGv2
    app.trigger_encrypt_action();
    assert!(matches!(app.modal, ModalState::SymmetricPassword { .. }));
    app.password_buf = Zeroizing::new("sym-pass-phrase-999".into());
    app.confirm_buf = Zeroizing::new("sym-pass-phrase-999".into());
    app.handle_key_event(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(matches!(
        app.modal,
        ModalState::OperationSummary {
            kind: SummaryKind::EncryptSymmetric,
            companion_instr: CompanionInstrStatus::None,
            ..
        }
    ));
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::None);

    // 3. Symmetric decrypt -> OperationSummary(DecryptSymmetric)
    app.switch_tab(ActiveTab::Decrypt);
    app.dec_input_path = sym_out.to_string_lossy().to_string();
    let sym_dec_out = dir.join("memo_sym_dec.txt");
    app.dec_output_path = sym_dec_out.to_string_lossy().to_string();
    app.update_decrypt_inspection();
    app.trigger_decrypt_action();
    assert!(matches!(
        app.modal,
        ModalState::PasswordPrompt { action: PasswordAction::DecryptSymmetricFile, .. }
    ));
    app.password_buf = Zeroizing::new("sym-pass-phrase-999".into());
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(matches!(
        app.modal,
        ModalState::OperationSummary { kind: SummaryKind::DecryptSymmetric, .. }
    ));
    assert_eq!(std::fs::read(&sym_dec_out).unwrap(), b"confidential summary flow");
    app.handle_key_event(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::None);

    // 4. Fresh-keypair encrypt (manual password, default skipped .decrypt.txt) -> OperationSummary(EncryptNewKeypair), then DecryptPubenc
    app.switch_tab(ActiveTab::Encrypt);
    app.enc_key_choice = 0; // Fresh keypair
    let manual_pubenc = dir.join("memo_newmanual.pubenc");
    app.enc_output_path = manual_pubenc.to_string_lossy().to_string();
    app.trigger_encrypt_action();
    assert!(matches!(
        app.modal,
        ModalState::NewKeypair { for_encrypt: true, auto_generate: true, focus_field: 0 }
    ));
    app.modal = ModalState::NewKeypair { for_encrypt: true, auto_generate: false, focus_field: 4 };
    app.password_buf = Zeroizing::new("manual-keypair-pw-123".into());
    app.confirm_buf = Zeroizing::new("manual-keypair-pw-123".into());
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    let fresh_fp = match &app.modal {
        ModalState::OperationSummary {
            kind: SummaryKind::EncryptNewKeypair,
            key_fingerprint: Some(fp),
            companion_instr: CompanionInstrStatus::Skipped,
            ..
        } => fp.clone(),
        other => panic!("expected EncryptNewKeypair OperationSummary, got {:?}", other),
    };
    assert_ne!(fresh_fp, keys.fingerprint);
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::None);

    // Decrypt that newly generated signed .pubenc -> OperationSummary(DecryptPubenc) with verified_signer_fp
    app.switch_tab(ActiveTab::Decrypt);
    app.dec_input_path = manual_pubenc.to_string_lossy().to_string();
    let pub_dec_out = dir.join("memo_newmanual_dec.txt");
    app.dec_output_path = pub_dec_out.to_string_lossy().to_string();
    app.update_decrypt_inspection();
    assert!(matches!(
        app.dec_inspected,
        Some(Ok(InspectedFile::Pubenc(ref p)))
            if p.format_version == 3 && p.padding_enabled
    ));
    let fresh_dec_idx = app
        .own_decrypt_keys()
        .iter()
        .position(|k| k.fingerprint == fresh_fp)
        .expect("newly created key should be selectable for decryption");
    app.dec_key_idx = fresh_dec_idx;
    app.trigger_decrypt_action();
    assert!(matches!(
        app.modal,
        ModalState::PasswordPrompt { action: PasswordAction::DecryptFile, .. }
    ));
    app.password_buf = Zeroizing::new("manual-keypair-pw-123".into());
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(matches!(
        app.modal,
        ModalState::OperationSummary {
            kind: SummaryKind::DecryptPubenc,
            verified_signer_fp: Some(ref sfp),
            ..
        } if sfp == &fresh_fp
    ));
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::None);

    // Unsigned SCFv2 with dec_require_sig = true proceeds past header inspect (concealed sig),
    // then rejects after AEAD decryption and writes ZERO bytes to disk
    let unsigned_scfv2 = dir.join("memo_unsigned_v2.pubenc");
    let unsigned_dec_out = dir.join("memo_unsigned_dec_should_not_exist.txt");
    yacrypt_core::file_ops::encrypt_file_with_key_in_dir(
        &src,
        &keys.x25519_pub_path,
        Some(&unsigned_scfv2),
        None,
        false,
        Some(&ks_dir),
    )
    .unwrap();
    app.dec_input_path = unsigned_scfv2.to_string_lossy().to_string();
    app.dec_output_path = unsigned_dec_out.to_string_lossy().to_string();
    app.dec_require_sig = true;
    app.update_decrypt_inspection();
    app.dec_key_idx =
        app.own_decrypt_keys().iter().position(|k| k.fingerprint == keys.fingerprint).unwrap();
    app.trigger_decrypt_action();
    assert!(matches!(
        app.modal,
        ModalState::PasswordPrompt { action: PasswordAction::DecryptFile, .. }
    ));
    app.password_buf = Zeroizing::new(pw.into());
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(app.status_kind, StatusKind::Error);
    assert!(app.status_msg.contains("no embedded signature"));
    assert!(!unsigned_dec_out.exists());

    // 5. Fresh-keypair encrypt (auto_generate: true) chains GeneratedPasswordDisplay -> OperationSummary on close while zeroizing secrets
    app.switch_tab(ActiveTab::Encrypt);
    app.enc_key_choice = 0;
    let auto_pubenc = dir.join("memo_auto.pubenc");
    app.enc_output_path = auto_pubenc.to_string_lossy().to_string();
    app.trigger_encrypt_action();
    app.modal = ModalState::NewKeypair { for_encrypt: true, auto_generate: true, focus_field: 4 };
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(matches!(app.modal, ModalState::GeneratedPasswordDisplay { .. }));
    assert_eq!(app.backup_modal_encrypted_file.as_ref(), Some(&auto_pubenc));
    assert!(app.one_time_backup_pass.is_some());
    assert!(app.pending_post_backup_summary.is_some());
    app.handle_key_event(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(app.backup_modal_encrypted_file.is_none());
    assert!(app.one_time_backup_pass.is_none());
    assert!(app.pending_post_backup_summary.is_none());
    assert!(matches!(
        app.modal,
        ModalState::OperationSummary {
            kind: SummaryKind::EncryptNewKeypair,
            output_path: ref p,
            ..
        } if p == &auto_pubenc
    ));
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::None);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn keyring_enter_selects_existing_key_or_opens_new_keypair_when_empty() {
    let dir =
        std::env::temp_dir().join(format!("yacrypt_tui_keyring_enter_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ks_dir = dir.join("keystore");

    // 1. Empty keystore: defaults to Generate Fresh Keypair (0), and Keyring Enter opens NewKeypair
    let mut empty_app = TuiApp::new(ks_dir.clone());
    assert_eq!(empty_app.enc_key_choice, 0);
    empty_app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(matches!(empty_app.modal, ModalState::NewKeypair { for_encrypt: false, .. }));

    // 2. Non-empty keystore with existing own keypairs: defaults enc_key_choice to first own key (>= 2)
    let k1 =
        yacrypt_core::keystore::generate_and_store_keys_in_dir(&ks_dir, Some("test-pw-111111"))
            .unwrap();
    let k2 =
        yacrypt_core::keystore::generate_and_store_keys_in_dir(&ks_dir, Some("test-pw-222222"))
            .unwrap();
    let mut app = TuiApp::new(ks_dir.clone());
    assert!(app.enc_key_choice >= 2);
    let first_own_fp = app
        .keyring
        .iter()
        .find(|k| k.x25519_enc_path.is_some() && k.x25519_pub_path.is_some())
        .unwrap()
        .fingerprint
        .clone();
    assert_eq!(app.recipient_keyring_entries()[app.enc_key_choice - 2].fingerprint, first_own_fp);

    // 3. Move selection in Keyring to the other own keypair and press Enter: selects it for [2] Encrypt
    let second_pos = app.keyring.iter().position(|k| k.fingerprint != first_own_fp).unwrap();
    let second_fp = app.keyring[second_pos].fingerprint.clone();
    assert!(second_fp == k1.fingerprint || second_fp == k2.fingerprint);
    app.selected_key_idx = second_pos;
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::None);
    assert_eq!(app.active_tab, ActiveTab::Encrypt);
    assert_eq!(app.recipient_keyring_entries()[app.enc_key_choice - 2].fingerprint, second_fp);
    assert_eq!(app.own_signing_keys()[app.enc_sign_key_idx].fingerprint, second_fp);

    // 4. Pressing 'n' on non-empty Keyring still explicitly opens NewKeypair
    app.switch_tab(ActiveTab::Keyring);
    app.handle_key_event(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE));
    assert!(matches!(app.modal, ModalState::NewKeypair { for_encrypt: false, .. }));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn live_language_toggle_and_keyring_label_disambiguation() {
    let dir = std::env::temp_dir().join(format!("yacrypt_tui_lang_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ks_dir = dir.join("keystore");
    let _ = yacrypt_core::keystore::generate_and_store_keys_in_dir(&ks_dir, Some("test-pw-123456"))
        .unwrap();

    let mut app = TuiApp::new(ks_dir.clone());
    assert_eq!(app.lang, UiLang::En);

    // Lowercase 'l' on Keyring MUST open SetKeyLabel modal without changing language
    app.handle_key_event(KeyEvent::new(KeyCode::Char('l'), KeyModifiers::NONE));
    assert!(matches!(app.modal, ModalState::SetKeyLabel { .. }));
    assert_eq!(app.lang, UiLang::En);
    app.handle_key_event(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::None);

    // Shift+L toggles En -> Zh and persists 0600 <keystore_dir>/ui_lang
    app.handle_key_event(KeyEvent::new(KeyCode::Char('L'), KeyModifiers::SHIFT));
    assert_eq!(app.lang, UiLang::Zh);
    let ui_lang_path = ks_dir.join("ui_lang");
    assert!(ui_lang_path.exists());
    assert_eq!(std::fs::read_to_string(&ui_lang_path).unwrap().trim(), "zh");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&ui_lang_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Reconstructing app via detect_initial restores Zh
    let restored_lang = UiLang::detect_initial(&ks_dir);
    assert_eq!(restored_lang, UiLang::Zh);
    let mut app2 = TuiApp::new_with_lang(ks_dir.clone(), restored_lang);
    assert_eq!(app2.lang, UiLang::Zh);

    // F2 toggles inside OperationSummary and Shift+L toggles inside HelpGuide
    app2.modal = ModalState::OperationSummary {
        kind: SummaryKind::EncryptSymmetric,
        output_path: dir.join("out.enc"),
        key_fingerprint: None,
        verified_signer_fp: None,
        companion_instr: CompanionInstrStatus::None,
    };
    app2.handle_key_event(KeyEvent::new(KeyCode::F(2), KeyModifiers::NONE));
    assert_eq!(app2.lang, UiLang::En);
    app2.handle_key_event(KeyEvent::new(KeyCode::F(1), KeyModifiers::NONE));
    assert!(matches!(app2.modal, ModalState::HelpGuide { .. }));
    app2.handle_key_event(KeyEvent::new(KeyCode::Char('L'), KeyModifiers::SHIFT));
    assert_eq!(app2.lang, UiLang::Zh);
    assert!(matches!(app2.modal, ModalState::HelpGuide { .. }));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn secret_password_buffers_preallocate_max_capacity_and_never_reallocate_on_type_or_backspace() {
    let mut app = TuiApp::new(PathBuf::from("non_existent_keystore_for_secret_buf_test"));
    assert!(
        app.password_buf.capacity() >= MAX_PASSWORD_LENGTH,
        "password_buf must preallocate >= MAX_PASSWORD_LENGTH, got {}",
        app.password_buf.capacity()
    );
    assert!(app.confirm_buf.capacity() >= MAX_PASSWORD_LENGTH);
    assert!(app.old_password_buf.capacity() >= MAX_PASSWORD_LENGTH);

    let initial_ptr = app.password_buf.as_ptr();
    app.modal = ModalState::PasswordPrompt {
        title: "Unlock".into(),
        action: PasswordAction::DecryptSymmetricFile,
    };

    for ch in ['S', 'e', 'c', '密', '🔑', '!'] {
        app.handle_key_event(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        assert_eq!(
            app.password_buf.as_ptr(),
            initial_ptr,
            "typing secret char {:?} must never reallocate password_buf",
            ch
        );
    }
    assert_eq!(app.password_buf.as_str(), "Sec密🔑!");

    // Backspace over multi-byte UTF-8 and ASCII chars must erase in-place without cloning a new buffer
    app.handle_key_event(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
    assert_eq!(app.password_buf.as_str(), "Sec密🔑");
    assert_eq!(app.password_buf.as_ptr(), initial_ptr);

    app.handle_key_event(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
    assert_eq!(app.password_buf.as_str(), "Sec密");
    assert_eq!(app.password_buf.as_ptr(), initial_ptr);

    // Ctrl+U clear and clear_secret_buffers() must preserve preallocated capacity
    app.handle_key_event(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    assert!(app.password_buf.is_empty());
    assert_eq!(app.password_buf.as_ptr(), initial_ptr);
    assert!(app.password_buf.capacity() >= MAX_PASSWORD_LENGTH);

    // Typing past MAX_PASSWORD_LENGTH must be bounded cleanly without heap reallocation
    for _ in 0..(MAX_PASSWORD_LENGTH + 32) {
        app.handle_key_event(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE));
    }
    assert_eq!(app.password_buf.len(), MAX_PASSWORD_LENGTH);
    assert_eq!(app.password_buf.as_ptr(), initial_ptr);

    app.clear_secret_buffers();
    assert!(app.password_buf.capacity() >= MAX_PASSWORD_LENGTH);
}

#[test]
fn symlinks_paste_new_keypair_focus_busy_existing_encrypt_and_password_gen_bounds() {
    let dir = std::env::temp_dir().join(format!("yacrypt_tui_item9_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("real_dir")).unwrap();
    std::fs::write(dir.join("real_doc.txt"), b"symlink target").unwrap();
    std::os::unix::fs::symlink(dir.join("real_doc.txt"), dir.join("sym_doc.txt")).unwrap();
    std::os::unix::fs::symlink(dir.join("real_dir"), dir.join("sym_dir")).unwrap();

    // 1. load_directory_entries and complete_path_prefix follow symlinks
    let entries = TuiApp::load_directory_entries(&dir, false);
    assert!(entries.iter().any(|e| e.name == "sym_doc.txt" && !e.is_dir));
    assert!(entries.iter().any(|e| e.name == "sym_dir" && e.is_dir));
    let (comp_file, c1) =
        TuiApp::complete_path_prefix(&dir.join("sym_do").to_string_lossy()).unwrap();
    assert_eq!(c1, 1);
    assert!(comp_file.ends_with("sym_doc.txt"));
    let (comp_dir, c2) =
        TuiApp::complete_path_prefix(&dir.join("sym_di").to_string_lossy()).unwrap();
    assert_eq!(c2, 1);
    assert!(comp_dir.ends_with("sym_dir/"));

    // 2. NewKeypair with auto_generate=true skips disabled password fields 1 & 2, visits label (3) and submit (4)
    let ks = dir.join("ks");
    let _ = yacrypt_core::keystore::generate_and_store_keys_in_dir(&ks, Some("tui-item9-pw-1234"))
        .unwrap();
    let mut app = TuiApp::new(ks);
    app.modal = ModalState::NewKeypair { for_encrypt: false, auto_generate: true, focus_field: 0 };
    app.handle_key_event(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    assert_eq!(
        app.modal,
        ModalState::NewKeypair { for_encrypt: false, auto_generate: true, focus_field: 3 }
    );
    app.handle_key_event(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    assert_eq!(
        app.modal,
        ModalState::NewKeypair { for_encrypt: false, auto_generate: true, focus_field: 4 }
    );
    app.handle_key_event(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    assert_eq!(
        app.modal,
        ModalState::NewKeypair { for_encrypt: false, auto_generate: true, focus_field: 0 }
    );
    app.modal = ModalState::None;

    // 3. Bracketed paste strips CR/LF and populates secret / path buffers cleanly
    app.modal = ModalState::PasswordPrompt {
        title: "Paste".into(),
        action: PasswordAction::DecryptSymmetricFile,
    };
    app.handle_paste_event("Pasted-Secret-123\r\n");
    assert_eq!(app.password_buf.as_str(), "Pasted-Secret-123");
    app.clear_secret_buffers();
    app.modal = ModalState::None;

    // 4. Unsigned existing-key encrypt fires busy overlay hook and requests event drain
    app.switch_tab(ActiveTab::Encrypt);
    app.enc_input_path = dir.join("sym_doc.txt").to_string_lossy().to_string();
    app.enc_key_choice = 2;
    app.enc_sign_file = false;
    app.enc_focus = 7;
    let mut saw_busy = false;
    app.handle_key_event_with_hook(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE), |state| {
        if state.busy_message.is_some() {
            saw_busy = true;
        }
    });
    assert!(saw_busy, "unsigned existing-key encryption must display busy overlay");
    assert!(app.take_drain_events_flag());
    app.modal = ModalState::None;

    // 5. [4] Password Gen steps up past 128 (up to 1024) via PageUp/']' and supports '[p]' plain copy mode
    app.switch_tab(ActiveTab::Password);
    for _ in 0..10 {
        app.handle_key_event(KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE));
    }
    assert!(app.pw_length > 128);
    app.handle_key_event(KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE));
    assert_eq!(app.generated_password.as_ref().unwrap().len(), app.pw_length);
    app.handle_key_event(KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE));
    assert!(app.pw_plain_copy_mode);
    app.handle_key_event(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(!app.pw_plain_copy_mode);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn paste_into_secret_modals_streams_without_reallocation_and_ignores_control_only() {
    let dir = std::env::temp_dir().join(format!("yacrypt_tui_paste_stream_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut app = TuiApp::new(dir.clone());
    let pw_ptr = app.password_buf.as_ptr();
    let confirm_ptr = app.confirm_buf.as_ptr();
    let old_ptr = app.old_password_buf.as_ptr();

    // Control-only paste must leave existing modal_error untouched
    app.modal = ModalState::PasswordPrompt {
        title: "Unlock".into(),
        action: PasswordAction::DecryptSymmetricFile,
    };
    app.modal_error = Some("keep-me".into());
    app.handle_paste_event("\r\n\t\x1b");
    assert!(app.password_buf.is_empty());
    assert_eq!(app.modal_error.as_deref(), Some("keep-me"));

    // Oversized paste across all three secret buffers must cap at MAX_PASSWORD_LENGTH without reallocation
    let oversized = format!("A\r\n{}\x1bZ", "x".repeat(MAX_PASSWORD_LENGTH + 64));
    app.handle_paste_event(&oversized);
    assert_eq!(app.password_buf.len(), MAX_PASSWORD_LENGTH);
    assert_eq!(app.password_buf.as_ptr(), pw_ptr);
    assert!(app.modal_error.is_none());

    app.modal = ModalState::ChangeKeyPassword {
        fingerprint: "FP".into(),
        display_name: "FP".into(),
        focus_field: 0,
    };
    app.handle_paste_event("old\r\n-pass\t1");
    assert_eq!(app.old_password_buf.as_str(), "old-pass1");
    assert_eq!(app.old_password_buf.as_ptr(), old_ptr);

    app.modal = ModalState::SymmetricPassword { focus_field: 1 };
    app.handle_paste_event("confirm\n-pw\x07!");
    assert_eq!(app.confirm_buf.as_str(), "confirm-pw!");
    assert_eq!(app.confirm_buf.as_ptr(), confirm_ptr);

    app.clear_secret_buffers();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn file_browser_clears_modal_error_and_encrypt_surfaces_instructions_error() {
    let dir = std::env::temp_dir().join(format!("yacrypt_tui_fb_instr_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sample = dir.join("doc.txt");
    std::fs::write(&sample, b"hello companion error").unwrap();

    let ks = dir.join("ks");
    let _ = yacrypt_core::keystore::generate_and_store_keys_in_dir(&ks, Some("tui-instr-pw-1234"))
        .unwrap();
    let mut app = TuiApp::new(ks);

    // 1. [Space] selecting output directory clears stale modal_error
    app.open_file_browser_in_dir(FileBrowserTarget::EncryptOutput, dir.clone(), false);
    app.modal_error = Some("stale permission denied".into());
    app.handle_key_event(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::None);
    assert!(app.modal_error.is_none(), "[Space] close must clear modal_error");

    // 2. [Enter] selecting a file clears stale modal_error
    app.open_file_browser_in_dir(FileBrowserTarget::EncryptInput, dir.clone(), false);
    if let ModalState::FileBrowser { ref entries, ref mut selected_idx, .. } = app.modal {
        *selected_idx = entries.iter().position(|e| e.name == "doc.txt").expect("doc.txt entry");
    }
    app.modal_error = Some("stale permission denied".into());
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::None);
    assert!(app.modal_error.is_none(), "[Enter] file select must clear modal_error");

    // 3. Companion .decrypt.txt symlink failure must surface real instructions_error, not "already exists"
    let out_pubenc = dir.join("custom.pubenc");
    let companion_path = yacrypt_core::utils::companion_instructions_path(&out_pubenc);
    let dummy_target = dir.join("symlink_target.txt");
    std::fs::write(&dummy_target, b"do not clobber").unwrap();
    std::os::unix::fs::symlink(&dummy_target, &companion_path).unwrap();

    app.switch_tab(ActiveTab::Encrypt);
    app.enc_input_path = sample.to_string_lossy().to_string();
    app.enc_output_path = out_pubenc.to_string_lossy().to_string();
    app.enc_key_choice = 2;
    app.enc_sign_file = false;
    app.enc_no_instructions = false;
    app.enc_force = true;
    app.enc_focus = 7;
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));

    assert!(
        app.status_msg.to_lowercase().contains("symlink"),
        "status_msg must surface real instructions_error, got: {}",
        app.status_msg
    );
    assert!(
        !app.status_msg.contains("already exists; not overwritten"),
        "status_msg must not hardcode already-exists on symlink error: {}",
        app.status_msg
    );

    // 4. HelpGuide reflects local path/FP sensitivity and --signer cross-machine hint
    let zh_help: String = crate::tui::i18n::help_guide_lines(UiLang::Zh, &app.keystore_dir)
        .iter()
        .map(|l| l.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!zh_help.contains("📄 无机密"), "Zh help must not claim recovery file is non-secret");
    assert!(zh_help.contains("--signer"), "Zh help must mention --signer for peer verification");

    let en_help: String = crate::tui::i18n::help_guide_lines(UiLang::En, &app.keystore_dir)
        .iter()
        .map(|l| l.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!en_help.contains("Not secret."), "En help must not claim recovery file is Not secret");
    assert!(en_help.contains("--signer"), "En help must mention --signer for peer verification");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::cognitive_complexity)] // 连续测试新建别名 + 导出/导入公钥包全链路复用单套密钥夹具
fn tui_new_keypair_label_and_keyring_bundle_export_import_roundtrip() {
    let dir = std::env::temp_dir().join(format!("yacrypt_tui_bundle_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let alice_ks = dir.join("alice_ks");
    let bob_ks = dir.join("bob_ks");
    let pw = "alice-bundle-pw-1234";

    // 1. NewKeypair rejects invalid label in-modal (focus stays on field 3), then succeeds with valid local label
    let mut alice = TuiApp::new(alice_ks.clone());
    alice.handle_key_event(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE));
    alice.modal =
        ModalState::NewKeypair { for_encrypt: false, auto_generate: false, focus_field: 3 };
    alice.password_buf = Zeroizing::new(pw.into());
    alice.confirm_buf = Zeroizing::new(pw.into());
    alice.handle_paste_event("bad/label");
    alice.modal =
        ModalState::NewKeypair { for_encrypt: false, auto_generate: false, focus_field: 4 };
    alice.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(matches!(alice.modal, ModalState::NewKeypair { focus_field: 3, .. }));
    assert!(alice.modal_error.is_some());

    alice.handle_key_event(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    alice.handle_paste_event("alice-self");
    alice.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)); // 3 -> 4
    alice.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)); // submit
    assert_eq!(alice.modal, ModalState::None);
    assert_eq!(alice.keyring.len(), 1);
    assert_eq!(alice.keyring[0].label.as_deref(), Some("alice-self"));
    let alice_fp = alice.keyring[0].fingerprint.clone();

    // 2. Keyring 'e' opens ExportKeyBundle; wrong password wipes buffer & stays in modal; right password exports bundle
    alice.switch_tab(ActiveTab::Keyring);
    alice.handle_key_event(KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE));
    assert!(matches!(alice.modal, ModalState::ExportKeyBundle { focus_field: 0, .. }));
    let bundle_path = dir.join("alice.bundle.asc");
    alice.handle_paste_event(&bundle_path.to_string_lossy());
    alice.handle_key_event(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE)); // focus 1 (password)
    alice.handle_paste_event("wrong-password-1234");
    alice.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(matches!(alice.modal, ModalState::ExportKeyBundle { focus_field: 1, .. }));
    assert!(alice.password_buf.is_empty(), "password buffer must be wiped after failed export");
    assert!(alice.modal_error.is_some());

    alice.handle_paste_event(pw);
    alice.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(alice.modal, ModalState::None);
    assert!(alice.password_buf.is_empty());
    assert!(bundle_path.is_file());

    // 3. Keyring 'i' on Bob's empty keystore opens ImportKeyBundle, supports FileBrowser roundtrip, rejects tampered bundle, and imports valid bundle with local label
    let mut bob = TuiApp::new(bob_ks.clone());
    bob.handle_key_event(KeyEvent::new(KeyCode::Char('i'), KeyModifiers::NONE));
    assert!(matches!(bob.modal, ModalState::ImportKeyBundle { focus_field: 0, .. }));

    // Ctrl+O opens FileBrowser and Esc restores ImportKeyBundle cleanly
    bob.handle_key_event(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL));
    assert!(matches!(
        bob.modal,
        ModalState::FileBrowser { target: FileBrowserTarget::KeyImportBundle, .. }
    ));
    bob.handle_key_event(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(matches!(bob.modal, ModalState::ImportKeyBundle { .. }));

    // Tampered bundle fails closed and stays in modal
    let bad_bundle = dir.join("tampered.bundle.asc");
    std::fs::write(&bad_bundle, b"not a valid bundle").unwrap();
    bob.handle_paste_event(&bad_bundle.to_string_lossy());
    bob.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)); // 0 -> 1
    bob.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)); // 1 -> 3
    bob.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)); // submit
    assert!(matches!(bob.modal, ModalState::ImportKeyBundle { .. }));
    assert!(bob.modal_error.is_some());

    // Valid bundle imports cleanly with local label "alice-peer"
    bob.handle_key_event(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    bob.handle_paste_event(&bundle_path.to_string_lossy());
    bob.handle_key_event(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE)); // focus 1 (label)
    bob.handle_paste_event("alice-peer");
    bob.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)); // 1 -> 3
    bob.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)); // submit
    assert_eq!(bob.modal, ModalState::None);
    assert_eq!(bob.keyring.len(), 1);
    assert_eq!(bob.keyring[0].fingerprint, alice_fp);
    assert_eq!(bob.keyring[0].label.as_deref(), Some("alice-peer"));

    // 4. Attempting 'e' on imported public-only peer key is rejected cleanly before opening modal
    bob.handle_key_event(KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE));
    assert_eq!(bob.modal, ModalState::None);
    assert_eq!(bob.status_kind, StatusKind::Error);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn help_guide_scroll_tracks_actual_viewport_size_and_clamps_on_resize_and_lang_switch() {
    let ks = PathBuf::from("non_existent_keystore_help_scroll");
    let mut app = TuiApp::new(ks);

    // Narrow 80x12 viewport has strictly larger max_scroll than wide 140x40 viewport
    app.set_viewport_size(80, 12);
    let max_narrow = app.help_guide_max_scroll();
    app.set_viewport_size(140, 40);
    let max_wide = app.help_guide_max_scroll();
    assert!(
        max_narrow > max_wide && max_wide > 0,
        "expected max_narrow ({}) > max_wide ({}) > 0",
        max_narrow,
        max_wide
    );

    // Spam PageDown/Down on wide viewport: scroll must stop at exact max_wide with zero ghost steps
    app.modal = ModalState::HelpGuide { scroll: 0 };
    for _ in 0..40 {
        app.handle_key_event(KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE));
    }
    assert_eq!(app.modal, ModalState::HelpGuide { scroll: max_wide });
    app.handle_key_event(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::HelpGuide { scroll: max_wide });
    // Single Up press immediately scrolls up by 1 without eating excess scroll
    app.handle_key_event(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::HelpGuide { scroll: max_wide - 1 });

    // End / G jumps straight to exact bottom; resize from narrow to wide clamps scroll immediately
    app.set_viewport_size(80, 12);
    app.handle_key_event(KeyEvent::new(KeyCode::End, KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::HelpGuide { scroll: max_narrow });
    app.set_viewport_size(140, 40);
    assert_eq!(app.modal, ModalState::HelpGuide { scroll: max_wide });

    // Toggling language while at bottom clamps scroll to the new language's exact max_scroll
    app.handle_key_event(KeyEvent::new(KeyCode::Char('L'), KeyModifiers::SHIFT));
    let max_zh_wide = app.help_guide_max_scroll();
    if let ModalState::HelpGuide { scroll } = app.modal {
        assert!(scroll <= max_zh_wide, "scroll {} exceeded Zh max {}", scroll, max_zh_wide);
    } else {
        panic!("expected HelpGuide modal to remain open");
    }
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn batch1_symlink_browser_guard_expected_signer_pubkey_check_paste_sanitization_and_self_overwrite()
{
    let dir = std::env::temp_dir().join(format!("yacrypt_tui_batch1_sec_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ks_dir = dir.join("keystore");
    let pw = "batch1-tui-pass-1234";
    let keys =
        yacrypt_core::keystore::generate_and_store_keys_with_label(&ks_dir, Some(pw), Some("own"))
            .unwrap();

    // Create an orphan keystore entry that lacks public_<FP>.asc (only x25519_public_<FP>.asc)
    let orphan_fp = "AA".repeat(32);
    std::fs::write(ks_dir.join(format!("x25519_public_{}.asc", orphan_fp)), "AAAA").unwrap();

    let mut app = TuiApp::new(ks_dir.clone());
    assert_eq!(app.keyring.len(), 2);
    assert_eq!(
        app.verifiable_signer_keys().len(),
        1,
        "verifiable_signer_keys must exclude orphan entry without public_<FP>.asc"
    );
    assert_eq!(app.verifiable_signer_keys()[0].fingerprint, keys.fingerprint);

    // 1. format_selected_path MUST NOT dereference a leaf symlink pointing into CWD
    let cwd_file = std::env::current_dir().unwrap().join("Cargo.toml");
    assert!(cwd_file.is_file());
    let link_to_cwd = dir.join("evil_link.pubenc");
    std::os::unix::fs::symlink(&cwd_file, &link_to_cwd).unwrap();
    let formatted = TuiApp::format_selected_path(&link_to_cwd);
    assert!(
        formatted.ends_with("evil_link.pubenc"),
        "format_selected_path must preserve symlink leaf instead of dereferencing to target: {}",
        formatted
    );
    assert_ne!(formatted, "Cargo.toml");

    // Output FileBrowser targets MUST refuse selecting a symlink file on Enter and stay open
    let precious = dir.join("precious.txt");
    std::fs::write(&precious, b"DO_NOT_OVERWRITE").unwrap();
    let local_link = dir.join("link_to_precious.pubenc");
    std::os::unix::fs::symlink(&precious, &local_link).unwrap();
    for target in [
        FileBrowserTarget::EncryptOutput,
        FileBrowserTarget::DecryptOutput,
        FileBrowserTarget::KeyExportOutput,
    ] {
        app.open_file_browser_in_dir(target, dir.clone(), false);
        let link_idx = match &app.modal {
            ModalState::FileBrowser { entries, .. } => entries
                .iter()
                .position(|e| e.name == "link_to_precious.pubenc")
                .expect("symlink entry should appear in file browser"),
            other => panic!("expected FileBrowser, got {:?}", other),
        };
        if let ModalState::FileBrowser { selected_idx, entries, .. } = &mut app.modal {
            assert!(entries[link_idx].is_symlink);
            *selected_idx = link_idx;
        }
        app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(
            matches!(app.modal, ModalState::FileBrowser { .. }),
            "selecting symlink on {:?} must keep FileBrowser open with error",
            target
        );
        assert!(app.modal_error.as_deref().is_some_and(|e| e.contains("symlink")));
        assert!(app.enc_output_path.is_empty());
        assert!(app.dec_output_path.is_empty());
        // Navigating away from the refused symlink clears the stale modal_error
        app.handle_key_event(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
        assert!(app.modal_error.is_none());
    }
    app.modal = ModalState::None;
    app.modal_error = None;

    // 2. Bracketed paste MUST strip BiDi override & zero-width spoofing characters
    app.switch_tab(ActiveTab::Encrypt);
    app.enc_focus = 0;
    app.handle_paste_event("doc_\u{202e}txt\u{200b}\u{feff}.pdf");
    assert_eq!(app.enc_input_path, "doc_txt.pdf");

    // 3. Encrypt preflight MUST block self-overwriting own ed25519 signing key or recipient x25519 pubkey under --force
    let plain = dir.join("plain.txt");
    std::fs::write(&plain, b"self overwrite test").unwrap();
    app.enc_input_path = plain.to_string_lossy().to_string();
    app.enc_force = true;
    app.enc_sign_file = true;
    assert!(app.select_key_for_encryption(&keys.fingerprint));

    app.enc_output_path = keys.enc_path.to_string_lossy().to_string();
    app.trigger_encrypt_action();
    assert_eq!(app.modal, ModalState::None, "must refuse overwriting signing key before prompt");
    assert_eq!(app.status_kind, StatusKind::Error);
    assert!(app.status_msg.contains("same file inode"));

    app.enc_output_path = keys.x25519_pub_path.to_string_lossy().to_string();
    app.trigger_encrypt_action();
    assert_eq!(
        app.modal,
        ModalState::None,
        "must refuse overwriting recipient pubkey before prompt"
    );
    assert_eq!(app.status_kind, StatusKind::Error);
    assert!(app.status_msg.contains("same file inode"));

    // 4. Decrypt Expected Signer selector MUST verify public_<FP>.asc existence & integrity (cannot bypass via bare hex)
    let pubenc = yacrypt_core::file_ops::encrypt_file_with_key(
        &plain,
        &keys.x25519_pub_path,
        None,
        Some(&keys.signing_key),
        false,
    )
    .unwrap();
    app.switch_tab(ActiveTab::Decrypt);
    app.dec_input_path = pubenc.to_string_lossy().to_string();
    app.dec_output_path = dir.join("restored.txt").to_string_lossy().to_string();
    app.dec_signer_choice = 1; // points to keys in verifiable_signer_keys()
    assert_eq!(app.effective_expected_signer_fp().as_deref(), Some(keys.fingerprint.as_str()));

    // Tamper public_<FP>.asc after keyring scan -> both effective_expected_signer_fp and trigger_decrypt_action MUST fail!
    let saved_pub = std::fs::read(&keys.pub_path).unwrap();
    std::fs::write(&keys.pub_path, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
    assert!(
        app.effective_expected_signer_fp().is_none(),
        "tampered public_<FP>.asc must not return expected fingerprint"
    );
    app.trigger_decrypt_action();
    assert_eq!(
        app.modal,
        ModalState::None,
        "trigger_decrypt_action must reject tampered public_<FP>.asc before PasswordPrompt"
    );
    assert_eq!(app.status_kind, StatusKind::Error);

    // Delete public_<FP>.asc after keyring scan -> trigger_decrypt_action MUST also fail closed!
    std::fs::remove_file(&keys.pub_path).unwrap();
    app.trigger_decrypt_action();
    assert_eq!(
        app.modal,
        ModalState::None,
        "trigger_decrypt_action must reject deleted public_<FP>.asc before PasswordPrompt"
    );
    assert_eq!(app.status_kind, StatusKind::Error);

    // Restore public_<FP>.asc -> now self-overwrite check against public_<FP>.asc blocks before PasswordPrompt
    std::fs::write(&keys.pub_path, &saved_pub).unwrap();
    app.dec_force = true;
    app.dec_output_path = keys.pub_path.to_string_lossy().to_string();
    app.trigger_decrypt_action();
    assert_eq!(app.modal, ModalState::None);
    assert!(app.status_msg.contains("same file inode"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn batch2_tui_key_type_preflight_modal_focus_duplicate_label_and_signer_clear() {
    let dir = std::env::temp_dir().join(format!("yacrypt_tui_batch2_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ks_dir = dir.join("keystore");
    let pw = "batch2-tui-pass-1234";
    let keys =
        yacrypt_core::keystore::generate_and_store_keys_with_label(&ks_dir, Some(pw), Some("own"))
            .unwrap();

    let mut app = TuiApp::new(ks_dir.clone());

    // 1. NewKeypair preflights duplicate label BEFORE closing modal (focus stays on field 3)
    app.handle_key_event(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE));
    app.label_input_buf = "OWN".into(); // case-insensitive duplicate of "own"
    app.modal = ModalState::NewKeypair { for_encrypt: false, auto_generate: true, focus_field: 4 };
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(
        matches!(app.modal, ModalState::NewKeypair { focus_field: 3, .. }),
        "duplicate label must keep NewKeypair modal open at field 3, got {:?}",
        app.modal
    );
    assert!(app.modal_error.as_deref().is_some_and(|e| e.contains("already assigned")));
    assert_eq!(app.label_input_buf, "OWN");
    app.modal = ModalState::None;

    // 2. ExportKeyBundle output path conflict (AlreadyExists) focuses field 0 (Output Path), not password field 1
    let existing_out = dir.join("already_exists.asc");
    std::fs::write(&existing_out, b"do not clobber").unwrap();
    app.switch_tab(ActiveTab::Keyring);
    app.handle_key_event(KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE));
    assert!(matches!(app.modal, ModalState::ExportKeyBundle { .. }));
    app.modal = ModalState::ExportKeyBundle {
        fingerprint: keys.fingerprint.clone(),
        display_name: "own".into(),
        output_path: existing_out.to_string_lossy().to_string(),
        force: false,
        focus_field: 3,
    };
    app.password_buf = Zeroizing::new(pw.into());
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(
        matches!(app.modal, ModalState::ExportKeyBundle { focus_field: 0, .. }),
        "output conflict on ExportKeyBundle must focus field 0, got {:?}",
        app.modal
    );

    // Export a real bundle to test ImportKeyBundle error focus routing
    let valid_bundle = dir.join("own_bundle.asc");
    yacrypt_core::keystore::export_public_key_bundle(
        &ks_dir,
        &keys.fingerprint,
        pw,
        Some(&valid_bundle),
        false,
    )
    .unwrap();

    // 3. ImportKeyBundle routes label error -> field 1, AlreadyExists -> field 2, bad file -> field 0
    let bob_ks = dir.join("bob_ks");
    let mut bob = TuiApp::new(bob_ks.clone());
    bob.modal = ModalState::ImportKeyBundle {
        bundle_path: valid_bundle.to_string_lossy().to_string(),
        label: "bad/label".into(),
        force: false,
        focus_field: 3,
    };
    bob.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(
        matches!(bob.modal, ModalState::ImportKeyBundle { focus_field: 1, .. }),
        "invalid label must focus field 1, got {:?}",
        bob.modal
    );

    // First import succeeds; re-importing without force hits AlreadyExists -> focus field 2 (Overwrite)
    bob.modal = ModalState::ImportKeyBundle {
        bundle_path: valid_bundle.to_string_lossy().to_string(),
        label: "alice".into(),
        force: false,
        focus_field: 3,
    };
    bob.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(bob.modal, ModalState::None);

    bob.modal = ModalState::ImportKeyBundle {
        bundle_path: valid_bundle.to_string_lossy().to_string(),
        label: String::new(),
        force: false,
        focus_field: 3,
    };
    bob.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(
        matches!(bob.modal, ModalState::ImportKeyBundle { focus_field: 2, .. }),
        "AlreadyExists on ImportKeyBundle must focus field 2 (Overwrite), got {:?}",
        bob.modal
    );

    // 4. Clearing dec_signer_arg in Decrypt edit mode resets dec_signer_choice to 0 instead of falling back
    app.modal = ModalState::None;
    app.switch_tab(ActiveTab::Decrypt);
    app.dec_focus = 3;
    app.dec_signer_choice = 1;
    app.dec_editing = true;
    app.handle_key_event(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    assert_eq!(app.dec_signer_choice, 0);
    assert!(app.dec_signer_arg.is_empty());

    // 5. Key backup type preflight blocks swapped/corrupted private keys BEFORE opening password modals
    let saved_ed = std::fs::read(&keys.enc_path).unwrap();
    let saved_x = std::fs::read(&keys.x25519_enc_path).unwrap();
    let plain = dir.join("doc.txt");
    std::fs::write(&plain, b"preflight key type").unwrap();
    let pubenc = yacrypt_core::file_ops::encrypt_file_with_key(
        &plain,
        &keys.x25519_pub_path,
        None,
        Some(&keys.signing_key),
        false,
    )
    .unwrap();

    // Swap ed25519 and x25519 backups on disk
    std::fs::write(&keys.enc_path, &saved_x).unwrap();
    std::fs::write(&keys.x25519_enc_path, &saved_ed).unwrap();

    // Keyring 'p' and 'e' must refuse before opening modal
    app.modal = ModalState::None;
    app.switch_tab(ActiveTab::Keyring);
    app.handle_key_event(KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::None);
    assert_eq!(app.status_kind, StatusKind::Error);

    app.handle_key_event(KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::None);
    assert_eq!(app.status_kind, StatusKind::Error);

    // Encrypt with signing must refuse before opening PasswordPrompt
    app.switch_tab(ActiveTab::Encrypt);
    app.enc_input_path = plain.to_string_lossy().to_string();
    app.enc_output_path = dir.join("out_swapped.pubenc").to_string_lossy().to_string();
    app.enc_sign_file = true;
    app.trigger_encrypt_action();
    assert_eq!(app.modal, ModalState::None);
    assert_eq!(app.status_kind, StatusKind::Error);

    // Decrypt must refuse before opening PasswordPrompt
    app.switch_tab(ActiveTab::Decrypt);
    app.dec_input_path = pubenc.to_string_lossy().to_string();
    app.dec_output_path = dir.join("dec_swapped.txt").to_string_lossy().to_string();
    app.trigger_decrypt_action();
    assert_eq!(app.modal, ModalState::None);
    assert_eq!(app.status_kind, StatusKind::Error);

    // 6. execute_sign_and_encrypt closes PasswordPrompt on structural/key error (not password mismatch)
    app.switch_tab(ActiveTab::Encrypt);
    app.modal = ModalState::PasswordPrompt {
        title: "Unlock".into(),
        action: PasswordAction::SignAndEncrypt,
    };
    app.password_buf = Zeroizing::new(pw.into());
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(
        app.modal,
        ModalState::None,
        "structural key-type error in execute_sign_and_encrypt must close PasswordPrompt instead of retrying password"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn file_browser_navigation_moves_entries_without_cloning_and_keeps_modal_on_noop_key() {
    let dir = std::env::temp_dir().join(format!("yacrypt_tui_browser_move_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.txt"), b"a").unwrap();
    std::fs::write(dir.join("b.txt"), b"b").unwrap();

    let mut app = TuiApp::new(dir.join("ks"));
    app.open_file_browser_in_dir(FileBrowserTarget::EncryptInput, dir.clone(), false);

    let initial_ptr = match &app.modal {
        ModalState::FileBrowser { entries, .. } => entries.as_ptr(),
        other => panic!("expected FileBrowser modal, got {:?}", other),
    };

    // Moving down and pressing an unrecognized key must preserve the exact same Vec backing pointer (O(1) move, zero clone)
    app.handle_key_event(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    app.handle_key_event(KeyEvent::new(KeyCode::Char('z'), KeyModifiers::NONE));

    match &app.modal {
        ModalState::FileBrowser { entries, selected_idx, .. } => {
            assert_eq!(*selected_idx, 1);
            assert_eq!(
                entries.as_ptr(),
                initial_ptr,
                "FileBrowser navigation must move entries in O(1) without deep-cloning Vec"
            );
        }
        other => panic!("FileBrowser modal unexpectedly disappeared: {:?}", other),
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tui_symmetric_decrypt_closes_modal_on_disappeared_file_instead_of_retrying_password() {
    let dir = std::env::temp_dir().join(format!("yacrypt_tui_notfound_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let plain = dir.join("secret.txt");
    let enc = dir.join("secret.enc");
    std::fs::write(&plain, b"ephemeral symmetric secret").unwrap();
    encrypt_file_symmetric(&plain, "sym-pass-123456", Some(&enc), false).unwrap();

    let mut app = TuiApp::new(dir.join("ks"));
    app.switch_tab(ActiveTab::Decrypt);
    app.dec_input_path = enc.to_string_lossy().to_string();
    app.dec_output_path = dir.join("restored.txt").to_string_lossy().to_string();
    app.update_decrypt_inspection();
    app.trigger_decrypt_action();
    assert!(matches!(
        app.modal,
        ModalState::PasswordPrompt { action: PasswordAction::DecryptSymmetricFile, .. }
    ));

    // Remove the .enc file after the password prompt opened: submitting a password must NOT loop as "wrong password"
    std::fs::remove_file(&enc).unwrap();
    app.password_buf = Zeroizing::new("sym-pass-123456".into());
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(
        app.modal,
        ModalState::None,
        "NotFound during symmetric decrypt must close PasswordPrompt rather than trapping in password retry"
    );
    assert_eq!(app.status_kind, StatusKind::Error);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tui_inline_bech32m_external_recipient_and_signer_verification() {
    let dir = std::env::temp_dir().join(format!("yacrypt_tui_bech32m_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let alice_ks = dir.join("alice_ks");
    let bob_ks = dir.join("bob_ks");
    std::fs::create_dir_all(&dir).unwrap();

    let pw = "tui-bech32m-pass-1234";
    let alice = generate_and_store_keys_in_dir(&alice_ks, Some(pw)).unwrap();
    let bob = generate_and_store_keys_in_dir(&bob_ks, Some(pw)).unwrap();
    let bob_x_bech = std::fs::read_to_string(&bob.x25519_pub_path).unwrap();
    let alice_ed_bech = std::fs::read_to_string(&alice.pub_path).unwrap();

    let plain = dir.join("note.txt");
    let out_pubenc = dir.join("tui_inline.pubenc");
    std::fs::write(&plain, b"tui inline bech32m secret").unwrap();

    // 1. Alice pastes wrong HRP (ycedpub1...) into external recipient -> rejected before password prompt
    let mut alice_app = TuiApp::new(alice_ks);
    alice_app.switch_tab(ActiveTab::Encrypt);
    alice_app.enc_input_path = plain.to_string_lossy().to_string();
    alice_app.enc_output_path = out_pubenc.to_string_lossy().to_string();
    alice_app.enc_key_choice = alice_app.external_recipient_choice_idx();
    alice_app.enc_external_pub_path = alice_ed_bech.clone();
    alice_app.enc_sign_file = true;
    alice_app.trigger_encrypt_action();
    assert_eq!(alice_app.modal, ModalState::None);
    assert_eq!(alice_app.status_kind, StatusKind::Error);

    // 2. Alice pastes Bob's inline ycxpub1... and signs with own Ed25519 key
    alice_app.enc_external_pub_path = bob_x_bech.clone();
    alice_app.trigger_encrypt_action();
    assert!(matches!(
        alice_app.modal,
        ModalState::PasswordPrompt { action: PasswordAction::SignAndEncrypt, .. }
    ));
    alice_app.password_buf = Zeroizing::new(pw.into());
    alice_app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(out_pubenc.exists(), "inline ycxpub1 encrypt must produce output file");

    // 3. Bob rejects inline ycxpub1... in Expected Signer before password prompt, then verifies with inline ycedpub1...
    let mut bob_app = TuiApp::new(bob_ks);
    bob_app.switch_tab(ActiveTab::Decrypt);
    bob_app.dec_input_path = out_pubenc.to_string_lossy().to_string();
    let restored = dir.join("tui_restored.txt");
    bob_app.dec_output_path = restored.to_string_lossy().to_string();
    bob_app.dec_signer_arg = bob_x_bech;
    bob_app.trigger_decrypt_action();
    assert_eq!(bob_app.modal, ModalState::None);
    assert_eq!(bob_app.status_kind, StatusKind::Error);

    bob_app.dec_signer_arg = alice_ed_bech;
    bob_app.trigger_decrypt_action();
    assert!(matches!(
        bob_app.modal,
        ModalState::PasswordPrompt { action: PasswordAction::DecryptFile, .. }
    ));
    bob_app.password_buf = Zeroizing::new(pw.into());
    bob_app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(std::fs::read(&restored).unwrap(), b"tui inline bech32m secret");
    assert_eq!(bob_app.dec_last_verified_fp.as_deref(), Some(alice.fingerprint.as_str()));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::cognitive_complexity)] // 多步骤 P0 TUI 回归复用单套 Argon2id 密钥夹具以控制测试耗时
fn tui_p0_pubkey_copy_view_key_verify_and_symmetric_auto_password() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("yacrypt_tui_p0_ux_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let ks = dir.join("ks");
    let pw = "tui-p0-verify-pass-1234";
    let keys = generate_and_store_keys_in_dir(&ks, Some(pw)).unwrap();
    let expected_x = std::fs::read_to_string(&keys.x25519_pub_path).unwrap();
    let expected_ed = std::fs::read_to_string(&keys.pub_path).unwrap();

    let mut app = TuiApp::new(ks.clone());

    // 1. Keyring caches Bech32m pubkeys and 'y' opens PublicKeyCopyView
    let cached = app.keyring_bech32.get(&keys.fingerprint).expect("bech32 cached");
    assert_eq!(cached.0.as_deref(), Some(expected_x.trim()));
    assert_eq!(cached.1.as_deref(), Some(expected_ed.trim()));

    app.handle_key_event(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE));
    match &app.modal {
        ModalState::PublicKeyCopyView { x25519_bech32, ed25519_bech32, fingerprint, .. } => {
            assert_eq!(fingerprint, &keys.fingerprint);
            assert_eq!(x25519_bech32.as_deref(), Some(expected_x.trim()));
            assert_eq!(ed25519_bech32.as_deref(), Some(expected_ed.trim()));
        }
        other => panic!("expected PublicKeyCopyView, got {:?}", other),
    }
    app.handle_key_event(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::None);

    // 2. 'v' opens VerifyKeypair prompt; wrong password retries, right password shows KeyVerifyResult
    app.handle_key_event(KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE));
    assert!(matches!(
        app.modal,
        ModalState::PasswordPrompt { action: PasswordAction::VerifyKeypair, .. }
    ));

    app.password_buf = Zeroizing::new("wrong-verify-pw".into());
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(matches!(
        app.modal,
        ModalState::PasswordPrompt { action: PasswordAction::VerifyKeypair, .. }
    ));
    assert!(app.password_buf.is_empty());
    assert!(app.modal_error.is_some());

    app.password_buf = Zeroizing::new(pw.into());
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    match &app.modal {
        ModalState::KeyVerifyResult { report } => {
            assert_eq!(report.fingerprint, keys.fingerprint);
            assert!(report.keystore_dir_strict);
            assert!(report.ed25519_pub_verified);
            assert!(report.x25519_pub_verified);
            assert!(report.permission_warnings.is_empty());
        }
        other => panic!("expected KeyVerifyResult, got {:?}", other),
    }
    assert_eq!(app.status_kind, StatusKind::Success);
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::None);

    // Permissive 0644 private key surfaces Warning status & permission_warnings in KeyVerifyResult
    std::fs::set_permissions(&keys.x25519_enc_path, std::fs::Permissions::from_mode(0o644))
        .unwrap();
    app.handle_key_event(KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE));
    app.password_buf = Zeroizing::new(pw.into());
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    match &app.modal {
        ModalState::KeyVerifyResult { report } => {
            assert_eq!(report.permission_warnings.len(), 1);
            assert_eq!(report.permission_warnings[0].actual_mode, 0o644);
        }
        other => panic!("expected KeyVerifyResult with warning, got {:?}", other),
    }
    assert_eq!(app.status_kind, StatusKind::Warning);
    app.handle_key_event(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    std::fs::set_permissions(&keys.x25519_enc_path, std::fs::Permissions::from_mode(0o600))
        .unwrap();

    // 3. SymmetricPassword auto-generate (Ctrl+G) chains GeneratedPasswordDisplay -> OperationSummary(EncryptSymmetric)
    let src = dir.join("sym_auto_src.txt");
    let enc_out = dir.join("sym_auto_out.enc");
    let dec_out = dir.join("sym_auto_dec.txt");
    std::fs::write(&src, b"auto-generated symmetric password payload").unwrap();

    app.switch_tab(ActiveTab::Encrypt);
    app.enc_input_path = src.to_string_lossy().to_string();
    app.enc_output_path = enc_out.to_string_lossy().to_string();
    app.enc_key_choice = 1; // Symmetric SGPGv3
    app.trigger_encrypt_action();
    assert_eq!(app.modal, ModalState::SymmetricPassword { focus_field: 0 });

    app.handle_key_event(KeyEvent::new(KeyCode::Char('g'), KeyModifiers::CONTROL));
    assert!(matches!(
        app.modal,
        ModalState::GeneratedPasswordDisplay { ref fingerprint, confirmed_saved: false, .. }
            if fingerprint.is_empty()
    ));
    let generated_pw = app.one_time_backup_pass.as_ref().expect("auto password stored").clone();
    assert_eq!(generated_pw.len(), 64);

    // Confirmation lock prevents closing before Space
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(app.one_time_backup_pass.is_some());

    app.handle_key_event(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(app.one_time_backup_pass.is_none());
    assert!(matches!(
        app.modal,
        ModalState::OperationSummary { kind: SummaryKind::EncryptSymmetric, .. }
    ));

    // Decrypt using the captured auto-generated password -> exact roundtrip!
    yacrypt_core::file_ops::decrypt_file_symmetric(&enc_out, &generated_pw, Some(&dec_out), false)
        .unwrap();
    assert_eq!(std::fs::read(&dec_out).unwrap(), b"auto-generated symmetric password payload");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tui_p0_async_background_worker_completes_and_esc_cancels_safely() {
    let dir = std::env::temp_dir().join(format!("yacrypt_tui_p0_async_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let ks = dir.join("ks");
    let pw = "tui-p0-async-pass-1234";
    let keys = generate_and_store_keys_in_dir(&ks, Some(pw)).unwrap();

    // 1. Background encrypt + decrypt roundtrip with polling
    let src = dir.join("payload_512k.bin");
    let payload: Vec<u8> = (0..(512 * 1024)).map(|i| ((i * 13) % 251) as u8).collect();
    std::fs::write(&src, &payload).unwrap();
    let enc_out = dir.join("async_out.pubenc");
    let dec_out = dir.join("async_dec.bin");

    let mut app = TuiApp::new(ks.clone());
    app.enable_background_worker();
    app.switch_tab(ActiveTab::Encrypt);
    app.enc_input_path = src.to_string_lossy().to_string();
    app.enc_output_path = enc_out.to_string_lossy().to_string();
    app.enc_key_choice = 2; // existing keypair
    app.enc_sign_file = false;
    app.trigger_encrypt_action();
    assert!(app.has_active_job(), "async worker should be running");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while app.has_active_job() {
        assert!(std::time::Instant::now() < deadline, "background encrypt timed out");
        app.poll_background_job();
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(matches!(
        app.modal,
        ModalState::OperationSummary { kind: SummaryKind::EncryptExistingUnsigned, .. }
    ));
    app.modal = ModalState::None;

    // Background decrypt
    app.switch_tab(ActiveTab::Decrypt);
    app.dec_input_path = enc_out.to_string_lossy().to_string();
    app.dec_output_path = dec_out.to_string_lossy().to_string();
    app.dec_require_sig = false;
    app.update_decrypt_inspection();
    app.trigger_decrypt_action();
    app.password_buf = Zeroizing::new(pw.into());
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(app.has_active_job());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while app.has_active_job() {
        assert!(std::time::Instant::now() < deadline, "background decrypt timed out");
        app.poll_background_job();
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(matches!(
        app.modal,
        ModalState::OperationSummary { kind: SummaryKind::DecryptPubenc, .. }
    ));
    assert_eq!(std::fs::read(&dec_out).unwrap(), payload);
    app.modal = ModalState::None;

    // 2. Pressing Esc during background symmetric encrypt (Argon2id + 4 MiB stream) cancels safely & preserves --force target
    let big_src = dir.join("big_cancel.bin");
    let f = std::fs::File::create(&big_src).unwrap();
    f.set_len(4 * 1024 * 1024).unwrap();
    drop(f);
    let precious = dir.join("precious_async.enc");
    std::fs::write(&precious, b"PRESERVE_ON_TUI_ESC").unwrap();

    app.switch_tab(ActiveTab::Encrypt);
    app.enc_input_path = big_src.to_string_lossy().to_string();
    app.enc_output_path = precious.to_string_lossy().to_string();
    app.enc_key_choice = 1; // Symmetric SGPGv3 (starts with Argon2id -> plenty of time to press Esc)
    app.enc_force = true;
    app.trigger_encrypt_action();
    app.handle_key_event(KeyEvent::new(KeyCode::Char('g'), KeyModifiers::CONTROL));
    assert!(app.has_active_job());

    // Press Esc immediately -> sets cooperative cancel flag!
    app.handle_key_event(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(app.active_job_view().is_some_and(|v| v.cancel_requested));

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while app.has_active_job() {
        assert!(std::time::Instant::now() < deadline, "background cancel timed out");
        app.poll_background_job();
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(app.status_kind, StatusKind::Warning);
    assert_eq!(app.modal, ModalState::None);
    assert_eq!(
        std::fs::read(&precious).unwrap(),
        b"PRESERVE_ON_TUI_ESC",
        "Esc cancel must preserve existing --force target"
    );
    assert!(
        std::fs::read_dir(&dir).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".yacrypt_")),
        "Esc cancel must leave zero temp files"
    );
    let _ = keys;

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tui_p0_async_cancel_generate_keypair_and_change_password_leaves_zero_orphans() {
    use yacrypt_core::keystore::{scan_keystore, PreparedKeyVerify};

    let dir =
        std::env::temp_dir().join(format!("yacrypt_tui_p0_gen_cancel_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ks = dir.join("ks");

    // 1. Ctrl+C mid-GenerateKeypair (auto-generated password) must cancel BEFORE writing any unrecoverable keypair!
    let mut app = TuiApp::new(ks.clone());
    app.enable_background_worker();
    app.handle_key_event(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE));
    app.handle_key_event(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE)); // 0 -> 3
    app.handle_key_event(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE)); // 3 -> 4
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(app.has_active_job(), "GenerateKeypair background worker must start");

    app.handle_key_event(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while app.has_active_job() {
        assert!(std::time::Instant::now() < deadline, "GenerateKeypair cancel timed out");
        app.poll_background_job();
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(app.should_quit, "Ctrl+C during active job must quit once worker cancels");
    assert!(
        !ks.exists() || scan_keystore(&ks).unwrap().is_empty(),
        "Ctrl+C mid-GenerateKeypair must NOT leave an unrecoverable orphan keypair on disk"
    );

    // 2. Esc mid-ChangeKeyPassword must cancel cleanly and leave original backup password intact
    let old_pw = "old-tui-cancel-pw-1234";
    let new_pw = "new-tui-cancel-pw-5678";
    let keys = generate_and_store_keys_in_dir(&ks, Some(old_pw)).unwrap();
    let mut app2 = TuiApp::new(ks.clone());
    app2.enable_background_worker();
    app2.handle_key_event(KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE));
    assert!(matches!(app2.modal, ModalState::ChangeKeyPassword { .. }));
    app2.old_password_buf = Zeroizing::new(old_pw.into());
    app2.password_buf = Zeroizing::new(new_pw.into());
    app2.confirm_buf = Zeroizing::new(new_pw.into());
    app2.handle_key_event(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE)); // 0 -> 1
    app2.handle_key_event(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE)); // 1 -> 2
    app2.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(app2.has_active_job(), "ChangeKeyPassword background worker must start");

    app2.handle_key_event(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    let deadline2 = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while app2.has_active_job() {
        assert!(std::time::Instant::now() < deadline2, "ChangeKeyPassword cancel timed out");
        app2.poll_background_job();
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(app2.status_kind, StatusKind::Warning);
    assert_eq!(app2.modal, ModalState::None);
    assert!(
        PreparedKeyVerify::prepare(&ks, &keys.fingerprint).unwrap().execute(old_pw).is_ok(),
        "cancelled password rotation must keep old password valid"
    );

    // 3. Symmetric GeneratedPasswordDisplay lock warning & close status use encryption password copy
    app2.one_time_backup_pass = Some(Zeroizing::new("Z".repeat(64)));
    app2.modal = ModalState::GeneratedPasswordDisplay {
        fingerprint: String::new(),
        confirmed_saved: false,
        plain_copy_mode: false,
    };
    app2.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(
        app2.modal_error.as_deref().is_some_and(|e| e.contains("encryption password")),
        "lock warning should say encryption password: {:?}",
        app2.modal_error
    );
    app2.handle_key_event(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
    app2.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(
        app2.status_msg.contains("encryption password"),
        "close status should say encryption password: {}",
        app2.status_msg
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tui_ctrl_c_race_after_commit_preserves_one_time_password_modal() {
    use super::worker::{worker_test_progress, BackgroundJobOutcome};
    use std::sync::{atomic::AtomicBool, mpsc, Arc};
    use std::time::Instant;
    use yacrypt_core::{
        keystore::GeneratedKeys,
        progress::{ProgressStage, ProgressUpdate},
        workflow::NewKeyEncryptOutcome,
        SigningKey,
    };

    let dir = std::env::temp_dir().join(format!("yacrypt_tui_ctrlc_race_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ks = dir.join("ks");
    let fake_fp = "A".repeat(64);
    let make_keys = |pw: &str| GeneratedKeys {
        fingerprint: fake_fp.clone(),
        signing_key: SigningKey::from_bytes(&[7u8; 32]),
        x25519_pub_path: ks.join("x25519_public.asc"),
        x25519_enc_path: ks.join("x25519_private.asc.enc"),
        enc_path: ks.join("private.asc.enc"),
        pub_path: ks.join("public.asc"),
        instr_path: ks.join("recovery.txt"),
        auto_generated_password: Some(Zeroizing::new(pw.to_string())),
    };

    // Cover all 3 auto-generated password job types racing with Ctrl+C right after disk commit:
    // 1. GenerateKeypair
    // 2. EncryptNewKeypair
    // 3. EncryptSymmetric (auto-password)
    let cases: Vec<(BackgroundJobKind, &str, BackgroundJobOutcome)> = vec![
        (
            BackgroundJobKind::GenerateKeypair,
            "GenKeyAutoPass-0123456789abcdef-0123456789abcdef-0123456789abcde",
            BackgroundJobOutcome::GenerateKeypair {
                result: Ok(make_keys(
                    "GenKeyAutoPass-0123456789abcdef-0123456789abcdef-0123456789abcde",
                )),
            },
        ),
        (
            BackgroundJobKind::EncryptNewKeypair,
            "NewEncAutoPass-0123456789abcdef-0123456789abcdef-0123456789abcde",
            BackgroundJobOutcome::EncryptNewKeypair {
                result: Ok(NewKeyEncryptOutcome {
                    keys: make_keys(
                        "NewEncAutoPass-0123456789abcdef-0123456789abcdef-0123456789abcde",
                    ),
                    encrypted_file: dir.join("out.pubenc"),
                    instructions_file: dir.join("out.pubenc.decrypt.txt"),
                    instructions_written: false,
                    instructions_skipped: true,
                    instructions_error: None,
                }),
                archive_summary: None,
            },
        ),
        (
            BackgroundJobKind::EncryptSymmetric,
            "SymEncAutoPass-0123456789abcdef-0123456789abcdef-0123456789abcde",
            BackgroundJobOutcome::EncryptSymmetric {
                result: Ok(dir.join("out.enc")),
                auto_password: Some(Zeroizing::new(
                    "SymEncAutoPass-0123456789abcdef-0123456789abcdef-0123456789abcde".into(),
                )),
                archive_summary: None,
            },
        ),
    ];

    for (kind, expected_pw, outcome) in cases {
        let mut app = TuiApp::new(ks.clone());
        let (tx, rx) = mpsc::channel();
        let progress = Arc::new(worker_test_progress(ProgressUpdate {
            stage: ProgressStage::Committing,
            processed_bytes: 0,
            total_bytes: 0,
        }));
        app.install_test_active_job(
            kind,
            "Committing...",
            Instant::now(),
            Arc::new(AtomicBool::new(false)),
            progress,
            rx,
        );
        // Simulate worker having already committed to disk right as Ctrl+C arrives
        tx.send(outcome).unwrap();
        app.handle_key_event(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(app.quit_after_job, "{kind:?}: Ctrl+C during active job must arm quit_after_job");
        assert!(!app.should_quit, "{kind:?}: must wait for worker outcome before quitting");

        assert!(app.poll_background_job(), "{kind:?}: poll must process completed outcome");
        assert!(!app.has_active_job());
        assert!(
            !app.should_quit,
            "{kind:?}: must NOT auto-quit and strand unrecoverable disk artifact when one-time password was generated"
        );
        assert!(
            !app.quit_after_job,
            "{kind:?}: quit_after_job must reset to false once deferred for password display"
        );
        assert!(
            matches!(app.modal, ModalState::GeneratedPasswordDisplay { .. }),
            "{kind:?}: GeneratedPasswordDisplay modal must stay open, got {:?}",
            app.modal
        );
        assert_eq!(
            app.one_time_backup_pass.as_deref().map(String::as_str),
            Some(expected_pw),
            "{kind:?}: one-time password buffer must NOT be wiped before user sees it"
        );
        assert_eq!(app.status_kind, StatusKind::Warning);
        assert!(
            app.status_msg.contains("save password first")
                && app.status_msg.contains("Ctrl+C again to quit"),
            "{kind:?}: expected concise warning status guiding user to save password, got {:?}",
            app.status_msg
        );
        assert_eq!(
            app.modal_error.as_deref(),
            Some(app.status_msg.as_str()),
            "{kind:?}: modal_error must mirror the deferred Ctrl+C warning inside the modal & plain-copy view"
        );

        // Pressing Ctrl+C directly on the modal still force-quits and wipes the secret buffer
        app.handle_key_event(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(app.should_quit, "{kind:?}: explicit Ctrl+C on modal must still force-quit");
        assert!(
            app.one_time_backup_pass.is_none(),
            "{kind:?}: force-quit Ctrl+C must wipe one_time_backup_pass"
        );
    }

    // Sanity check: when a job finishes WITHOUT opening GeneratedPasswordDisplay (e.g., manual symmetric encrypt),
    // Ctrl+C still honors quit_after_job and exits cleanly.
    let mut app = TuiApp::new(ks);
    let (tx, rx) = mpsc::channel();
    let progress = Arc::new(worker_test_progress(ProgressUpdate {
        stage: ProgressStage::Committing,
        processed_bytes: 0,
        total_bytes: 0,
    }));
    app.install_test_active_job(
        BackgroundJobKind::EncryptSymmetric,
        "Committing...",
        Instant::now(),
        Arc::new(AtomicBool::new(false)),
        progress,
        rx,
    );
    tx.send(BackgroundJobOutcome::EncryptSymmetric {
        result: Ok(dir.join("manual.enc")),
        auto_password: None,
        archive_summary: None,
    })
    .unwrap();
    app.handle_key_event(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
    assert!(app.poll_background_job());
    assert!(app.should_quit, "non-auto-password job should still quit on Ctrl+C");
    assert!(!app.quit_after_job);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tui_live_worker_ctrl_c_race_after_commit_preserves_usable_password() {
    let dir =
        std::env::temp_dir().join(format!("yacrypt_tui_live_ctrlc_race_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let live_ks = dir.join("live_race_ks");

    // Live spawned worker thread race: GenerateKeypair commits on worker thread, then Ctrl+C arrives
    // right before the UI event loop polls `poll_background_job` -> must preserve one-time password
    // that actually unlocks the newly committed keypair on disk!
    let mut live_app = TuiApp::new(live_ks.clone());
    live_app.enable_background_worker();
    live_app.handle_key_event(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE));
    live_app.handle_key_event(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
    live_app.handle_key_event(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
    live_app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(live_app.has_active_job());
    let commit_deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while yacrypt_core::keystore::scan_keystore(&live_ks)
        .map(|v| v.first().is_none_or(|k| k.x25519_enc_path.is_none() || k.instr_path.is_none()))
        .unwrap_or(true)
    {
        assert!(std::time::Instant::now() < commit_deadline, "live GenerateKeypair timed out");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    std::thread::sleep(std::time::Duration::from_millis(25));
    live_app.handle_key_event(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
    assert!(live_app.quit_after_job);
    let poll_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while live_app.has_active_job() {
        assert!(std::time::Instant::now() < poll_deadline, "live poll timed out");
        live_app.poll_background_job();
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(!live_app.should_quit, "live race must preserve GeneratedPasswordDisplay");
    assert!(!live_app.quit_after_job);
    assert!(matches!(live_app.modal, ModalState::GeneratedPasswordDisplay { .. }));
    assert!(live_app.modal_error.is_some());
    let saved_pw = live_app
        .one_time_backup_pass
        .as_deref()
        .expect("one-time backup password must remain intact after live race")
        .to_string();
    let fp_on_disk =
        yacrypt_core::keystore::scan_keystore(&live_ks).unwrap()[0].fingerprint.clone();
    assert!(
        yacrypt_core::keystore::PreparedKeyVerify::prepare(&live_ks, &fp_on_disk)
            .unwrap()
            .execute(&saved_pw)
            .is_ok(),
        "preserved one-time password must actually unlock the committed keypair"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn p1_text_box_cursor_editing_unicode_ctrl_w_delete_home_end_and_modals() {
    let dir = std::env::temp_dir().join(format!("yacrypt_p1_cursor_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ks = dir.join("ks");
    let _keys =
        yacrypt_core::keystore::generate_and_store_keys_in_dir(&ks, Some("cursor-test-pass-123"))
            .unwrap();

    let mut app = TuiApp::new(ks);
    app.switch_tab(ActiveTab::Encrypt);
    app.enc_focus = 0;
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(app.enc_editing);

    // Type Unicode path, move left/Home/End, insert mid-string, Delete, Ctrl+W, mid-string paste
    app.handle_paste_event("/tmp/文档/report.txt");
    // Move left 4 chars (before ".txt") and insert "_v2"
    for _ in 0..4 {
        app.handle_key_event(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
    }
    app.handle_paste_event("_v2");
    assert_eq!(app.enc_input_path, "/tmp/文档/report_v2.txt");

    // Delete removes '.' right under cursor, then re-insert '.'
    app.handle_key_event(KeyEvent::new(KeyCode::Delete, KeyModifiers::NONE));
    assert_eq!(app.enc_input_path, "/tmp/文档/report_v2txt");
    app.handle_key_event(KeyEvent::new(KeyCode::Char('.'), KeyModifiers::NONE));
    assert_eq!(app.enc_input_path, "/tmp/文档/report_v2.txt");

    // Home jumps to start, insert 'a', Backspace at start is no-op, Delete removes 'a'
    app.handle_key_event(KeyEvent::new(KeyCode::Home, KeyModifiers::NONE));
    app.handle_key_event(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
    app.handle_key_event(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE));
    assert_eq!(app.enc_input_path, "a/tmp/文档/report_v2.txt");
    app.handle_key_event(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
    app.handle_key_event(KeyEvent::new(KeyCode::Delete, KeyModifiers::NONE));
    assert_eq!(app.enc_input_path, "/tmp/文档/report_v2.txt");

    // End jumps to end, Ctrl+W deletes path segment by segment
    app.handle_key_event(KeyEvent::new(KeyCode::End, KeyModifiers::NONE));
    app.handle_key_event(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::CONTROL));
    assert_eq!(app.enc_input_path, "/tmp/文档/");
    app.handle_key_event(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::CONTROL));
    assert_eq!(app.enc_input_path, "/tmp/");
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(!app.enc_editing);

    // SetKeyLabel modal supports Home/Right/Delete/Ctrl+W
    app.switch_tab(ActiveTab::Keyring);
    app.handle_key_event(KeyEvent::new(KeyCode::Char('l'), KeyModifiers::NONE));
    app.handle_paste_event("prod key");
    app.handle_key_event(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::CONTROL));
    assert_eq!(app.label_input_buf, "prod ");
    app.handle_key_event(KeyEvent::new(KeyCode::Home, KeyModifiers::NONE));
    app.handle_key_event(KeyEvent::new(KeyCode::Delete, KeyModifiers::NONE));
    assert_eq!(app.label_input_buf, "rod ");
    app.handle_key_event(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn p1_file_browser_paging_and_home_jump() {
    let dir = std::env::temp_dir().join(format!("yacrypt_p1_browser_pg_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let sub = dir.join("vault_docs");
    std::fs::create_dir_all(&sub).unwrap();
    for idx in 0..20 {
        std::fs::write(sub.join(format!("file_{idx:02}.txt")), b"x").unwrap();
    }

    let mut app = TuiApp::new(dir.join("ks"));
    app.set_viewport_size(100, 24);
    app.switch_tab(ActiveTab::Decrypt);
    app.open_file_browser_in_dir(FileBrowserTarget::DecryptInput, sub.clone(), false);
    assert_eq!(app.last_browser_dir.as_deref(), Some(sub.canonicalize().unwrap().as_path()));

    app.handle_key_event(KeyEvent::new(KeyCode::End, KeyModifiers::NONE));
    let total_entries = match &app.modal {
        ModalState::FileBrowser { entries, selected_idx, .. } => {
            assert_eq!(*selected_idx, entries.len() - 1);
            entries.len()
        }
        other => panic!("expected FileBrowser, got {:?}", other),
    };
    assert!(total_entries >= 20);

    app.handle_key_event(KeyEvent::new(KeyCode::Home, KeyModifiers::NONE));
    assert!(matches!(app.modal, ModalState::FileBrowser { selected_idx: 0, .. }));
    app.handle_key_event(KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE));
    let after_pgdn = match &app.modal {
        ModalState::FileBrowser { selected_idx, .. } => *selected_idx,
        _ => unreachable!(),
    };
    assert!(after_pgdn >= 5, "PageDown should advance multiple rows, got {}", after_pgdn);
    app.handle_key_event(KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE));
    assert!(matches!(app.modal, ModalState::FileBrowser { selected_idx: 0, .. }));

    // On short 80x12 viewport, PgDn must step by <= 3 rows so unseen files are never skipped
    app.set_viewport_size(80, 12);
    app.open_file_browser_in_dir(FileBrowserTarget::DecryptInput, sub.clone(), false);
    app.handle_key_event(KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE));
    let short_pgdn = match &app.modal {
        ModalState::FileBrowser { selected_idx, .. } => *selected_idx,
        _ => unreachable!(),
    };
    assert!(
        (1..=3).contains(&short_pgdn),
        "80x12 PageDown must not skip unseen rows (got step {})",
        short_pgdn
    );

    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from).filter(|p| p.is_dir()) {
        app.handle_key_event(KeyEvent::new(KeyCode::Char('~'), KeyModifiers::NONE));
        match &app.modal {
            ModalState::FileBrowser { current_dir, .. } => {
                assert_eq!(current_dir, &home.canonicalize().unwrap_or(home));
            }
            other => panic!("expected FileBrowser at HOME, got {:?}", other),
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn p1_file_browser_live_filter_and_session_dir_memory() {
    let dir = std::env::temp_dir().join(format!("yacrypt_p1_browser_flt_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let sub = dir.join("vault_docs");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join("notes.txt"), b"x").unwrap();
    std::fs::write(sub.join("target_alpha.pubenc"), b"cipher").unwrap();
    std::fs::write(sub.join("target_beta.enc"), b"sym").unwrap();

    let mut app = TuiApp::new(dir.join("ks"));
    app.switch_tab(ActiveTab::Decrypt);
    app.open_file_browser_in_dir(FileBrowserTarget::DecryptInput, sub.clone(), false);

    // '/' live filtering -> Esc clears filter without closing modal -> filter & select file
    app.handle_key_event(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
    assert!(app.browser_filter_editing);
    app.handle_paste_event("target_");
    assert_eq!(app.browser_filter, "target_");
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(!app.browser_filter_editing);
    if let ModalState::FileBrowser { entries, .. } = &app.modal {
        assert_eq!(app.browser_visible_indices(entries).len(), 2);
    }
    app.handle_key_event(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(app.browser_filter.is_empty());
    assert!(matches!(app.modal, ModalState::FileBrowser { .. }));

    app.handle_key_event(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
    app.handle_paste_event("beta");
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::None);
    assert!(app.dec_input_path.ends_with("target_beta.enc"), "got: {}", app.dec_input_path);

    // Opening FileBrowser on an empty field remembers last_browser_dir from this session
    app.dec_output_path.clear();
    app.open_file_browser(FileBrowserTarget::DecryptOutput);
    match &app.modal {
        ModalState::FileBrowser { current_dir, .. } => {
            assert_eq!(current_dir, &sub.canonicalize().unwrap());
        }
        other => panic!("expected FileBrowser at remembered dir, got {:?}", other),
    }
    app.handle_key_event(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));

    // Ctrl+O from ImportKeyBundle / ExportKeyBundle honors the typed path's parent directory (not stale ModalState::None)
    let custom_dir = dir.join("custom_bundles");
    std::fs::create_dir_all(&custom_dir).unwrap();
    app.modal = ModalState::ImportKeyBundle {
        bundle_path: custom_dir.join("peer.asc").to_string_lossy().to_string(),
        label: String::new(),
        force: false,
        focus_field: 0,
    };
    app.handle_key_event(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL));
    match &app.modal {
        ModalState::FileBrowser {
            current_dir, target: FileBrowserTarget::KeyImportBundle, ..
        } => {
            assert_eq!(current_dir, &custom_dir.canonicalize().unwrap());
        }
        other => panic!("expected KeyImportBundle FileBrowser in custom_dir, got {:?}", other),
    }
    app.handle_key_event(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(matches!(app.modal, ModalState::ImportKeyBundle { .. }));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn p1_na_field_skipping_and_ctrl_r_password_reveal_reset() {
    let dir = std::env::temp_dir().join(format!("yacrypt_p1_na_skip_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ks = dir.join("ks");
    let _own_keys =
        yacrypt_core::keystore::generate_and_store_keys_in_dir(&ks, Some("own-skip-pass-1234"))
            .unwrap();
    let plain = dir.join("doc.txt");
    std::fs::write(&plain, b"%PDF-1.7\nhello").unwrap();
    let sym_enc =
        yacrypt_core::file_ops::encrypt_file_symmetric(&plain, "sym-skip-pass-1234", None, false)
            .unwrap();

    let mut app = TuiApp::new(ks);

    // 1. [2] Encrypt symmetric mode skips N/A fields 4/5/6 (indices 3, 4, 5)
    app.switch_tab(ActiveTab::Encrypt);
    app.enc_key_choice = 1;
    app.enc_focus = 2;
    app.handle_key_event(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    assert_eq!(app.enc_focus, 6, "Symmetric mode must skip indices 3,4,5");
    app.handle_key_event(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
    assert_eq!(app.enc_focus, 2);

    // 2. [3] Decrypt symmetric .enc skips N/A fields 3/4/5 (indices 2, 3, 4) when no explicit signer
    app.switch_tab(ActiveTab::Decrypt);
    app.dec_input_path = sym_enc.to_string_lossy().to_string();
    app.update_decrypt_inspection();
    assert!(app.is_decrypt_symmetric_file());
    app.dec_focus = 1;
    app.handle_key_event(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    assert_eq!(app.dec_focus, 5, "Symmetric .enc must skip indices 2,3,4");
    app.handle_key_event(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
    assert_eq!(app.dec_focus, 1);

    // Explicit signer on .enc keeps index 3 reachable so user can clear it
    app.dec_signer_choice = 1;
    app.dec_focus = 1;
    app.handle_key_event(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    assert_eq!(app.dec_focus, 3);
    app.dec_signer_choice = 0;

    // 3. Ctrl+R reveal toggles in SymmetricPassword / NewKeypair and resets on Esc / auto-gen toggle
    app.modal = ModalState::SymmetricPassword { focus_field: 0 };
    assert!(!app.modal_password_reveal);
    app.handle_key_event(KeyEvent::new(KeyCode::Char('r'), KeyModifiers::CONTROL));
    assert!(app.modal_password_reveal);
    app.handle_key_event(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(!app.modal_password_reveal);

    app.modal = ModalState::NewKeypair { for_encrypt: false, auto_generate: false, focus_field: 1 };
    app.handle_key_event(KeyEvent::new(KeyCode::Char('r'), KeyModifiers::CONTROL));
    assert!(app.modal_password_reveal);
    app.modal = ModalState::NewKeypair { for_encrypt: false, auto_generate: false, focus_field: 0 };
    app.handle_key_event(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
    assert!(!app.modal_password_reveal);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn p1_cross_tab_summary_prefill_keyring_shortcuts_and_detail_scroll() {
    let dir = std::env::temp_dir().join(format!("yacrypt_p1_xtab_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ks = dir.join("ks");
    let peer_ks = dir.join("peer_ks");
    let own_keys =
        yacrypt_core::keystore::generate_and_store_keys_in_dir(&ks, Some("own-flow-pass-1234"))
            .unwrap();
    let peer_keys = yacrypt_core::keystore::generate_and_store_keys_in_dir(
        &peer_ks,
        Some("peer-flow-pass-1234"),
    )
    .unwrap();
    let bundle = dir.join("peer.asc");
    yacrypt_core::keystore::export_public_key_bundle(
        &peer_ks,
        &peer_keys.fingerprint,
        "peer-flow-pass-1234",
        Some(&bundle),
        false,
    )
    .unwrap();
    yacrypt_core::keystore::import_public_key_bundle(&ks, &bundle, Some("peer"), false).unwrap();

    let plain = dir.join("doc.txt");
    std::fs::write(&plain, b"%PDF-1.7\nhello").unwrap();
    let sym_enc =
        yacrypt_core::file_ops::encrypt_file_symmetric(&plain, "sym-flow-pass-1234", None, false)
            .unwrap();

    let mut app = TuiApp::new(ks);

    // 1. OperationSummary [d] pre-fills encrypted output into [3] Decrypt without touching password or trust anchor
    app.dec_signer_choice = 1;
    app.dec_require_sig = true;
    app.modal = ModalState::OperationSummary {
        kind: SummaryKind::EncryptSymmetric,
        output_path: sym_enc.clone(),
        key_fingerprint: None,
        verified_signer_fp: None,
        companion_instr: CompanionInstrStatus::None,
    };
    app.handle_key_event(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::None);
    assert_eq!(app.active_tab, ActiveTab::Decrypt);
    assert_eq!(app.dec_input_path, sym_enc.to_string_lossy());
    assert!(app.password_buf.is_empty());
    assert_eq!(app.dec_signer_choice, 1);
    assert!(app.dec_require_sig);

    // 2. [1] Keyring 'd' assigns own decryption key (warns on peer key) & 's' pins Expected Signer
    app.switch_tab(ActiveTab::Keyring);
    let peer_idx = app.keyring.iter().position(|k| k.fingerprint == peer_keys.fingerprint).unwrap();
    let own_idx = app.keyring.iter().position(|k| k.fingerprint == own_keys.fingerprint).unwrap();

    app.selected_key_idx = peer_idx;
    app.handle_key_event(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));
    assert_eq!(app.active_tab, ActiveTab::Keyring);
    assert_eq!(app.status_kind, StatusKind::Warning);

    app.handle_key_event(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE));
    assert_eq!(app.active_tab, ActiveTab::Decrypt);
    assert_eq!(app.effective_expected_signer_fp().as_deref(), Some(peer_keys.fingerprint.as_str()));

    app.switch_tab(ActiveTab::Keyring);
    app.selected_key_idx = own_idx;
    app.handle_key_event(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));
    assert_eq!(app.active_tab, ActiveTab::Decrypt);
    assert_eq!(app.own_decrypt_keys()[app.dec_key_idx].fingerprint, own_keys.fingerprint);

    // 3. [1] Keyring right-pane scroll clamps to viewport and resets to 0 on key selection change
    app.switch_tab(ActiveTab::Keyring);
    app.set_viewport_size(60, 14);
    assert!(app.keyring_detail_max_scroll() > 0);
    app.handle_key_event(KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE));
    assert!(app.keyring_detail_scroll > 0);
    let move_key = if app.selected_key_idx == 0 { KeyCode::Down } else { KeyCode::Up };
    app.handle_key_event(KeyEvent::new(move_key, KeyModifiers::NONE));
    assert_eq!(app.keyring_detail_scroll, 0);

    let _ = std::fs::remove_dir_all(&dir);
}

fn p2_type_password_and_submit(app: &mut TuiApp, pw: &str) {
    for c in pw.chars() {
        app.handle_key_event(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
    }
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
}

fn p2_select_browser_entry_with_space(
    app: &mut TuiApp,
    target: FileBrowserTarget,
    dir: PathBuf,
    entry_name: &str,
) {
    app.open_file_browser_in_dir(target, dir, false);
    if let ModalState::FileBrowser { ref entries, ref mut selected_idx, .. } = app.modal {
        let pos = entries.iter().position(|e| e.name == entry_name).unwrap();
        *selected_idx = pos;
    }
    app.handle_key_event(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
}

fn p2_wait_for_worker_done(app: &mut TuiApp) {
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(20);
    while app.has_active_job() {
        assert!(Instant::now() < deadline, "async extract worker timed out");
        app.poll_background_job();
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn p2_verify_extract_phase(
    app: &mut TuiApp,
    dir: &Path,
    src_parent: &Path,
    pw: &str,
    expected_fp: &str,
) {
    app.handle_key_event(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));
    assert_eq!(app.active_tab, ActiveTab::Decrypt);
    assert!(!app.dec_extract_archive, "[d] must never auto-enable extract");

    app.dec_focus = 5;
    app.handle_key_event(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    assert_eq!(app.dec_focus, 7);
    app.handle_key_event(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
    assert!(app.dec_extract_archive);
    app.handle_key_event(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    assert_eq!(app.dec_focus, 6);

    #[cfg(unix)]
    {
        let sym_target = dir.join("sym_extract_target");
        std::os::unix::fs::symlink(src_parent, &sym_target).unwrap();
        p2_select_browser_entry_with_space(
            app,
            FileBrowserTarget::DecryptOutput,
            dir.to_path_buf(),
            "sym_extract_target",
        );
        assert!(matches!(app.modal, ModalState::FileBrowser { .. }));
        assert!(app.modal_error.as_deref().is_some_and(|m| m.contains("symlink")));
        app.modal = ModalState::None;
    }

    let extract_dir = dir.join("tui_extracted");
    app.dec_output_path = extract_dir.to_string_lossy().to_string();
    app.enable_background_worker();
    app.dec_focus = 6;
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(matches!(
        app.modal,
        ModalState::PasswordPrompt { action: PasswordAction::DecryptFile, .. }
    ));
    p2_type_password_and_submit(app, pw);
    assert!(app.has_active_job());
    assert_eq!(
        app.active_job_view().map(|v| v.kind),
        Some(BackgroundJobKind::DecryptPubencExtract)
    );
    p2_wait_for_worker_done(app);

    assert!(matches!(
        app.modal,
        ModalState::OperationSummary { kind: SummaryKind::DecryptPubenc, .. }
    ));
    let ext_arch = app.last_archive_summary.clone().expect("extract summary must be set");
    assert!(ext_arch.is_extract);
    assert_eq!(ext_arch.file_count, 3);
    assert_eq!(app.dec_last_verified_fp.as_deref(), Some(expected_fp));
    assert_eq!(
        std::fs::read(extract_dir.join("secret_project/doc.txt")).unwrap(),
        b"hello tui archive"
    );
    assert_eq!(std::fs::read(extract_dir.join("secret_project/.env")).unwrap(), b"KEY=VAL");
    assert!(!extract_dir.join("secret_project/ignored_link").exists());
}

#[test]
fn p2_tui_directory_browser_skip_special_encrypt_and_async_extract_workflow() {
    let dir = std::env::temp_dir().join(format!("yacrypt_p2_tui_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ks = dir.join("ks");
    let src_parent = dir.join("workspace");
    let src_dir = src_parent.join("secret_project");
    std::fs::create_dir_all(src_dir.join("nested")).unwrap();
    std::fs::write(src_dir.join("doc.txt"), b"hello tui archive").unwrap();
    std::fs::write(src_dir.join(".env"), b"KEY=VAL").unwrap();
    std::fs::write(src_dir.join("nested/data.bin"), vec![0x42u8; 80 * 1024]).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(src_dir.join("doc.txt"), src_dir.join("ignored_link")).unwrap();

    let pw = "Strong-Tui-P2-Pass-2026";
    let keys = yacrypt_core::keystore::generate_and_store_keys_in_dir(&ks, Some(pw)).unwrap();
    let mut app = TuiApp::new(ks.clone());

    assert!(!app.enc_skip_special);
    assert!(!app.dec_extract_archive);
    assert!(app.is_encrypt_field_na(8), "Skip special must be N/A when input is not a dir");

    app.switch_tab(ActiveTab::Encrypt);
    p2_select_browser_entry_with_space(
        &mut app,
        FileBrowserTarget::EncryptInput,
        src_parent.clone(),
        "secret_project",
    );
    assert_eq!(app.modal, ModalState::None);
    assert!(app.enc_input_path.ends_with("secret_project"), "path: {}", app.enc_input_path);
    assert!(!app.is_encrypt_field_na(8), "Skip special must be active for directory");

    app.enc_focus = 6;
    app.handle_key_event(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    assert_eq!(app.enc_focus, 8);
    app.handle_key_event(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    assert_eq!(app.enc_focus, 7);

    // Fail-Closed rejects symlink inside directory before password modal
    app.enc_sign_file = true;
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(app.modal, ModalState::None);
    assert_eq!(app.status_kind, StatusKind::Error);
    assert!(app.status_msg.contains("--skip-special"), "msg: {}", app.status_msg);

    // Toggle Skip Special (focus 8) and execute signed SCFv3 directory encryption
    app.enc_focus = 8;
    app.handle_key_event(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
    assert!(app.enc_skip_special);
    let out_pubenc = dir.join("tui_arch.pubenc");
    app.enc_output_path = out_pubenc.to_string_lossy().to_string();
    app.enc_focus = 7;
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(matches!(
        app.modal,
        ModalState::PasswordPrompt { action: PasswordAction::SignAndEncrypt, .. }
    ));
    p2_type_password_and_submit(&mut app, pw);
    assert!(out_pubenc.exists());
    assert!(matches!(
        app.modal,
        ModalState::OperationSummary { kind: SummaryKind::EncryptExistingSigned, .. }
    ));
    let enc_arch = app.last_archive_summary.clone().expect("archive summary must be populated");
    assert!(!enc_arch.is_extract);
    assert_eq!(enc_arch.file_count, 3);
    assert_eq!(enc_arch.hidden_file_count, 1);
    assert_eq!(enc_arch.skipped_special_count, 1);

    p2_verify_extract_phase(&mut app, &dir, &src_parent, pw, &keys.fingerprint);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn p2_tui_review_regressions_extract_browser_reset_and_preflight_cache() {
    let dir = std::env::temp_dir().join(format!("yacrypt_p2_tui_reg_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let src_dir = dir.join("proj");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::write(src_dir.join("a.txt"), b"alpha").unwrap();
    std::fs::write(src_dir.join("b.txt"), b"beta").unwrap();
    let reg_file = dir.join("not_a_dir.txt");
    std::fs::write(&reg_file, b"plain").unwrap();

    let mut app = TuiApp::new(dir.join("ks"));

    // 1. In DecryptOutput extract mode, pressing Enter on a regular file MUST be refused (requires dir via [Space])
    app.dec_extract_archive = true;
    app.open_file_browser_in_dir(FileBrowserTarget::DecryptOutput, dir.clone(), false);
    if let ModalState::FileBrowser { ref entries, ref mut selected_idx, .. } = app.modal {
        let pos = entries.iter().position(|e| e.name == "not_a_dir.txt").unwrap();
        *selected_idx = pos;
    }
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(matches!(app.modal, ModalState::FileBrowser { .. }));
    assert!(app.modal_error.as_deref().is_some_and(|m| m.contains("requires a directory")));

    // 2. Pressing [d] from Encrypt OperationSummary MUST reset a previously enabled `dec_extract_archive` to false
    app.modal = ModalState::OperationSummary {
        kind: SummaryKind::EncryptSymmetric,
        output_path: dir.join("single_file.enc"),
        key_fingerprint: None,
        verified_signer_fp: None,
        companion_instr: CompanionInstrStatus::None,
    };
    app.handle_key_event(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));
    assert_eq!(app.active_tab, ActiveTab::Decrypt);
    assert!(
        !app.dec_extract_archive,
        "[d] from Encrypt summary must reset stale dec_extract_archive to false"
    );

    // 3. Switching tab out of enc_editing refreshes enc_dir_preflight cache (cached O(1) read)
    app.switch_tab(ActiveTab::Encrypt);
    app.enc_editing = true;
    app.enc_focus = 0;
    app.enc_input_path = src_dir.to_string_lossy().to_string();
    app.switch_tab(ActiveTab::Decrypt);
    let cached = app.cached_encrypt_dir_preflight().expect("preflight cache must be populated");
    assert_eq!(cached.unwrap().file_count, 2);

    let _ = std::fs::remove_dir_all(&dir);
}
