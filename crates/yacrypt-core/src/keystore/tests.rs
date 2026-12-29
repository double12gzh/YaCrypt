use super::{
    bundle::{build_bundle_signing_payload, BUNDLE_FOOTER, BUNDLE_HEADER},
    *,
};
use crate::constants::{SALT_LEN, XNONCE_LEN};
use crate::crypto::{derive_key, encrypt_with_aad, pack_encrypted_blob};
use crate::utils::compute_fingerprint;
use base64::{engine::general_purpose, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use pkcs8::EncodePrivateKey;
use std::{fs, os::unix::fs::PermissionsExt};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

#[test]
fn generate_scan_and_decrypt_keystore_roundtrip() {
    let dir = std::env::temp_dir().join(format!("yacrypt_ks_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let ks_dir = dir.join("keystore");
    let pw = "test-keystore-pass-123";
    let gen = generate_and_store_keys_in_dir(&ks_dir, Some(pw)).unwrap();
    assert!(gen.auto_generated_password.is_none());
    assert_eq!(gen.fingerprint.len(), 64);

    let entries = scan_keystore(&ks_dir).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].fingerprint, gen.fingerprint);
    assert!(entries[0].label.is_none());
    assert!(entries[0].ed25519_pub_path.is_some());
    assert!(entries[0].ed25519_enc_path.is_some());
    assert!(entries[0].x25519_pub_path.is_some());
    assert!(entries[0].x25519_enc_path.is_some());
    assert!(entries[0].instr_path.is_some());

    let loaded_sk = load_signing_key_with_password(&gen.enc_path, pw).unwrap();
    assert_eq!(loaded_sk.verifying_key(), gen.signing_key.verifying_key());

    let der_out = dir.join("exported.der");
    let out_path = decrypt_backup_with_password(&gen.enc_path, pw, Some(&der_out), false).unwrap();
    assert_eq!(out_path, der_out);
    assert!(der_out.exists());

    // L-5: Rejects exporting X25519 backup as PKCS#8 DER
    assert!(decrypt_backup_with_password(&gen.x25519_enc_path, pw, None, true).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn labels_bundle_export_import_and_password_rotation_roundtrip() {
    let dir = std::env::temp_dir().join(format!("yacrypt_ks_bundle_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let alice_ks = dir.join("alice_ks");
    let bob_ks = dir.join("bob_ks");
    let old_pw = "alice-old-pass-123";
    let new_pw = "alice-new-pass-456";

    // 1. Generate with local 0600 label; ensure label is NOT leaked in key files
    let alice =
        generate_and_store_keys_with_label(&alice_ks, Some(old_pw), Some("alice-work")).unwrap();
    let labels_meta = fs::metadata(alice_ks.join("labels.tsv")).unwrap();
    assert_eq!(labels_meta.permissions().mode() & 0o777, 0o600);
    let raw_ed = fs::read(&alice.enc_path).unwrap();
    assert!(!String::from_utf8_lossy(&raw_ed).contains("alice-work"));

    // Lookup by label and by >=16 hex prefix; <16 hex rejected
    assert_eq!(find_keyring_entry(&alice_ks, "ALICE-WORK").unwrap().fingerprint, alice.fingerprint);
    assert_eq!(
        find_keyring_entry(&alice_ks, &alice.fingerprint[..16]).unwrap().fingerprint,
        alice.fingerprint
    );
    assert!(find_keyring_entry(&alice_ks, &alice.fingerprint[..12]).is_err());

    // 2. Rotate password: wrong old password fails without corrupting; right old password rotates both keys
    assert!(change_keypair_password(&alice_ks, "alice-work", "wrong-old-pass-12", new_pw).is_err());
    change_keypair_password(&alice_ks, "alice-work", old_pw, new_pw).unwrap();
    assert!(load_signing_key_with_password(&alice.enc_path, old_pw).is_err());
    assert!(load_signing_key_with_password(&alice.enc_path, new_pw).is_ok());

    // 3. Export signed public key bundle (verify label is NOT leaked in bundle)
    let bundle_path = dir.join("alice_bundle.asc");
    let (exported_fp, _) =
        export_public_key_bundle(&alice_ks, "alice-work", new_pw, Some(&bundle_path), false)
            .unwrap();
    assert_eq!(exported_fp, alice.fingerprint);
    let bundle_str = fs::read_to_string(&bundle_path).unwrap();
    assert!(!bundle_str.contains("alice-work"));

    // 4. Tampering X25519 public key in bundle MUST fail Ed25519 binding signature verification
    let fake_x = general_purpose::STANDARD
        .encode(X25519PublicKey::from(&StaticSecret::from([9u8; 32])).to_bytes());
    let tampered_bundle = dir.join("tampered_bundle.asc");
    let tampered_str = bundle_str
        .lines()
        .map(|l| {
            if l.starts_with("x25519_pub=") {
                format!("x25519_pub={}", fake_x)
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&tampered_bundle, tampered_str).unwrap();
    let err_tamper =
        import_public_key_bundle(&bob_ks, &tampered_bundle, Some("alice"), false).unwrap_err();
    assert!(err_tamper.to_string().contains("self-signature verification FAILED"));
    assert!(scan_keystore(&bob_ks).unwrap().is_empty());

    // 5. L-1 low-order X25519 key in bundle (even validly self-signed by attacker!) MUST be rejected
    let attacker_sk = SigningKey::from_bytes(&[0x5Au8; 32]);
    let attacker_vk = attacker_sk.verifying_key().to_bytes();
    let attacker_fp = compute_fingerprint(&attacker_vk);
    let zero_x = [0u8; 32];
    let low_payload = build_bundle_signing_payload(&attacker_vk, &zero_x);
    let low_sig = attacker_sk.sign(&low_payload);
    let low_bundle = dir.join("low_order_bundle.asc");
    fs::write(
        &low_bundle,
        format!(
            "{}\nfingerprint={}\ned25519_pub={}\nx25519_pub={}\nbinding_sig={}\n{}\n",
            BUNDLE_HEADER,
            attacker_fp,
            general_purpose::STANDARD.encode(attacker_vk),
            general_purpose::STANDARD.encode(zero_x),
            general_purpose::STANDARD.encode(low_sig.to_bytes()),
            BUNDLE_FOOTER
        ),
    )
    .unwrap();
    let err_l1 = import_public_key_bundle(&bob_ks, &low_bundle, None, false).unwrap_err();
    assert!(err_l1.to_string().contains("low-order"));

    // 6. Valid import into Bob's keystore succeeds and resolves recipient key, but refuses private-key role
    let imported_fp =
        import_public_key_bundle(&bob_ks, &bundle_path, Some("alice"), false).unwrap();
    assert_eq!(imported_fp, alice.fingerprint);
    assert!(resolve_recipient_key_arg(&bob_ks, "alice").is_ok());
    assert!(resolve_decrypt_key_arg(&bob_ks, "alice").is_err());
    assert!(resolve_signing_key_arg(&bob_ks, "alice").is_err());

    // 7. Orphan label cleanup & local keypair desync protection:
    //    - Attempting to force-import a bundle that swaps Alice's X25519 pubkey while Alice's private key exists MUST fail
    let alt_x_bytes = X25519PublicKey::from(&StaticSecret::from([0x33u8; 32])).to_bytes();
    let alice_ed_sk = load_signing_key_with_password(&alice.enc_path, new_pw).unwrap();
    let alice_ed_vk = alice_ed_sk.verifying_key().to_bytes();
    let desync_sig = alice_ed_sk.sign(&build_bundle_signing_payload(&alice_ed_vk, &alt_x_bytes));
    let desync_bundle = dir.join("desync_bundle.asc");
    fs::write(
        &desync_bundle,
        format!(
            "{}\nfingerprint={}\ned25519_pub={}\nx25519_pub={}\nbinding_sig={}\n{}\n",
            BUNDLE_HEADER,
            alice.fingerprint,
            general_purpose::STANDARD.encode(alice_ed_vk),
            general_purpose::STANDARD.encode(alt_x_bytes),
            general_purpose::STANDARD.encode(desync_sig.to_bytes()),
            BUNDLE_FOOTER
        ),
    )
    .unwrap();
    assert!(import_public_key_bundle(&alice_ks, &desync_bundle, None, true).is_err());

    //    - Deleting Bob's imported files for "alice" must NOT wedge reusing "alice" on a new keypair
    fs::remove_file(bob_ks.join(format!("public_{}.asc", imported_fp))).unwrap();
    fs::remove_file(bob_ks.join(format!("x25519_public_{}.asc", imported_fp))).unwrap();
    let fresh_alice =
        generate_and_store_keys_with_label(&bob_ks, Some(old_pw), Some("alice")).unwrap();
    assert_eq!(find_keyring_entry(&bob_ks, "alice").unwrap().fingerprint, fresh_alice.fingerprint);

    // 8. Domain separation: SGPGv2 symmetric file MUST be rejected by key backup loaders
    let sym_plain = dir.join("sym_file.txt");
    let sym_enc = dir.join("sym_file.txt.enc");
    fs::write(&sym_plain, b"not a key backup").unwrap();
    crate::file_ops::encrypt_file_symmetric(&sym_plain, old_pw, Some(&sym_enc), false).unwrap();
    assert!(load_signing_key_with_password(&sym_enc, old_pw).is_err());
    assert!(
        decrypt_backup_with_password(&sym_enc, old_pw, Some(&dir.join("out.der")), false).is_err()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn keystore_anti_hijacking_labels_and_dir_permissions() {
    // 1. Dangerous / flag-like / file-extension / BiDi / zero-width labels must be rejected
    for bad_lbl in [
        ".",
        "..",
        "-f",
        "--force",
        "evil.asc",
        "evil.enc",
        "alice\u{202e}bob",
        "alice\u{200b}",
        "alice\u{200c}",
        "alice\u{200d}",
        "alice\u{2028}bob",
        "alice\u{2029}bob",
        "alice\u{3164}",
        "alice\u{feff}",
    ] {
        assert!(
            validate_key_label(bad_lbl).is_err(),
            "validate_key_label must reject {:?}",
            bad_lbl
        );
    }

    let dir = std::env::temp_dir().join(format!("yacrypt_ks_hijack_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 2. ensure_keystore_dir must tighten pre-existing loose .yacrypt parent (0755 -> 0700) and reject symlink keystore_dir
    let loose_dot = dir.join(".yacrypt");
    fs::create_dir_all(&loose_dot).unwrap();
    fs::set_permissions(&loose_dot, fs::Permissions::from_mode(0o755)).unwrap();
    let nested_ks = loose_dot.join("keystore");
    ensure_keystore_dir(&nested_ks).unwrap();
    assert_eq!(fs::metadata(&loose_dot).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(fs::metadata(&nested_ks).unwrap().permissions().mode() & 0o777, 0o700);

    let sym_target = dir.join("real_ks");
    fs::create_dir_all(&sym_target).unwrap();
    let sym_ks = dir.join("symlink_ks");
    std::os::unix::fs::symlink(&sym_target, &sym_ks).unwrap();
    assert!(
        ensure_keystore_dir(&sym_ks).is_err(),
        "ensure_keystore_dir must refuse symlink directory"
    );

    // 3. CWD existing entry ("src" always exists in repo root CWD) MUST NOT hijack keyring label "src"
    let keys =
        generate_and_store_keys_with_label(&nested_ks, Some("anti-hijack-pw-12"), Some("src"))
            .unwrap();
    assert_eq!(resolve_recipient_key_arg(&nested_ks, "src").unwrap(), keys.x25519_pub_path);
    assert_eq!(resolve_decrypt_key_arg(&nested_ks, "src").unwrap(), keys.x25519_enc_path);
    assert_eq!(resolve_signing_key_arg(&nested_ks, "src").unwrap(), keys.enc_path);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn keystore_fail_closed_desync_guard_strict_aad_and_sanitized_bundle_errors() {
    let dir = std::env::temp_dir().join(format!("yacrypt_ks_failclosed_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let ks = dir.join("ks");
    let pw = "fail-closed-pass-1234";
    let alice = generate_and_store_keys_in_dir(&ks, Some(pw)).unwrap();

    // Build a validly self-signed bundle under Alice's Ed25519 identity but a DIFFERENT X25519 key
    let alt_x = X25519PublicKey::from(&StaticSecret::from([0x77u8; 32])).to_bytes();
    let alice_vk = alice.signing_key.verifying_key().to_bytes();
    let sig = alice.signing_key.sign(&build_bundle_signing_payload(&alice_vk, &alt_x));
    let desync_bundle = dir.join("desync.asc");
    fs::write(
        &desync_bundle,
        format!(
            "{}\nfingerprint={}\ned25519_pub={}\nx25519_pub={}\nbinding_sig={}\n{}\n",
            BUNDLE_HEADER,
            alice.fingerprint,
            general_purpose::STANDARD.encode(alice_vk),
            general_purpose::STANDARD.encode(alt_x),
            general_purpose::STANDARD.encode(sig.to_bytes()),
            BUNDLE_FOOTER
        ),
    )
    .unwrap();

    // 1. Even if x25519_public_<FP>.asc was deleted or corrupted while private keys exist, --force import MUST fail closed!
    let saved_x_pub = fs::read(&alice.x25519_pub_path).unwrap();
    fs::write(&alice.x25519_pub_path, b"@@@corrupt_base64@@@").unwrap();
    assert!(
        import_public_key_bundle(&ks, &desync_bundle, None, true).is_err(),
        "corrupted local x25519_public must fail closed on --force bundle import"
    );
    fs::remove_file(&alice.x25519_pub_path).unwrap();
    assert!(
            import_public_key_bundle(&ks, &desync_bundle, None, true).is_err(),
            "missing local x25519_public while private key exists must fail closed on --force bundle import"
        );
    fs::write(&alice.x25519_pub_path, &saved_x_pub).unwrap();

    // 2. Private key loaders MUST reject missing AAD `type`, mismatched AAD `fp`, extra AAD keys, and filename FP mismatch
    let pkcs8 = alice.signing_key.to_pkcs8_der().unwrap();
    let salt = [0x12u8; SALT_LEN];
    let nonce = [0x34u8; XNONCE_LEN];
    let k = derive_key(pw, &salt, 256, 1, 1).unwrap();

    for bad_aad in [
        format!("fp={}", alice.fingerprint),
        format!("fp={}|type=ed25519", "F".repeat(64)),
        format!("fp={}|type=ed25519|extra=1", alice.fingerprint),
    ] {
        let ct = encrypt_with_aad(&k, &nonce, pkcs8.as_bytes(), bad_aad.as_bytes()).unwrap();
        let packed =
            pack_encrypted_blob(256, 1, 1, &salt, &nonce, bad_aad.as_bytes(), &ct).unwrap();
        let bad_path = dir.join("bad_ed.asc.enc");
        fs::write(&bad_path, &packed).unwrap();
        assert!(
            load_signing_key_with_password(&bad_path, pw).is_err(),
            "load_signing_key_with_password must reject AAD {:?}",
            bad_aad
        );
        assert!(
            decrypt_backup_with_password(&bad_path, pw, Some(&dir.join("never.der")), true)
                .is_err(),
            "decrypt_backup_with_password must reject AAD {:?}",
            bad_aad
        );
    }

    let renamed_ed = dir.join(format!("private_{}.asc.enc", "E".repeat(64)));
    fs::copy(&alice.enc_path, &renamed_ed).unwrap();
    assert!(load_signing_key_with_password(&renamed_ed, pw).is_err());
    assert!(
        decrypt_backup_with_password(&renamed_ed, pw, Some(&dir.join("never.der")), true).is_err()
    );

    // 3. Malformed bundle line containing ANSI/OSC escape sequences MUST NOT leak raw control chars in error output
    let osc_bundle = dir.join("osc.asc");
    fs::write(
        &osc_bundle,
        format!("{}\nevil\x1b]52;c;pwn\x07line\n1\n2\n3\n{}\n", BUNDLE_HEADER, BUNDLE_FOOTER),
    )
    .unwrap();
    let osc_err = import_public_key_bundle(&ks, &osc_bundle, None, false).unwrap_err();
    assert!(!osc_err.to_string().chars().any(|c| c.is_control()));

    // 4. export_public_key_bundle MUST refuse self-overwriting any of the keypair's local keystore files (including x25519_private & recovery note) even with force=true
    for source_key in [
        &alice.pub_path,
        &alice.x25519_pub_path,
        &alice.enc_path,
        &alice.x25519_enc_path,
        &alice.instr_path,
    ] {
        let before = fs::read(source_key).unwrap();
        let err = export_public_key_bundle(&ks, &alice.fingerprint, pw, Some(source_key), true)
            .unwrap_err();
        assert!(
            err.to_string().contains("same file inode"),
            "expected same-inode refusal for {:?}, got: {}",
            source_key,
            err
        );
        assert_eq!(fs::read(source_key).unwrap(), before);
    }

    // 5. set_key_label(None) MUST propagate remove_file I/O errors instead of swallowing them,
    //    and MUST remove dangling labels.tsv symlinks cleanly
    set_key_label(&ks, &alice.fingerprint, Some("only-label")).unwrap();
    assert!(ks.join("labels.tsv").is_file());
    let is_root = unsafe { libc::geteuid() } == 0;
    if !is_root {
        fs::set_permissions(&ks, fs::Permissions::from_mode(0o500)).unwrap();
        let rm_err = set_key_label(&ks, &alice.fingerprint, None);
        fs::set_permissions(&ks, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            rm_err.is_err(),
            "set_key_label(None) must propagate error when labels.tsv cannot be removed"
        );
        assert!(ks.join("labels.tsv").is_file());
    }
    set_key_label(&ks, &alice.fingerprint, None).unwrap();
    assert!(!ks.join("labels.tsv").exists());

    // Dangling symlink at labels.tsv is removed rather than ignored via .exists()
    std::os::unix::fs::symlink(dir.join("nonexistent_target"), ks.join("labels.tsv")).unwrap();
    assert!(fs::symlink_metadata(ks.join("labels.tsv")).is_ok());
    set_key_label(&ks, &alice.fingerprint, None).unwrap();
    assert!(fs::symlink_metadata(ks.join("labels.tsv")).is_err());

    // 6. change_keypair_password MUST reject symlinked x25519 backup BEFORE mutating ed25519 backup
    let real_x_moved = dir.join("moved_x25519.asc.enc");
    fs::rename(&alice.x25519_enc_path, &real_x_moved).unwrap();
    std::os::unix::fs::symlink(&real_x_moved, &alice.x25519_enc_path).unwrap();
    let ed_bytes_before = fs::read(&alice.enc_path).unwrap();
    let ed_ino_before = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&alice.enc_path).unwrap().ino()
    };
    let rot_err =
        change_keypair_password(&ks, &alice.fingerprint, pw, "rotated-new-pass-1234").unwrap_err();
    assert!(
        rot_err.to_string().contains("symlink"),
        "expected symlink refusal before rotation, got: {}",
        rot_err
    );
    assert_eq!(fs::read(&alice.enc_path).unwrap(), ed_bytes_before);
    let ed_ino_after = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&alice.enc_path).unwrap().ino()
    };
    assert_eq!(
        ed_ino_before, ed_ino_after,
        "ed25519 key backup must not be rewritten before symlink preflight"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_keystore_and_labels_reject_symlinks_and_recovery_note_hides_abs_path() {
    let dir =
        std::env::temp_dir().join(format!("yacrypt_ks_symlink_and_note_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let ks = dir.join("ks");
    let pw = "ks-symlink-test-pass-1234";
    let alice = generate_and_store_keys_in_dir(&ks, Some(pw)).unwrap();

    // 1. recovery_instructions MUST NOT leak parent directory / host absolute paths
    let instr_content = fs::read_to_string(&alice.instr_path).unwrap();
    assert!(
        !instr_content.contains(ks.to_str().unwrap()),
        "recovery_instructions must not leak local keystore parent path: {}",
        instr_content
    );
    assert!(instr_content.contains(&format!("x25519_private_{}.asc.enc", alice.fingerprint)));

    // 2. scan_keystore MUST ignore symlinked key files inside keystore
    let moved_x = dir.join("moved_x25519.asc.enc");
    fs::rename(&alice.x25519_enc_path, &moved_x).unwrap();
    std::os::unix::fs::symlink(&moved_x, &alice.x25519_enc_path).unwrap();

    let entries = scan_keystore(&ks).unwrap();
    let alice_entry = entries.iter().find(|e| e.fingerprint == alice.fingerprint).unwrap();
    assert!(
        alice_entry.x25519_enc_path.is_none(),
        "scan_keystore must not follow/index symlinked key files inside keystore"
    );

    // 3. load_key_labels MUST refuse symlinked labels.tsv via O_NOFOLLOW
    let fake_labels_target = dir.join("injected_labels.tsv");
    fs::write(&fake_labels_target, format!("{}\tevil-alias\n", alice.fingerprint)).unwrap();
    std::os::unix::fs::symlink(&fake_labels_target, ks.join("labels.tsv")).unwrap();
    assert!(
        load_key_labels(&ks).is_empty(),
        "load_key_labels must refuse symlinked labels.tsv (O_NOFOLLOW)"
    );

    let _ = fs::remove_dir_all(&dir);
}
