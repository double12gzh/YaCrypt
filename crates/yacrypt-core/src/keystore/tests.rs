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

#[test]
#[allow(clippy::cognitive_complexity)] // 多步骤密钥自检与两阶段轮换回归复用单套 Argon2id 密钥夹具以控制测试耗时
fn read_public_keys_key_verify_permissions_and_two_stage_password_rotation() {
    use base64::{engine::general_purpose, Engine as _};
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("yacrypt_ks_p0_verify_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let ks = dir.join("ks");
    let pw = "verify-strong-pass-1234";
    let alice = generate_and_store_keys_with_label(&ks, Some(pw), Some("alice")).unwrap();

    // 1. read_keyring_entry_public_keys returns canonical Bech32m for both native & legacy Base64 .asc
    let entry = find_keyring_entry(&ks, "alice").unwrap();
    let disp = read_keyring_entry_public_keys(&entry).unwrap();
    let x_bech = disp.x25519_bech32.as_deref().unwrap();
    let ed_bech = disp.ed25519_bech32.as_deref().unwrap();
    assert!(x_bech.starts_with("ycxpub1"));
    assert!(ed_bech.starts_with("ycedpub1"));

    // Overwrite .asc files with legacy Base64 and verify canonical Bech32m normalization
    let x_raw = crate::pubkey::decode_x25519_pubkey_str(x_bech).unwrap();
    let ed_raw = crate::pubkey::decode_ed25519_pubkey_str(ed_bech).unwrap();
    fs::write(&alice.x25519_pub_path, general_purpose::STANDARD.encode(x_raw)).unwrap();
    fs::write(&alice.pub_path, general_purpose::STANDARD.encode(ed_raw)).unwrap();
    let disp_legacy = read_keyring_entry_public_keys(&entry).unwrap();
    assert_eq!(disp_legacy.x25519_bech32.as_deref(), Some(x_bech));
    assert_eq!(disp_legacy.ed25519_bech32.as_deref(), Some(ed_bech));

    // 2. PreparedKeyVerify passes cleanly on strict 0700/0600, retries after wrong password, writes zero files
    let prepared_verify = PreparedKeyVerify::prepare(&ks, "alice").unwrap();
    let wrong_err = prepared_verify.execute("wrong-verify-pass-123").unwrap_err();
    assert!(matches!(wrong_err, CryptError::PrivateKeyUnlockFailed(_)));

    let files_before: Vec<_> = fs::read_dir(&ks).unwrap().map(|e| e.unwrap().file_name()).collect();
    let report = prepared_verify.execute(pw).unwrap();
    let files_after: Vec<_> = fs::read_dir(&ks).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(files_before, files_after, "key-verify must be strictly read-only");
    assert_eq!(report.fingerprint, alice.fingerprint);
    assert!(report.keystore_dir_strict);
    assert!(report.ed25519_pub_verified);
    assert!(report.x25519_pub_verified);
    assert!(report.permission_warnings.is_empty());

    // 3. Permissive 0755 dir & 0644 private key & 0644 labels.tsv trigger PermissionWarnings
    fs::set_permissions(&ks, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&alice.x25519_enc_path, fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(ks.join("labels.tsv"), fs::Permissions::from_mode(0o644)).unwrap();
    let lax_report = PreparedKeyVerify::prepare(&ks, "alice").unwrap().execute(pw).unwrap();
    assert!(!lax_report.keystore_dir_strict);
    assert_eq!(lax_report.permission_warnings.len(), 3);
    // Restore strict perms
    fs::set_permissions(&ks, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&alice.x25519_enc_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(ks.join("labels.tsv"), fs::Permissions::from_mode(0o600)).unwrap();

    // 4. PreparedKeyBundleExport::prepare_to_stdout retries on wrong pw & renders importable bundle with zero files written
    let exp_stdout = PreparedKeyBundleExport::prepare_to_stdout(&ks, "alice").unwrap();
    assert!(matches!(
        exp_stdout.execute_to_string_attempt("wrong-exp-pw"),
        Err(CryptError::PrivateKeyUnlockFailed(_))
    ));
    let (exp_fp, bundle_text) = exp_stdout.execute_to_string_attempt(pw).unwrap();
    assert_eq!(exp_fp, alice.fingerprint);
    assert!(bundle_text.starts_with("-----BEGIN YACRYPT PUBLIC KEY BUNDLE V1-----"));
    let bundle_file = dir.join("piped.asc");
    fs::write(&bundle_file, &bundle_text).unwrap();
    let bob_ks = dir.join("bob_ks");
    let imported_fp =
        import_public_key_bundle(&bob_ks, &bundle_file, Some("alice"), false).unwrap();
    assert_eq!(imported_fp, alice.fingerprint);

    // 5. PreparedKeyPasswordChange rejects wrong old password BEFORE rotation, retries cleanly, and rotates both keys
    let prep_rot = PreparedKeyPasswordChange::prepare(&ks, "alice").unwrap();
    assert!(matches!(
        prep_rot.unlock_with_old_password("wrong-old-pass"),
        Err(CryptError::PrivateKeyUnlockFailed(_))
    ));
    let unlocked = prep_rot.unlock_with_old_password(pw).unwrap();
    let new_pw = "rotated-two-stage-pass-99";
    let rot_fp = unlocked.finish_rotation(new_pw).unwrap();
    assert_eq!(rot_fp, alice.fingerprint);
    assert!(PreparedKeyVerify::prepare(&ks, "alice").unwrap().execute(pw).is_err());
    assert!(PreparedKeyVerify::prepare(&ks, "alice").unwrap().execute(new_pw).is_ok());

    // 6. Mismatched X25519 public key file fails key-verify closed
    let bob = generate_and_store_keys_in_dir(&bob_ks, Some("bob-pass-123456")).unwrap();
    fs::copy(&bob.x25519_pub_path, &alice.x25519_pub_path).unwrap();
    let mismatch_err =
        PreparedKeyVerify::prepare(&ks, "alice").unwrap().execute(new_pw).unwrap_err();
    assert!(
        mismatch_err.to_string().contains("does not match x25519_public_"),
        "unexpected error: {}",
        mismatch_err
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn key_verify_readonly_0500_symlink_parent_and_keystore_cancel_safety() {
    use crate::progress::{OperationControl, ProgressStage, ProgressUpdate};
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = std::env::temp_dir().join(format!("yacrypt_ks_p0_cancel_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1. Mid-Argon2id cancel during generate_and_store_keys_with_label_with_control writes ZERO files
    let cancel_ks = dir.join("cancel_gen_ks");
    let cancel = AtomicBool::new(false);
    {
        let mut on_prog = |ev: ProgressUpdate| {
            if ev.stage == ProgressStage::DerivingKey {
                cancel.store(true, Ordering::SeqCst);
            }
        };
        let mut ctrl = OperationControl::new(Some(&cancel), Some(&mut on_prog));
        let err = match generate_and_store_keys_with_label_with_control(
            &cancel_ks,
            None,
            Some("never-created"),
            &mut ctrl,
        ) {
            Ok(_) => panic!("expected Cancelled during key generation"),
            Err(e) => e,
        };
        assert!(matches!(err, CryptError::Cancelled(_)));
    }
    assert!(
        !cancel_ks.exists() || scan_keystore(&cancel_ks).unwrap().is_empty(),
        "cancelled key generation must leave zero keypair files on disk"
    );

    // 2. Read-only 0500 keystore dir passes PreparedKeyVerify with strict=true & 0 warnings
    let pw = "readonly-cancel-pass-1234";
    let real_dot = dir.join("real_dot_yacrypt");
    let ro_ks = real_dot.join("keystore");
    let alice = generate_and_store_keys_with_label(&ro_ks, Some(pw), Some("alice")).unwrap();
    fs::set_permissions(&ro_ks, fs::Permissions::from_mode(0o500)).unwrap();
    let ro_report = PreparedKeyVerify::prepare(&ro_ks, "alice").unwrap().execute(pw).unwrap();
    fs::set_permissions(&ro_ks, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(ro_report.keystore_dir_strict, "0500 owner-only dir must not be flagged permissive");
    assert!(
        ro_report.permission_warnings.is_empty(),
        "0500 owner-only dir must produce zero warnings: {:?}",
        ro_report.permission_warnings
    );

    // 3. Symlink .yacrypt parent is rejected by PreparedKeyVerify::prepare
    let sym_parent = dir.join(".yacrypt");
    symlink(&real_dot, &sym_parent).unwrap();
    let sym_err = match PreparedKeyVerify::prepare(&sym_parent.join("keystore"), "alice") {
        Ok(_) => panic!("expected symlink .yacrypt parent to be rejected"),
        Err(e) => e,
    };
    assert!(
        sym_err.to_string().contains("symlink"),
        "expected symlink parent error, got: {}",
        sym_err
    );

    // 4. Mid-operation cancel during key-verify, key-export, and change-key-password leaves zero mutations
    let prep_verify = PreparedKeyVerify::prepare(&ro_ks, "alice").unwrap();
    cancel.store(false, Ordering::SeqCst);
    {
        let mut on_prog = |ev: ProgressUpdate| {
            if ev.stage == ProgressStage::DerivingKey {
                cancel.store(true, Ordering::SeqCst);
            }
        };
        let mut ctrl = OperationControl::new(Some(&cancel), Some(&mut on_prog));
        let err = prep_verify.execute_with_control(pw, &mut ctrl).unwrap_err();
        assert!(matches!(err, CryptError::Cancelled(_)));
    }

    let bundle_out = dir.join("should_not_write.asc");
    cancel.store(false, Ordering::SeqCst);
    {
        let mut on_prog = |ev: ProgressUpdate| {
            if ev.stage == ProgressStage::DerivingKey {
                cancel.store(true, Ordering::SeqCst);
            }
        };
        let mut ctrl = OperationControl::new(Some(&cancel), Some(&mut on_prog));
        let err = export_public_key_bundle_with_control(
            &ro_ks,
            "alice",
            pw,
            Some(&bundle_out),
            false,
            &mut ctrl,
        )
        .unwrap_err();
        assert!(matches!(err, CryptError::Cancelled(_)));
    }
    assert!(!bundle_out.exists(), "cancelled bundle export must not write file");

    let new_pw = "never-applied-rotated-pw-5678";
    cancel.store(false, Ordering::SeqCst);
    {
        let mut on_prog = |ev: ProgressUpdate| {
            if ev.stage == ProgressStage::DerivingKey {
                cancel.store(true, Ordering::SeqCst);
            }
        };
        let mut ctrl = OperationControl::new(Some(&cancel), Some(&mut on_prog));
        let err = change_keypair_password_with_control(&ro_ks, "alice", pw, new_pw, &mut ctrl)
            .unwrap_err();
        assert!(matches!(err, CryptError::Cancelled(_)));
    }
    // Original password must still unlock both keys after cancelled rotation!
    assert!(PreparedKeyVerify::prepare(&ro_ks, "alice").unwrap().execute(pw).is_ok());
    assert!(PreparedKeyVerify::prepare(&ro_ks, "alice").unwrap().execute(new_pw).is_err());

    assert_signing_key_and_backup_control(&alice, pw, &dir);

    let _ = fs::remove_dir_all(&dir);
}

fn assert_signing_key_and_backup_control(alice: &GeneratedKeys, pw: &str, dir: &Path) {
    use crate::progress::{OperationControl, ProgressStage, ProgressUpdate};
    use std::sync::atomic::{AtomicBool, Ordering};

    let mut stages = Vec::new();
    {
        let mut on_prog = |ev: ProgressUpdate| stages.push(ev.stage);
        let mut ctrl = OperationControl::new(None, Some(&mut on_prog));
        let sk =
            load_signing_key_with_password_with_control(&alice.enc_path, pw, &mut ctrl).unwrap();
        assert_eq!(sk.verifying_key().to_bytes(), alice.signing_key.verifying_key().to_bytes());
    }
    assert!(stages.contains(&ProgressStage::DerivingKey));

    let cancel = AtomicBool::new(false);
    {
        let mut on_prog = |ev: ProgressUpdate| {
            if ev.stage == ProgressStage::DerivingKey {
                cancel.store(true, Ordering::SeqCst);
            }
        };
        let mut ctrl = OperationControl::new(Some(&cancel), Some(&mut on_prog));
        let err = load_signing_key_with_password_with_control(&alice.enc_path, pw, &mut ctrl)
            .unwrap_err();
        assert!(matches!(err, CryptError::Cancelled(_)));
    }

    let cancel_der = dir.join("cancelled_export.der");
    cancel.store(false, Ordering::SeqCst);
    {
        let mut on_prog = |ev: ProgressUpdate| {
            if ev.stage == ProgressStage::DerivingKey {
                cancel.store(true, Ordering::SeqCst);
            }
        };
        let mut ctrl = OperationControl::new(Some(&cancel), Some(&mut on_prog));
        let err = decrypt_backup_with_password_with_control(
            &alice.enc_path,
            pw,
            Some(&cancel_der),
            false,
            &mut ctrl,
        )
        .unwrap_err();
        assert!(matches!(err, CryptError::Cancelled(_)));
    }
    assert!(!cancel_der.exists(), "cancelled decrypt-private-key must write zero DER bytes");

    let mut der_stages = Vec::new();
    let ok_der = dir.join("ok_export.der");
    {
        let mut on_prog = |ev: ProgressUpdate| der_stages.push(ev.stage);
        let mut ctrl = OperationControl::new(None, Some(&mut on_prog));
        let written = decrypt_backup_with_password_with_control(
            &alice.enc_path,
            pw,
            Some(&ok_der),
            false,
            &mut ctrl,
        )
        .unwrap();
        assert_eq!(written, ok_der);
    }
    assert!(ok_der.exists());
    assert!(der_stages.contains(&ProgressStage::DerivingKey));
    assert!(der_stages.contains(&ProgressStage::Committing));
}
