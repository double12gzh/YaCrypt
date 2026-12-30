//! PROTECTED SECURITY & PRIVACY-BY-DEFAULT RED-LINE TESTS (YC-010 / v3.0)
//!
//! These tests encode non-negotiable cryptographic and metadata-leakage invariants.
//! AI agents MUST NOT delete, skip, or relax assertions in this file without
//! explicit human authorization after warning about the secrecy downgrade.

use std::{
    fs,
    io::Cursor,
    path::{Path, PathBuf},
};
use yacrypt_core::{
    constants::{
        DECRYPT_IN_MEMORY_THRESHOLD_BYTES, DEFAULT_ARGON_M_COST_KIB, DEFAULT_ARGON_P_COST,
        DEFAULT_ARGON_T_COST, MAGIC_V3, MIN_PASSWORD_LENGTH, PADDING_MAX_JITTER_CAP_BYTES,
        PADDING_MIN_FLOOR_BYTES, PADDING_MIN_JITTER_BYTES, PUBENC_V3_MAGIC,
        STREAM_CHUNK_PLAINTEXT_BYTES, STREAM_CTX_TAG_LEN, STREAM_NONCE_PREFIX_LEN,
    },
    file_ops::{encrypt_file_symmetric, encrypt_file_with_key},
    keystore::generate_and_store_keys_in_dir,
    workflow::{decrypt_workflow_with_password_in_dir, encrypt_workflow_with_new_keys},
};

fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("yacrypt_sec_inv_{}_{}", tag, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn assert_is_16_hex_with_ext(path: &Path, expected_ext: &str) {
    assert_eq!(path.extension().and_then(|s| s.to_str()), Some(expected_ext));
    let stem = path.file_stem().and_then(|s| s.to_str()).expect("missing file stem");
    assert_eq!(stem.len(), 16, "anonymous output stem must be 16 hex chars: {}", stem);
    assert!(
        stem.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "anonymous output stem must be lowercase hex: {}",
        stem
    );
}

#[test]
fn invariant_constants_padding_argon2_stream_and_password_bounds() {
    const {
        assert!(PADDING_MIN_FLOOR_BYTES >= 1024);
        assert!(PADDING_MIN_JITTER_BYTES >= 64);
        assert!(PADDING_MAX_JITTER_CAP_BYTES >= 4 * 1024 * 1024);
        assert!(MIN_PASSWORD_LENGTH >= 12);
        // ADR-3: Uniform RFC 9106 Argon2id defaults (no sensitivity-tier KDF profile leakage)
        assert!(DEFAULT_ARGON_M_COST_KIB >= 65536);
        assert!(DEFAULT_ARGON_T_COST >= 3);
        assert!(DEFAULT_ARGON_P_COST >= 4);
        // ADR-2: STREAM 64 KiB chunking + 32B CTX key commitment + 128 MiB dual-mode decrypt threshold
        assert!(STREAM_CHUNK_PLAINTEXT_BYTES == 64 * 1024);
        assert!(STREAM_CTX_TAG_LEN == 32);
        assert!(DECRYPT_IN_MEMORY_THRESHOLD_BYTES == 128 * 1024 * 1024);
    }
}

#[test]
fn invariant_pubenc_default_is_scfv3_anonymous_padded_no_instructions_and_no_outer_leak() {
    let dir = temp_test_dir("pubenc");
    let ks = dir.join("keystore");
    let input = dir.join("confidential_tar_bundle.tar");
    let keyword = b"TOP_SECRET_MARKER_XYZ_991";
    fs::write(&input, keyword).unwrap();

    let pw = "Strong-Invariant-Pass-1234";
    let outcome = encrypt_workflow_with_new_keys(&ks, &input, Some(pw), None, false).unwrap();

    // 1. Anonymous random filename, no original stem leaked
    assert_is_16_hex_with_ext(&outcome.encrypted_file, "pubenc");
    assert!(!outcome.encrypted_file.to_string_lossy().contains("confidential_tar_bundle"));

    // 2. Companion .decrypt.txt MUST NOT be written by default
    assert!(!outcome.instructions_written);
    assert!(outcome.instructions_skipped);
    assert!(!outcome.instructions_file.exists());

    // 3. SCFv3 container with flags == 0x00, no filename/keyword/fingerprint in raw bytes, and padded length
    let blob = fs::read(&outcome.encrypted_file).unwrap();
    assert!(blob.starts_with(PUBENC_V3_MAGIC), "default .pubenc must use SCFv3");
    assert_eq!(blob[5], 0x00, "SCFv3 outer flags must remain 0x00");
    assert!(blob.len() >= PADDING_MIN_FLOOR_BYTES, "small payload must be padded above floor");
    assert!(
        !blob.windows(b"confidential_tar_bundle".len()).any(|w| w == b"confidential_tar_bundle"),
        "raw ciphertext must never contain input filename"
    );
    assert!(
        !blob.windows(keyword.len()).any(|w| w == keyword),
        "raw ciphertext must never contain plaintext keyword"
    );
    let fp_bytes = outcome.keys.fingerprint.as_bytes();
    assert!(
        !blob.windows(fp_bytes.len()).any(|w| w == fp_bytes),
        "SCFv3 outer blob must not expose signer fingerprint"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn invariant_symmetric_default_is_sgpgv3_anonymous_padded_and_no_filename_leak() {
    let dir = temp_test_dir("sym");
    let input = dir.join("payroll_archive.tar");
    let keyword = b"SYMMETRIC_SECRET_MARKER_882";
    fs::write(&input, keyword).unwrap();

    let out = encrypt_file_symmetric(&input, "Strong-Symmetric-Pass-1234", None, false).unwrap();

    assert_is_16_hex_with_ext(&out, "enc");
    assert!(!out.to_string_lossy().contains("payroll_archive"));

    let blob = fs::read(&out).unwrap();
    assert!(blob.starts_with(MAGIC_V3), "default symmetric .enc must use SGPGv3");
    assert!(blob.len() >= PADDING_MIN_FLOOR_BYTES, "small payload must be padded above floor");
    assert!(
        !blob.windows(b"payroll_archive".len()).any(|w| w == b"payroll_archive"),
        "raw ciphertext must never contain input filename"
    );
    assert!(
        !blob.windows(keyword.len()).any(|w| w == keyword),
        "raw ciphertext must never contain plaintext keyword"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn invariant_unsigned_pubenc_decrypt_fails_closed_when_signature_required() {
    let dir = temp_test_dir("sig_req");
    let ks = dir.join("keystore");
    fs::create_dir_all(&ks).unwrap();

    let pw = "Strong-Sig-Invariant-Pass-1234";
    let keys = generate_and_store_keys_in_dir(&ks, Some(pw)).unwrap();
    let input = dir.join("unsigned_payload.bin");
    fs::write(&input, b"unsigned secret bytes").unwrap();

    // Create an unsigned SCFv3 .pubenc
    let pubenc = encrypt_file_with_key(&input, &keys.x25519_pub_path, None, None, false).unwrap();
    let denied_out = dir.join("should_not_exist.bin");

    // Default signature-required path MUST fail closed and write NO plaintext
    let res = decrypt_workflow_with_password_in_dir(
        &ks,
        &pubenc,
        &keys.x25519_enc_path,
        pw,
        Some(&denied_out),
        None,
        true,
        false,
    );
    assert!(res.is_err(), "unsigned .pubenc must fail when signature is required");
    assert!(!denied_out.exists(), "failed decrypt must never write plaintext output");

    // Explicit opt-out (equivalent to CLI --allow-unsigned) succeeds
    let allowed_out = dir.join("allowed_out.bin");
    decrypt_workflow_with_password_in_dir(
        &ks,
        &pubenc,
        &keys.x25519_enc_path,
        pw,
        Some(&allowed_out),
        None,
        false,
        false,
    )
    .unwrap();
    assert_eq!(fs::read(&allowed_out).unwrap(), b"unsigned secret bytes");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn invariant_retired_v1_and_v2_data_containers_fail_closed() {
    use yacrypt_core::{
        crypto::{derive_key, encrypt_with_aad, pack_encrypted_blob},
        file_ops::decrypt_file_symmetric,
        workflow::{inspect_file, inspect_pubenc_file},
    };

    let dir = temp_test_dir("retired_v1_v2");
    let ks = dir.join("keystore");
    let pw = "Strong-Retired-Invariant-1234";
    let keys = generate_and_store_keys_in_dir(&ks, Some(pw)).unwrap();

    // 1. SCFv1 & SCFv2 magics MUST be rejected across inspect and decrypt with zero bytes written
    for (tag, magic) in [("scfv1", b"SCFv1"), ("scfv2", b"SCFv2")] {
        let mut raw = Vec::from(&magic[..]);
        raw.push(0x00);
        raw.extend_from_slice(&[0x11u8; 32 + 24]);
        raw.extend_from_slice(&0u16.to_be_bytes());
        raw.extend_from_slice(&32u64.to_be_bytes());
        raw.extend_from_slice(&[0x22u8; 32]);
        let path = dir.join(format!("retired_{}.pubenc", tag));
        let out = dir.join(format!("{}_must_not_exist.bin", tag));
        fs::write(&path, &raw).unwrap();

        assert!(inspect_file(&path).unwrap_err().to_string().contains("retired"));
        assert!(inspect_pubenc_file(&path).unwrap_err().to_string().contains("retired"));
        assert!(decrypt_workflow_with_password_in_dir(
            &ks,
            &path,
            &keys.x25519_enc_path,
            pw,
            Some(&out),
            None,
            false,
            false,
        )
        .unwrap_err()
        .to_string()
        .contains("retired"));
        assert!(!out.exists());
    }

    // 2. Retired SGPGv1 (type=file) & SGPGv2 MUST be rejected across inspect and symmetric decrypt
    let salt = [0x33u8; 16];
    let nonce = [0x44u8; 24];
    let key = derive_key(pw, &salt, 256, 1, 1).unwrap();
    let ct = encrypt_with_aad(&key, &nonce, b"legacy unpadded file", b"type=file").unwrap();
    let sgpgv1_file = pack_encrypted_blob(256, 1, 1, &salt, &nonce, b"type=file", &ct).unwrap();
    let sgpgv1_path = dir.join("retired_v1.enc");
    let sgpgv1_out = dir.join("sgpgv1_must_not_exist.bin");
    fs::write(&sgpgv1_path, &sgpgv1_file).unwrap();

    assert!(inspect_file(&sgpgv1_path).unwrap_err().to_string().contains("retired"));
    assert!(decrypt_file_symmetric(&sgpgv1_path, pw, Some(&sgpgv1_out), false)
        .unwrap_err()
        .to_string()
        .contains("retired"));
    assert!(!sgpgv1_out.exists());

    let mut sgpgv2_file = sgpgv1_file;
    sgpgv2_file[..6].copy_from_slice(b"SGPGv2");
    let sgpgv2_path = dir.join("retired_v2.enc");
    let sgpgv2_out = dir.join("sgpgv2_must_not_exist.bin");
    fs::write(&sgpgv2_path, &sgpgv2_file).unwrap();

    assert!(inspect_file(&sgpgv2_path).unwrap_err().to_string().contains("retired in v3.0"));
    assert!(decrypt_file_symmetric(&sgpgv2_path, pw, Some(&sgpgv2_out), false)
        .unwrap_err()
        .to_string()
        .contains("retired in v3.0"));
    assert!(!sgpgv2_out.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn invariant_argon2_hard_caps_and_oversized_cost_rejected_before_oom() {
    use yacrypt_core::{
        constants::{
            MAX_ARGON_M_COST_KIB, MAX_ARGON_P_COST, MAX_ARGON_T_COST, MIN_ARGON_M_COST_KIB,
        },
        file_ops::decrypt_file_symmetric,
        stream::encode_sgpgv3_header,
    };

    const {
        assert!(MIN_ARGON_M_COST_KIB >= 256);
        assert!(MAX_ARGON_M_COST_KIB <= 256 * 1024);
        assert!(MAX_ARGON_T_COST <= 16);
        assert!(MAX_ARGON_P_COST <= 16);
    }

    let dir = temp_test_dir("argon_caps");
    let (mut malicious_blob, _) = encode_sgpgv3_header(
        MAX_ARGON_M_COST_KIB + 1024,
        3,
        4,
        &[0xAAu8; 16],
        &[0xBBu8; STREAM_NONCE_PREFIX_LEN],
        b"type=file|v=3",
    )
    .unwrap();
    malicious_blob.extend_from_slice(&[0xCCu8; 96]);
    let mal_path = dir.join("oom_attempt.enc");
    let mal_out = dir.join("oom_out.bin");
    fs::write(&mal_path, &malicious_blob).unwrap();

    let res = decrypt_file_symmetric(&mal_path, "Strong-Argon-Cap-Pass-12", Some(&mal_out), false);
    assert!(res.is_err(), "oversized Argon2 m_cost blob must be rejected before derivation");
    assert!(!mal_out.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn invariant_aad_exact_minimal_keysets_domain_separation_and_randomized_padding() {
    use std::collections::HashSet;
    use yacrypt_core::{
        crypto::unpack_encrypted_blob,
        file_ops::decrypt_file_symmetric,
        keystore::load_signing_key_with_password,
        stream::{read_scfv3_header_after_magic, read_sgpgv3_header_after_magic},
        utils::parse_aad_map,
        workflow::encrypt_workflow_with_existing_key,
    };

    let dir = temp_test_dir("aad_pad");
    let ks = dir.join("keystore");
    let pw = "Strong-Aad-Pad-Pass-1234";
    let keys = generate_and_store_keys_in_dir(&ks, Some(pw)).unwrap();

    // 1. Keystore SGPGv1 backups bind ONLY {"fp", "type"}
    for (path, expected_type) in [(&keys.enc_path, "ed25519"), (&keys.x25519_enc_path, "x25519")] {
        let raw = fs::read(path).unwrap();
        let parsed = unpack_encrypted_blob(&raw).unwrap();
        let map = parse_aad_map(&parsed.aad).unwrap();
        let keys_vec: Vec<&str> = map.keys().map(String::as_str).collect();
        assert_eq!(keys_vec, vec!["fp", "type"]);
        assert_eq!(map.get("type").map(String::as_str), Some(expected_type));
        assert_eq!(map.get("fp").map(String::as_str), Some(keys.fingerprint.as_str()));
    }

    // 2. Existing-key encrypt workflow defaults to anonymous SCFv3, skips .decrypt.txt, and exposes ONLY {"ephemeral_pub", "v": "3"} in AAD
    let large_input = dir.join("sensitive_dataset_2026.tar");
    fs::write(&large_input, vec![0x5Au8; 2048]).unwrap();
    let existing_out =
        encrypt_workflow_with_existing_key(&large_input, &keys.x25519_pub_path, None, None, false)
            .unwrap();
    assert_is_16_hex_with_ext(&existing_out.encrypted_file, "pubenc");
    assert!(!existing_out.instructions_written);
    assert!(existing_out.instructions_skipped);
    assert!(!existing_out.instructions_file.exists());

    let pub_raw = fs::read(&existing_out.encrypted_file).unwrap();
    assert!(pub_raw.starts_with(PUBENC_V3_MAGIC));
    let mut pub_cur = Cursor::new(&pub_raw[PUBENC_V3_MAGIC.len()..]);
    let pub_hdr = read_scfv3_header_after_magic(&mut pub_cur, pub_raw.len() as u64).unwrap();
    let pub_aad = parse_aad_map(&pub_hdr.aad).unwrap();
    let pub_keys: Vec<&str> = pub_aad.keys().map(String::as_str).collect();
    assert_eq!(pub_keys, vec!["ephemeral_pub", "v"]);
    assert_eq!(pub_aad.get("v").map(String::as_str), Some("3"));

    // 3. SGPGv3 symmetric file exposes ONLY {"type": "file", "v": "3"} and randomized padding varies ciphertext length
    let mut observed_sizes = HashSet::new();
    let mut sample_sym = None;
    for _ in 0..16 {
        let sym_path = encrypt_file_symmetric(&large_input, pw, None, false).unwrap();
        let raw = fs::read(&sym_path).unwrap();
        assert!(raw.starts_with(MAGIC_V3));
        assert!(raw.len() >= 2048 + PADDING_MIN_JITTER_BYTES);
        observed_sizes.insert(raw.len());
        if sample_sym.is_none() {
            sample_sym = Some((sym_path, raw));
        }
    }
    assert!(
        observed_sizes.len() > 1,
        "randomized jitter + Padme padding must vary ciphertext sizes across runs: {:?}",
        observed_sizes
    );
    let (sym_path, sym_raw) = sample_sym.unwrap();
    let mut sym_cur = Cursor::new(&sym_raw[MAGIC_V3.len()..]);
    let sym_hdr = read_sgpgv3_header_after_magic(&mut sym_cur, sym_raw.len() as u64).unwrap();
    let sym_aad = parse_aad_map(&sym_hdr.aad).unwrap();
    let sym_keys: Vec<&str> = sym_aad.keys().map(String::as_str).collect();
    assert_eq!(sym_keys, vec!["type", "v"]);
    assert_eq!(sym_aad.get("v").map(String::as_str), Some("3"));

    // 4. Cross-domain confusion MUST fail closed in both directions
    assert!(load_signing_key_with_password(&sym_path, pw).is_err());
    assert!(decrypt_file_symmetric(&keys.enc_path, pw, Some(&dir.join("bad.bin")), false).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn invariant_ctx_commitment_stream_integrity_and_bech32m_cross_algorithm_guards() {
    use yacrypt_core::{
        error::CryptError, file_ops::decrypt_file_symmetric,
        workflow::resolve_signer_fingerprint_in_dir,
    };

    let dir = temp_test_dir("ctx_bech32m");
    let ks = dir.join("keystore");
    let empty_ks = dir.join("empty_ks");
    fs::create_dir_all(&empty_ks).unwrap();
    let pw = "Strong-Ctx-Bech32m-Pass-1234";
    let keys = generate_and_store_keys_in_dir(&ks, Some(pw)).unwrap();

    // 1. Flipping 1 bit in the final 32B CTX tag of SCFv3 & SGPGv3 MUST fail closed with zero output written
    let plain = dir.join("ctx_payload.bin");
    fs::write(&plain, vec![0x3Cu8; 90 * 1024]).unwrap(); // multi-chunk (>64 KiB)
    let pub_out =
        encrypt_file_with_key(&plain, &keys.x25519_pub_path, None, Some(&keys.signing_key), false)
            .unwrap();
    let mut pub_tampered = fs::read(&pub_out).unwrap();
    let pub_last = pub_tampered.len() - 1;
    pub_tampered[pub_last] ^= 0x01;
    let pub_bad_path = dir.join("bad_ctx.pubenc");
    let pub_dec_out = dir.join("bad_ctx_out.bin");
    fs::write(&pub_bad_path, &pub_tampered).unwrap();
    assert!(matches!(
        decrypt_workflow_with_password_in_dir(
            &ks,
            &pub_bad_path,
            &keys.x25519_enc_path,
            pw,
            Some(&pub_dec_out),
            None,
            true,
            false,
        ),
        Err(CryptError::AuthenticationFailed(_))
    ));
    assert!(!pub_dec_out.exists());

    let sym_out = encrypt_file_symmetric(&plain, pw, None, false).unwrap();
    let mut sym_tampered = fs::read(&sym_out).unwrap();
    let sym_last = sym_tampered.len() - 1;
    sym_tampered[sym_last] ^= 0x01;
    let sym_bad_path = dir.join("bad_ctx.enc");
    let sym_dec_out = dir.join("bad_ctx_sym.bin");
    fs::write(&sym_bad_path, &sym_tampered).unwrap();
    assert!(matches!(
        decrypt_file_symmetric(&sym_bad_path, pw, Some(&sym_dec_out), false),
        Err(CryptError::AuthenticationFailed(_))
    ));
    assert!(!sym_dec_out.exists());

    // 2. Bech32m self-describing keys MUST enforce cross-algorithm rejection even when renamed & isolated
    let ed_str = fs::read_to_string(&keys.pub_path).unwrap();
    let x_str = fs::read_to_string(&keys.x25519_pub_path).unwrap();
    assert!(ed_str.starts_with("ycedpub1"));
    assert!(x_str.starts_with("ycxpub1"));
    let isolated_ed = dir.join("renamed_key_a.asc");
    let isolated_x = dir.join("renamed_key_b.asc");
    fs::write(&isolated_ed, &ed_str).unwrap();
    fs::write(&isolated_x, &x_str).unwrap();
    assert!(encrypt_file_with_key(&plain, &isolated_ed, None, None, false).is_err());
    assert!(resolve_signer_fingerprint_in_dir(isolated_x.to_str().unwrap(), &empty_ks).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
fn run_cli_decrypt_pty(
    bin: &str,
    cli_work: &Path,
    home: &Path,
    args: &[&str],
    pw: &str,
) -> (std::process::ExitStatus, String) {
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    let wait_for_pty_echo_disabled =
        |fd: libc::c_int, child: &mut std::process::Child, deadline: std::time::Instant| loop {
            let mut termios = std::mem::MaybeUninit::<libc::termios>::uninit();
            if unsafe { libc::tcgetattr(fd, termios.as_mut_ptr()) } == 0 {
                let termios = unsafe { termios.assume_init() };
                if (termios.c_lflag & libc::ECHO) == 0 {
                    return true;
                }
            }
            if std::time::Instant::now() >= deadline || matches!(child.try_wait(), Ok(Some(_))) {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };

    let mut master_fd: libc::c_int = -1;
    let mut slave_fd: libc::c_int = -1;
    let rc = unsafe {
        libc::openpty(
            &mut master_fd,
            &mut slave_fd,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0, "openpty failed");
    // Keep a parent-only FD_CLOEXEC dup of slave_fd open until after draining master so
    // macOS XNU ttyclose()->ttyflush() cannot discard unread child stderr on fast exit.
    unsafe {
        libc::fcntl(master_fd, libc::F_SETFD, libc::FD_CLOEXEC);
    }
    let slave_hold_fd = unsafe { libc::dup(slave_fd) };
    assert!(slave_hold_fd >= 0, "dup(slave_fd) failed");
    unsafe {
        libc::fcntl(slave_hold_fd, libc::F_SETFD, libc::FD_CLOEXEC);
    }
    let slave_hold = unsafe { fs::File::from_raw_fd(slave_hold_fd) };

    let slave_in = unsafe { fs::File::from_raw_fd(libc::dup(slave_fd)) };
    let slave_out = unsafe { fs::File::from_raw_fd(libc::dup(slave_fd)) };
    let slave_err = unsafe { fs::File::from_raw_fd(slave_fd) };

    let mut cmd = Command::new(bin);
    cmd.current_dir(cli_work)
        .env("HOME", home)
        .env_remove("YACRYPT_KEYSTORE")
        .args(args)
        .stdin(slave_in)
        .stdout(slave_out)
        .stderr(slave_err);
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            libc::ioctl(0, libc::TIOCSCTTY as _, 0);
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    drop(cmd);
    let mut master = unsafe { fs::File::from_raw_fd(master_fd) };
    unsafe {
        let flags = libc::fcntl(master_fd, libc::F_GETFL);
        libc::fcntl(master_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
    let mut transcript = String::new();
    let mut sent_pw = false;
    let mut buf = [0u8; 1024];
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            panic!("CLI decrypt PTY timed out; transcript:\n{}", transcript);
        }
        match master.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                transcript.push_str(&String::from_utf8_lossy(&buf[..n]));
                if !sent_pw
                    && transcript.contains("Enter private key password")
                    && wait_for_pty_echo_disabled(master.as_raw_fd(), &mut child, deadline)
                {
                    let _ = master.write_all(format!("{}\n", pw).as_bytes());
                    let _ = master.flush();
                    sent_pw = true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if let Ok(Some(_)) = child.try_wait() {
                    loop {
                        match master.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => transcript.push_str(&String::from_utf8_lossy(&buf[..n])),
                            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
            Err(_) => break,
        }
    }
    drop(slave_hold);
    (child.wait().unwrap(), transcript)
}

#[test]
fn invariant_strict_permissions_cli_defaults_and_verify_before_write_on_force() {
    use std::{os::unix::fs::PermissionsExt, process::Command};
    use yacrypt_core::keystore::{decrypt_backup_with_password, set_key_label};

    let dir = temp_test_dir("perms_cli");
    let ks = dir.join("keystore");
    let pw = "Strong-Perms-Cli-Pass-1234";
    let keys = generate_and_store_keys_in_dir(&ks, Some(pw)).unwrap();
    set_key_label(&ks, &keys.fingerprint, Some("redline")).unwrap();

    // 1. Keystore dir is 0700; private backups, labels.tsv, exported DER, encrypted & decrypted files are all 0600
    assert_eq!(fs::metadata(&ks).unwrap().permissions().mode() & 0o777, 0o700);
    for secret_file in [&keys.enc_path, &keys.x25519_enc_path, &ks.join("labels.tsv")] {
        assert_eq!(
            fs::metadata(secret_file).unwrap().permissions().mode() & 0o777,
            0o600,
            "expected 0600 on {:?}",
            secret_file
        );
    }
    let der_out = dir.join("exported_ed25519.der");
    decrypt_backup_with_password(&keys.enc_path, pw, Some(&der_out), false).unwrap();
    assert_eq!(fs::metadata(&der_out).unwrap().permissions().mode() & 0o777, 0o600);

    let plain_in = dir.join("origin.txt");
    fs::write(&plain_in, b"verified plaintext payload").unwrap();
    let signed_outcome =
        encrypt_workflow_with_new_keys(&ks, &plain_in, Some(pw), None, false).unwrap();
    assert_eq!(
        fs::metadata(&signed_outcome.encrypted_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let restored = dir.join("restored.txt");
    decrypt_workflow_with_password_in_dir(
        &ks,
        &signed_outcome.encrypted_file,
        &signed_outcome.keys.x25519_enc_path,
        pw,
        Some(&restored),
        None,
        true,
        false,
    )
    .unwrap();
    assert_eq!(fs::metadata(&restored).unwrap().permissions().mode() & 0o777, 0o600);

    // 2. Verify-Before-Write under force=true: failed signature/trust-anchor check MUST NOT clobber existing output file!
    let precious_target = dir.join("precious_existing.txt");
    fs::write(&precious_target, b"PRECIOUS_EXISTING_CONTENT_DO_NOT_TRUNCATE").unwrap();
    let unsigned_pubenc =
        encrypt_file_with_key(&plain_in, &keys.x25519_pub_path, None, None, false).unwrap();
    let err_force_unsigned = decrypt_workflow_with_password_in_dir(
        &ks,
        &unsigned_pubenc,
        &keys.x25519_enc_path,
        pw,
        Some(&precious_target),
        None,
        true,
        true, // force = true!
    );
    assert!(err_force_unsigned.is_err());
    assert_eq!(
        fs::read(&precious_target).unwrap(),
        b"PRECIOUS_EXISTING_CONTENT_DO_NOT_TRUNCATE",
        "Verify-Before-Write violated: failed signature check under force=true modified existing target!"
    );

    let wrong_anchor_err = decrypt_workflow_with_password_in_dir(
        &ks,
        &signed_outcome.encrypted_file,
        &signed_outcome.keys.x25519_enc_path,
        pw,
        Some(&precious_target),
        Some(&keys.fingerprint), // signed by signed_outcome.keys, NOT keys!
        true,
        true, // force = true!
    );
    assert!(wrong_anchor_err.is_err());
    assert_eq!(
        fs::read(&precious_target).unwrap(),
        b"PRECIOUS_EXISTING_CONTENT_DO_NOT_TRUNCATE",
        "Verify-Before-Write violated: untrusted signer under force=true modified existing target!"
    );

    // 3. CLI binary red-lines: gen-keypair rejects positional identity args (name/email),
    //    encrypt-file-with-key defaults to anonymous SCFv3 without .decrypt.txt
    let bin = env!("CARGO_BIN_EXE_yacrypt");
    let home = dir.join("cli_home");
    fs::create_dir_all(&home).unwrap();

    let reject_identity = Command::new(bin)
        .current_dir(&dir)
        .env("HOME", &home)
        .env_remove("YACRYPT_KEYSTORE")
        .args(["gen-keypair", "Alice", "alice@example.com"])
        .output()
        .unwrap();
    assert!(
        !reject_identity.status.success(),
        "CLI gen-keypair must permanently reject positional name/email arguments"
    );

    let cli_work = dir.join("cli_work");
    fs::create_dir_all(&cli_work).unwrap();
    let cli_in = cli_work.join("secret_blueprint.pdf");
    fs::write(&cli_in, b"cli default privacy check").unwrap();
    let cli_enc = Command::new(bin)
        .current_dir(&cli_work)
        .env("HOME", &home)
        .env_remove("YACRYPT_KEYSTORE")
        .args([
            "--keystore-dir",
            ks.to_str().unwrap(),
            "encrypt-file-with-key",
            "--input",
            cli_in.to_str().unwrap(),
            "--public-key",
            "redline",
        ])
        .output()
        .unwrap();
    assert!(cli_enc.status.success(), "stderr: {}", String::from_utf8_lossy(&cli_enc.stderr));
    let produced: Vec<PathBuf> = fs::read_dir(&cli_work)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p != &cli_in)
        .collect();
    assert_eq!(
        produced.len(),
        1,
        "CLI encrypt must not emit companion .decrypt.txt by default: {:?}",
        produced
    );
    assert_is_16_hex_with_ext(&produced[0], "pubenc");

    // 4. Real CLI `yacrypt decrypt` MUST enforce Ed25519 signature verification by default (without --allow-unsigned)
    //    and preserve an existing --force output target on verification failure
    #[cfg(unix)]
    {
        let (status, transcript) = run_cli_decrypt_pty(
            bin,
            &cli_work,
            &home,
            &[
                "--keystore-dir",
                ks.to_str().unwrap(),
                "decrypt",
                produced[0].to_str().unwrap(),
                "--private-key",
                "redline",
                "--force",
                "-o",
                precious_target.to_str().unwrap(),
            ],
            pw,
        );
        assert!(
            !status.success(),
            "CLI decrypt must reject unsigned .pubenc by default! transcript:\n{}",
            transcript
        );
        assert!(transcript.contains("no embedded signature"));
        assert_eq!(
            fs::read(&precious_target).unwrap(),
            b"PRECIOUS_EXISTING_CONTENT_DO_NOT_TRUNCATE"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn redline_tui_privacy_by_default_and_signature_enforcement() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use yacrypt::tui::app::{ActiveTab, ModalState, TuiApp};
    use yacrypt_core::constants::MAX_PASSWORD_LENGTH;

    let dir = temp_test_dir("redline_tui_defaults");
    let ks = dir.join("keystore");
    let work = dir.join("work");
    fs::create_dir_all(&work).unwrap();
    let _ = generate_and_store_keys_in_dir(&ks, Some("tui-redline-pass-1234")).unwrap();

    let mut app = TuiApp::new(ks.clone());

    // 1. Privacy-by-Default TUI switches must never silently downgrade
    assert!(
        app.dec_require_sig,
        "TUI Decrypt MUST enforce Ed25519 signature verification by default"
    );
    assert!(app.enc_no_instructions, "TUI Encrypt MUST skip companion .decrypt.txt by default");
    assert!(app.enc_sign_file, "TUI Encrypt MUST enable Ed25519 signing by default");
    assert!(!app.enc_force, "TUI Encrypt MUST NOT overwrite existing files by default");
    assert!(!app.dec_force, "TUI Decrypt MUST NOT overwrite existing files by default");
    assert!(
        app.enc_output_path.is_empty(),
        "TUI Encrypt output path MUST default to empty (anonymous output)"
    );
    assert_eq!(
        app.dec_signer_choice, 0,
        "TUI Decrypt signer anchor MUST default to decryption key owner"
    );
    assert!(app.dec_signer_arg.is_empty());

    // 2. Preallocated Zeroizing secret buffers must reserve >= MAX_PASSWORD_LENGTH on startup
    assert!(app.password_buf.capacity() >= MAX_PASSWORD_LENGTH);
    assert!(app.confirm_buf.capacity() >= MAX_PASSWORD_LENGTH);
    assert!(app.old_password_buf.capacity() >= MAX_PASSWORD_LENGTH);

    // 3. New keypair modal MUST default to auto-generating a high-entropy backup password
    app.handle_key_event(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE));
    assert!(
        matches!(app.modal, ModalState::NewKeypair { auto_generate: true, .. }),
        "NewKeypair modal must default to auto_generate = true, got {:?}",
        app.modal
    );
    app.modal = ModalState::None;

    // 4. Default TUI encryption output produces an anonymous <16hex>.pubenc and zero .decrypt.txt files
    let sensitive_src = work.join("confidential_board_memo.txt");
    fs::write(&sensitive_src, b"tui privacy by default redline payload").unwrap();

    app.switch_tab(ActiveTab::Encrypt);
    app.enc_input_path = sensitive_src.to_string_lossy().to_string();
    app.enc_key_choice = 2; // existing generated keypair
    app.enc_sign_file = false; // isolate output naming + no-instructions default without interactive password prompt
    app.enc_focus = 7; // Submit button
    app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));

    let produced: Vec<std::path::PathBuf> = fs::read_dir(&work)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p != &sensitive_src)
        .collect();
    assert_eq!(
        produced.len(),
        1,
        "Default TUI encrypt must emit only one anonymous .pubenc and no .decrypt.txt, got: {:?}",
        produced
    );
    assert_is_16_hex_with_ext(&produced[0], "pubenc");

    let _ = fs::remove_dir_all(&dir);
}
