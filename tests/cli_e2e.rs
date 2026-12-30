use base64::{engine::general_purpose, Engine as _};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

fn yacrypt_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_yacrypt"))
}

fn isolated_cmd(dir: &Path) -> Command {
    let home = dir.join("_test_home");
    let _ = fs::create_dir_all(&home);
    let mut cmd = Command::new(yacrypt_bin());
    cmd.current_dir(dir).env("HOME", &home).env_remove("YACRYPT_KEYSTORE");
    cmd
}

fn find_single_file_with_ext(dir: &Path, ext: &str) -> PathBuf {
    let matches: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some(ext))
        .collect();
    assert_eq!(matches.len(), 1, "expected 1 .{} file in {:?}, got {:?}", ext, dir, matches);
    matches.into_iter().next().unwrap()
}

#[test]
fn cli_gen_password_and_bounds() {
    let out = Command::new(yacrypt_bin()).arg("gen-password").output().unwrap();
    assert!(out.status.success());
    let pw = String::from_utf8(out.stdout).unwrap();
    assert_eq!(pw.trim().len(), 32);

    let out_custom =
        Command::new(yacrypt_bin()).args(["gen-password", "--length", "48"]).output().unwrap();
    assert!(out_custom.status.success());
    assert_eq!(String::from_utf8(out_custom.stdout).unwrap().trim().len(), 48);

    let out_zero =
        Command::new(yacrypt_bin()).args(["gen-password", "--length", "0"]).output().unwrap();
    assert!(!out_zero.status.success());
    let out_short =
        Command::new(yacrypt_bin()).args(["gen-password", "--length", "11"]).output().unwrap();
    assert!(!out_short.status.success(), "length < 12 should fail");
    let out_too_long =
        Command::new(yacrypt_bin()).args(["gen-password", "--length", "1025"]).output().unwrap();
    assert!(!out_too_long.status.success(), "length > 1024 should fail");
}

#[test]
fn cli_encrypt_with_key_safe_write_semantics_and_no_cleartext_filename_leak() {
    let dir = std::env::temp_dir().join(format!("yacrypt_cli_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // Generate valid X25519 public key
    let secret = StaticSecret::from([0x42u8; 32]);
    let pubkey = X25519PublicKey::from(&secret);
    let pub_path = dir.join("x25519_public_test.asc");
    fs::write(&pub_path, general_purpose::STANDARD.encode(pubkey.to_bytes())).unwrap();

    // Create input file with distinctive name to check M-3 cleartext leak & anonymous output naming
    let input_path = dir.join("confidential_salary_2026.txt");
    fs::write(&input_path, b"top secret payload").unwrap();

    let enc = isolated_cmd(&dir)
        .args([
            "encrypt-file-with-key",
            "--input",
            input_path.to_str().unwrap(),
            "--public-key",
            pub_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(enc.status.success(), "stderr: {}", String::from_utf8_lossy(&enc.stderr));
    let out_pubenc = find_single_file_with_ext(&dir, "pubenc");
    let out_fname = out_pubenc.file_name().unwrap().to_string_lossy();
    assert!(
        !out_fname.contains("confidential")
            && !out_fname.contains("salary")
            && !out_fname.contains("2026"),
        "default pubenc output filename must be anonymous, got: {}",
        out_fname
    );
    assert!(!dir.join("confidential_salary_2026.txt.pubenc").exists());

    // Verify 0600 permissions
    let mode = fs::metadata(&out_pubenc).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // M-3: Verify cleartext filename is NOT leaked in the .pubenc blob
    let raw_blob = fs::read(&out_pubenc).unwrap();
    let blob_lossy = String::from_utf8_lossy(&raw_blob);
    assert!(
        !blob_lossy.contains("confidential_salary_2026.txt"),
        "cleartext filename leaked in pubenc blob"
    );
    // M-3 复审收口（2026-10-18）：AAD 不再携带 file_sha256/id_sha256 等可被字典还原的低熵摘要
    assert!(!blob_lossy.contains("file_sha256="), "low-entropy metadata digest present in AAD");
    assert!(!blob_lossy.contains("id_sha256="), "low-entropy metadata digest present in AAD");

    // M-4(1): Default refuses to overwrite existing file
    let enc_overwrite = isolated_cmd(&dir)
        .args([
            "encrypt-file-with-key",
            "--input",
            input_path.to_str().unwrap(),
            "--public-key",
            pub_path.to_str().unwrap(),
            "--output",
            out_pubenc.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!enc_overwrite.status.success());

    // M-4(2): --force overwrites existing 0644 file AND tightens permissions to 0600
    let pre_existing_644 = dir.join("pre_existing_644.pubenc");
    fs::write(&pre_existing_644, b"old data").unwrap();
    fs::set_permissions(&pre_existing_644, fs::Permissions::from_mode(0o644)).unwrap();

    let enc_forced = isolated_cmd(&dir)
        .args([
            "encrypt-file-with-key",
            "--input",
            input_path.to_str().unwrap(),
            "--public-key",
            pub_path.to_str().unwrap(),
            "--output",
            pre_existing_644.to_str().unwrap(),
            "--force",
        ])
        .output()
        .unwrap();
    assert!(enc_forced.status.success());
    let forced_mode = fs::metadata(&pre_existing_644).unwrap().permissions().mode() & 0o777;
    assert_eq!(forced_mode, 0o600);

    // M-4(3): Symlink output is refused even with --force
    let real_target = dir.join("real_target.bin");
    fs::write(&real_target, b"DO NOT TOUCH").unwrap();
    let symlink_out = dir.join("symlink_out.pubenc");
    std::os::unix::fs::symlink(&real_target, &symlink_out).unwrap();

    let enc_symlink = isolated_cmd(&dir)
        .args([
            "encrypt-file-with-key",
            "--input",
            input_path.to_str().unwrap(),
            "--public-key",
            pub_path.to_str().unwrap(),
            "--output",
            symlink_out.to_str().unwrap(),
            "--force",
        ])
        .output()
        .unwrap();
    assert!(!enc_symlink.status.success());
    assert_eq!(fs::read(&real_target).unwrap(), b"DO NOT TOUCH");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_rejects_low_order_x25519_public_key_l1() {
    let dir = std::env::temp_dir().join(format!("yacrypt_cli_l1_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // All-zero X25519 public key (low-order point)
    let zero_pub_path = dir.join("zero_pub.asc");
    fs::write(&zero_pub_path, general_purpose::STANDARD.encode([0u8; 32])).unwrap();

    let input_path = dir.join("input.txt");
    fs::write(&input_path, b"hello").unwrap();
    let out_path = dir.join("out.pubenc");

    let res = isolated_cmd(&dir)
        .args([
            "encrypt-file-with-key",
            "--input",
            input_path.to_str().unwrap(),
            "--public-key",
            zero_pub_path.to_str().unwrap(),
            "--output",
            out_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!res.status.success());
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(stderr.contains("low-order point") || stderr.contains("non-contributory"));
    // Human-readable Display error formatting (no Rust Debug struct dump; allow preceding mlockall warning on Linux)
    assert!(
        stderr.lines().any(|line| line.starts_with("Error: ")),
        "stderr should use Display prefix: {}",
        stderr
    );
    assert!(!out_path.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_help_does_not_claim_libsodium_i2() {
    let out = Command::new(yacrypt_bin()).arg("--help").output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.to_lowercase().contains("libsodium"));
}

fn wait_for_pty_echo_disabled(
    fd: libc::c_int,
    child: &mut std::process::Child,
    deadline: std::time::Instant,
) -> bool {
    loop {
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
    }
}

/// Pure-Rust PTY helper to drive interactive `dialoguer` prompts in E2E tests (with isolated HOME)
fn run_with_pty(
    cwd: &std::path::Path,
    args: &[&str],
    prompts_and_replies: &[(&str, &str)],
) -> (i32, Option<i32>, String) {
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::{CommandExt, ExitStatusExt};

    let home = cwd.join("_test_home");
    let _ = fs::create_dir_all(&home);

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

    // On macOS (XNU), closing the last slave fd triggers ttyclose() -> ttyflush(), which
    // discards unread bytes in the PTY output queue when a short-lived child writes an
    // error and exits before the parent calls master.read(). Keeping a parent-only
    // FD_CLOEXEC dup of slave_fd open until after draining master prevents that race.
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

    let mut cmd = Command::new(yacrypt_bin());
    cmd.current_dir(cwd)
        .env("HOME", &home)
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
    drop(cmd); // closes inherited slave copies in parent; slave_hold keeps PTY queue alive

    let mut master = unsafe { fs::File::from_raw_fd(master_fd) };
    // Set non-blocking read on master_fd
    unsafe {
        let flags = libc::fcntl(master_fd, libc::F_GETFL);
        libc::fcntl(master_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
    }

    let mut transcript = String::new();
    let mut search_offset = 0usize;
    let mut prompt_idx = 0;
    let mut buf = [0u8; 1024];
    let start = std::time::Instant::now();
    let deadline = start + std::time::Duration::from_secs(60);

    loop {
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            panic!(
                "run_with_pty timed out after 60s waiting for prompt {:?}; transcript so far:\n{}",
                prompts_and_replies.get(prompt_idx),
                transcript
            );
        }
        match master.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                transcript.push_str(&String::from_utf8_lossy(&buf[..n]));
                while prompt_idx < prompts_and_replies.len() {
                    let (expected, reply) = prompts_and_replies[prompt_idx];
                    if let Some(rel_pos) = transcript[search_offset..].find(expected) {
                        search_offset += rel_pos + expected.len();
                        // 等待 dialoguer (Password/Confirm/Select) 执行完 tcsetattr(~ECHO) 再写入，避免被 TCSAFLUSH 清空
                        if wait_for_pty_echo_disabled(master.as_raw_fd(), &mut child, deadline) {
                            let _ = master.write_all(format!("{}\n", reply).as_bytes());
                            let _ = master.flush();
                        }
                        prompt_idx += 1;
                    } else {
                        break;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if let Ok(Some(_)) = child.try_wait() {
                    // Drain any remaining bytes while slave_hold keeps the PTY output queue intact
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

    let status = child.wait().unwrap();
    (status.code().unwrap_or(-1), status.signal(), transcript)
}

#[test]
#[allow(clippy::cognitive_complexity)] // 连续 PTY 端到端场景复用单密钥库夹具，避免重复 Argon2id 耗时
fn cli_full_interactive_workflow_and_attack_pocs() {
    use ed25519_dalek::SigningKey;

    let dir = std::env::temp_dir().join(format!("yacrypt_pty_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1. Encrypt signed workflow — 默认路径：无 ./keystore 时写入 ~/.yacrypt/keystore (0700)，
    //    显式 --label 仅写入本地 0600 labels.tsv，绝不进入密文或恢复说明 (M-3)
    let f2_path = dir.join("f2.txt");
    fs::write(&f2_path, b"top secret doc 2").unwrap();

    let user_pw = "pty-test-password-1";
    let (code, sig, out) = run_with_pty(
        &dir,
        &["encrypt", "f2.txt", "--label", "BobSecretAlias"],
        &[
            ("Auto-generate backup encryption password", "n"),
            ("Enter backup encryption password", user_pw),
            ("Confirm password", user_pw),
        ],
    );
    assert_eq!(sig, None);
    assert_eq!(code, 0, "encrypt failed: {}", out);
    let pw = user_pw.to_string();
    // 默认路径不得把任何口令打印到 stdout（复审 P2）
    assert!(
        !out.contains("Backup password generated:"),
        "default path must not print a backup password to stdout: {}",
        out
    );

    let fp = out
        .lines()
        .find_map(|l| l.split("Fingerprint:").nth(1).map(|s| s.trim().to_string()))
        .unwrap();
    assert_eq!(fp.len(), 64);

    let default_ks = dir.join("_test_home/.yacrypt/keystore");
    assert_eq!(
        fs::metadata(dir.join("_test_home/.yacrypt")).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(fs::metadata(&default_ks).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(
        fs::metadata(default_ks.join("labels.tsv")).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // M-3: Verify keystore private key blobs and .pubenc do NOT leak label or filename
    let ed_priv_path = default_ks.join(format!("private_{}.asc.enc", fp));
    let x_priv_path = default_ks.join(format!("x25519_private_{}.asc.enc", fp));
    let ed_priv_raw = fs::read(&ed_priv_path).unwrap();
    let ed_priv_str = String::from_utf8_lossy(&ed_priv_raw);
    assert!(!ed_priv_str.contains("BobSecretAlias"));
    assert!(
        !ed_priv_str.contains("id_sha256="),
        "low-entropy identity digest leaked in keystore blob"
    );

    let pubenc_file = find_single_file_with_ext(&dir, "pubenc");
    let pubenc_fname = pubenc_file.file_name().unwrap().to_string_lossy().into_owned();
    assert!(
        !pubenc_fname.contains("f2.txt"),
        "default pubenc output filename must be anonymous, got {}",
        pubenc_fname
    );
    assert!(
        !String::from_utf8_lossy(&fs::read(&pubenc_file).unwrap()).contains("BobSecretAlias"),
        "local label must never enter .pubenc"
    );

    // Privacy default: .decrypt.txt is NOT created unless --instructions is passed
    let default_companion = dir.join(format!("{}.decrypt.txt", pubenc_fname));
    assert!(!default_companion.exists(), "default encrypt must NOT write companion .decrypt.txt");

    // Explicit --instructions writes .decrypt.txt recording only file_name(), never local directory paths
    let explicit_pubenc = dir.join("explicit_instr.pubenc");
    let (code_instr, _, out_instr) = run_with_pty(
        &dir,
        &[
            "encrypt",
            "f2.txt",
            "--key",
            "BobSecretAlias",
            "-o",
            explicit_pubenc.to_str().unwrap(),
            "--instructions",
        ],
        &[],
    );
    assert_eq!(code_instr, 0, "encrypt --instructions failed: {}", out_instr);
    let companion_instr = dir.join("explicit_instr.pubenc.decrypt.txt");
    let companion_text = fs::read_to_string(&companion_instr).unwrap();
    assert!(companion_text.contains("explicit_instr.pubenc"));
    assert!(
        !companion_text.contains("_test_home"),
        "companion instructions leaked local directory"
    );

    // Default `decrypt` on unsigned .pubenc MUST fail unless --allow-unsigned is passed
    let unsigned_fail = dir.join("unsigned_fail_out.txt");
    let (c_unsig_fail, _, out_unsig_fail) = run_with_pty(
        &dir,
        &[
            "decrypt",
            explicit_pubenc.to_str().unwrap(),
            "--private-key",
            "BobSecretAlias",
            "-o",
            unsigned_fail.to_str().unwrap(),
        ],
        &[("Enter private key password", &pw)],
    );
    assert_ne!(c_unsig_fail, 0, "unsigned .pubenc must be rejected by default");
    assert!(out_unsig_fail.contains("no embedded signature"));
    assert!(!unsigned_fail.exists());

    let (c_unsig_ok, _, out_unsig_ok) = run_with_pty(
        &dir,
        &[
            "decrypt",
            explicit_pubenc.to_str().unwrap(),
            "--private-key",
            "BobSecretAlias",
            "--allow-unsigned",
            "-o",
            unsigned_fail.to_str().unwrap(),
        ],
        &[("Enter private key password", &pw)],
    );
    assert_eq!(c_unsig_ok, 0, "decrypt --allow-unsigned failed: {}", out_unsig_ok);
    assert_eq!(fs::read(&unsigned_fail).unwrap(), b"top secret doc 2");
    fs::remove_file(&explicit_pubenc).unwrap();
    fs::remove_file(&companion_instr).unwrap();
    fs::remove_file(&unsigned_fail).unwrap();

    // M-3 复审收口：恢复说明文件不再包含明文身份字段，但保留指纹与用法
    let instr_path = default_ks.join(format!("recovery_instructions_{}.txt", fp));
    let instr = fs::read_to_string(&instr_path).unwrap();
    assert!(!instr.contains("BobSecretAlias"));
    assert!(instr.contains(&format!("Fingerprint: {}", fp)));

    // 2. Decrypt valid signed file using local label (--private-key BobSecretAlias) -> succeeds
    let dec_out = dir.join("f2_decrypted.txt");
    let (code, sig, out_dec) = run_with_pty(
        &dir,
        &[
            "decrypt",
            pubenc_file.to_str().unwrap(),
            "--private-key",
            "BobSecretAlias",
            "--output",
            dec_out.to_str().unwrap(),
        ],
        &[("Enter private key password", &pw)],
    );
    assert_eq!(sig, None);
    assert_eq!(code, 0, "decrypt failed: {}", out_dec);
    assert!(out_dec.contains(&format!("signer fingerprint: {}", fp)));
    assert_eq!(fs::read(&dec_out).unwrap(), b"top secret doc 2");

    // 3. Verify SCFv3 outer privacy invariants (hidden signature, hidden signer fingerprint, padded size)
    //    AND verify retired SCFv1/SCFv2 containers are rejected preflight BEFORE prompting for password
    let signed_bytes = fs::read(&pubenc_file).unwrap();
    assert_eq!(&signed_bytes[..5], b"SCFv3");
    assert_eq!(signed_bytes[5], 0x00);
    assert!(signed_bytes.len() > 1024, "SCFv3 should include length-hiding padding");
    assert!(
        !String::from_utf8_lossy(&signed_bytes).contains(&fp),
        "SCFv3 must not leak signer fingerprint in outer blob"
    );
    let ed_pub_text = fs::read_to_string(default_ks.join(format!("public_{}.asc", fp))).unwrap();
    assert!(
        ed_pub_text.trim().starts_with("ycedpub1"),
        "newly generated Ed25519 .asc should use Bech32m encoding"
    );
    let ed_pub_bytes = yacrypt_core::pubkey::decode_ed25519_pubkey_str(&ed_pub_text).unwrap();
    assert!(
        !signed_bytes.windows(32).any(|w| w == ed_pub_bytes.as_slice()),
        "SCFv3 must not expose Ed25519 verifying key in plaintext"
    );

    let insp_v3 =
        isolated_cmd(&dir).args(["inspect", pubenc_file.to_str().unwrap()]).output().unwrap();
    assert!(insp_v3.status.success());
    let insp_v3_out = String::from_utf8_lossy(&insp_v3.stdout);
    assert!(insp_v3_out.contains("SCFv3 (Hybrid Public-Key Encrypted File"));
    assert!(insp_v3_out.contains("STREAM + CTX"));
    assert!(insp_v3_out.contains("Concealed inside AEAD payload"));
    assert!(insp_v3_out.contains("Enabled (Length-Hiding Random + Padme)"));
    assert!(!insp_v3_out.contains(&fp));

    // Retired SCFv1 & SCFv2 containers MUST be rejected immediately by `inspect` and `decrypt` without prompting for a password
    for (fname, magic) in [("legacy_v1.pubenc", b"SCFv1"), ("legacy_v2.pubenc", b"SCFv2")] {
        let mut retired = Vec::from(&magic[..]);
        retired.push(0x00);
        retired.extend_from_slice(&[0x11u8; 32 + 24]);
        retired.extend_from_slice(&0u16.to_be_bytes());
        retired.extend_from_slice(&32u64.to_be_bytes());
        retired.extend_from_slice(&[0x22u8; 32]);
        fs::write(dir.join(fname), &retired).unwrap();

        let leg_insp = isolated_cmd(&dir).args(["inspect", fname]).output().unwrap();
        assert!(!leg_insp.status.success(), "inspect must reject retired {}", fname);
        assert!(String::from_utf8_lossy(&leg_insp.stderr).contains("retired"));

        let leg_dec = isolated_cmd(&dir)
            .args(["decrypt", fname, "--private-key", "BobSecretAlias", "-o", "legacy_out.txt"])
            .output()
            .unwrap();
        assert!(!leg_dec.status.success(), "decrypt must reject retired {} preflight", fname);
        assert!(String::from_utf8_lossy(&leg_dec.stderr).contains("retired"));
        assert!(!dir.join("legacy_out.txt").exists());
    }

    // 4. H-1 PoC (poc_forge on SCFv3): Attacker knows ONLY victim's X25519 public key and signs SCFv3 with attacker's Ed25519 key -> MUST REJECT!
    let x_pub_text =
        fs::read_to_string(default_ks.join(format!("x25519_public_{}.asc", fp))).unwrap();
    assert!(
        x_pub_text.trim().starts_with("ycxpub1"),
        "newly generated X25519 .asc should use Bech32m encoding"
    );
    let victim_pub_bytes: [u8; 32] =
        yacrypt_core::pubkey::decode_x25519_pubkey_str(&x_pub_text).unwrap();

    let attacker_sk = SigningKey::from_bytes(&[0x77u8; 32]);
    let forged_plain = dir.join("forged_src.txt");
    fs::write(&forged_plain, b"FORGED CONTENT: attacker payload").unwrap();
    yacrypt_core::file_ops::encrypt_file_with_pubkey_bytes(
        &forged_plain,
        &victim_pub_bytes,
        &[],
        Some(&dir.join("forged.pubenc")),
        Some(&attacker_sk),
        false,
    )
    .unwrap();

    let (code_forge, sig_forge, out_forge) = run_with_pty(
        &dir,
        &["decrypt", "forged.pubenc", "--private-key", x_priv_path.to_str().unwrap()],
        &[("Enter private key password", &pw)],
    );
    assert_eq!(sig_forge, None);
    assert_ne!(code_forge, 0, "forged file must be rejected: {}", out_forge);
    assert!(out_forge.contains("untrusted signer fingerprint"));
    assert!(!dir.join("forged").exists());

    // 5. M-2(a) & M-2(b): Malformed nonce_len=23 and SCFv3 absurd frame_len=u32::MAX must exit cleanly with code != 0 and NO signal/abort
    let mut bad_nonce = Vec::new();
    bad_nonce.extend_from_slice(b"SGPGv1");
    bad_nonce.extend_from_slice(&256u32.to_be_bytes());
    bad_nonce.extend_from_slice(&1u32.to_be_bytes());
    bad_nonce.extend_from_slice(&1u32.to_be_bytes());
    bad_nonce.push(16);
    bad_nonce.extend_from_slice(&[0u8; 16]);
    bad_nonce.push(23);
    bad_nonce.extend_from_slice(&[0u8; 23]);
    bad_nonce.extend_from_slice(&0u16.to_be_bytes());
    bad_nonce.extend_from_slice(&40u64.to_be_bytes());
    bad_nonce.extend_from_slice(&[0u8; 40]);
    fs::write(dir.join("bad_nonce.enc"), &bad_nonce).unwrap();

    let (code_bn, sig_bn, out_bn) = run_with_pty(
        &dir,
        &["decrypt-private-key", "bad_nonce.enc", "-o", "bn.der"],
        &[("Enter backup password", "anypassword123")],
    );
    assert_eq!(sig_bn, None, "process panicked/aborted on bad_nonce.enc: {}", out_bn);
    assert_ne!(code_bn, 0);

    let mut bad_frame = Vec::new();
    bad_frame.extend_from_slice(b"SCFv3\x00");
    bad_frame.extend_from_slice(&[0u8; 32]);
    bad_frame.extend_from_slice(&[0u8; 15]);
    bad_frame.extend_from_slice(&0u16.to_be_bytes());
    bad_frame.push(0x00);
    bad_frame.extend_from_slice(&u32::MAX.to_be_bytes());
    bad_frame.extend_from_slice(&[0u8; 80]);
    fs::write(dir.join("bad_ctlen.pubenc"), &bad_frame).unwrap();

    let (code_bc, sig_bc, out_bc) = run_with_pty(
        &dir,
        &["decrypt", "bad_ctlen.pubenc", "--private-key", x_priv_path.to_str().unwrap()],
        &[("Enter private key password", &pw)],
    );
    assert_eq!(sig_bc, None, "process panicked/aborted on bad_ctlen.pubenc: {}", out_bc);
    assert_ne!(code_bc, 0);

    // 6. L-5 & Phase 3.1: decrypt-private-key rejects X25519 key backup, accepts Ed25519 key backup and defaults to keystore .der (not CWD / .asc.der)
    assert_decrypt_private_key_cli_export(&dir, &x_priv_path, &ed_priv_path, &fp, &pw);

    let _ = fs::remove_dir_all(&dir);
}

fn assert_decrypt_private_key_cli_export(
    dir: &Path,
    x_priv_path: &Path,
    ed_priv_path: &Path,
    fp: &str,
    pw: &str,
) {
    let (code_l5_bad, sig_l5_bad, out_l5_bad) = run_with_pty(
        dir,
        &["decrypt-private-key", x_priv_path.to_str().unwrap(), "-o", "x.der"],
        &[("Enter backup password", pw)],
    );
    assert_eq!(sig_l5_bad, None);
    assert_ne!(code_l5_bad, 0);
    assert!(out_l5_bad.contains("Cannot export 'x25519' key as PKCS#8 DER"));
    assert!(!dir.join("x.der").exists());

    let (code_l5_ok, sig_l5_ok, out_l5_ok) = run_with_pty(
        dir,
        &["decrypt-private-key", ed_priv_path.to_str().unwrap()],
        &[("Enter backup password", pw)],
    );
    assert_eq!(sig_l5_ok, None);
    assert_eq!(code_l5_ok, 0);
    let expected_der = ed_priv_path.parent().unwrap().join(format!("private_{}.der", fp));
    assert!(
        expected_der.exists(),
        "default .der must land beside the encrypted key backup in keystore"
    );
    assert!(
        !dir.join(format!("private_{}.der", fp)).exists(),
        "default .der must NOT leak unencrypted private key into CWD"
    );
    assert!(!ed_priv_path.parent().unwrap().join(format!("private_{}.asc.der", fp)).exists());
    assert!(
        out_l5_ok.contains("⏳ Deriving key (Argon2id)"),
        "decrypt-private-key must render Argon2id progress feedback on TTY stderr: {}",
        out_l5_ok
    );
    assert!(
        out_l5_ok.contains("SENSITIVE PLAINTEXT PRIVATE KEY"),
        "decrypt-private-key must warn that output is an unencrypted plaintext private key: {}",
        out_l5_ok
    );
}

#[test]
fn cli_encrypt_failure_rolls_back_fresh_keypair_and_preflight_blocks_early() {
    let dir = std::env::temp_dir().join(format!("yacrypt_rollback_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    // Planting an untrusted ./keystore in CWD MUST NOT hijack ~/.yacrypt/keystore!
    fs::create_dir_all(dir.join("keystore")).unwrap();
    fs::write(dir.join("f.txt"), b"rollback test").unwrap();
    let home_ks = dir.join("_test_home").join(".yacrypt").join("keystore");

    // 1. 第一次运行（默认自动生成强口令：直接回车确认默认 true）：成功，写入 ~/.yacrypt/keystore（CWD ./keystore 保持为空）
    let (code1, sig1, out1) = run_with_pty(
        &dir,
        &["encrypt", "f.txt"],
        &[("Auto-generate backup encryption password", "")],
    );
    assert_eq!(sig1, None);
    assert_eq!(code1, 0, "first encrypt failed: {}", out1);
    assert!(out1.contains("Backup password generated:"));
    assert_eq!(
        fs::read_dir(dir.join("keystore")).unwrap().count(),
        0,
        "untrusted CWD ./keystore must never be used implicitly"
    );
    let count1 = fs::read_dir(&home_ks).unwrap().count();
    assert_eq!(count1, 5);
    let first_pubenc = find_single_file_with_ext(&dir, "pubenc");

    // 2. 前置冲突预检（Phase 0.4）：指定已存在目标且无 --force 时，必须在提示口令与生成密钥前立即报错拦截！
    let preflight_conflict = isolated_cmd(&dir)
        .args(["encrypt", "f.txt", "-o", first_pubenc.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!preflight_conflict.status.success());
    assert!(String::from_utf8_lossy(&preflight_conflict.stderr).contains("already exists"));
    assert_eq!(fs::read_dir(&home_ks).unwrap().count(), count1);

    // 3a. 前置父目录存在性预检：目标输出父目录不存在时，必须在提示口令与生成密钥之前立即失败！
    let missing_parent_preflight = isolated_cmd(&dir)
        .args(["encrypt", "f.txt", "--label", "transient-key", "-o", "missing_dir/out.pubenc"])
        .output()
        .unwrap();
    assert!(!missing_parent_preflight.status.success());
    assert!(
        String::from_utf8_lossy(&missing_parent_preflight.stderr)
            .contains("Output directory does not exist"),
        "stderr: {}",
        String::from_utf8_lossy(&missing_parent_preflight.stderr)
    );
    assert_eq!(fs::read_dir(&home_ks).unwrap().count(), count1);

    // 3b. 步骤 2 失败回滚：目标输出目录存在但只读（0555，通过父目录存在性预检，但在步骤 2 落盘时失败），新生成的密钥与 label 均回滚
    if unsafe { libc::geteuid() } != 0 {
        use std::os::unix::fs::PermissionsExt;
        let ro_dir = dir.join("readonly_out_dir");
        fs::create_dir_all(&ro_dir).unwrap();
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();

        let (code2, sig2, out2) = run_with_pty(
            &dir,
            &[
                "encrypt",
                "f.txt",
                "--label",
                "transient-key",
                "-o",
                ro_dir.join("out.pubenc").to_str().unwrap(),
            ],
            &[("Auto-generate backup encryption password", "y")],
        );
        let _ = fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700));
        assert_eq!(sig2, None);
        assert_ne!(code2, 0, "second encrypt should fail: {}", out2);
        assert!(out2.contains("rolled back"), "rollback note missing: {}", out2);
        let count2 = fs::read_dir(&home_ks).unwrap().count();
        assert_eq!(count2, count1, "fresh keypair files or labels.tsv were not rolled back");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_inspect_key_list_and_symmetric_mode() {
    let dir = std::env::temp_dir().join(format!("yacrypt_sym_inspect_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    // Plant an attacker CWD ./keystore AND a rogue CWD directory named "alice-main" to prove neither hijacks ~/.yacrypt/keystore or label resolution
    let rogue_cwd_ks = dir.join("keystore");
    fs::create_dir_all(&rogue_cwd_ks).unwrap();
    let attacker = yacrypt_core::keystore::generate_and_store_keys_with_label(
        &rogue_cwd_ks,
        Some("attacker-pass-1234"),
        Some("alice-main"),
    )
    .unwrap();
    fs::create_dir_all(dir.join("alice-main")).unwrap();

    // 1. Symmetric encrypt (-c)
    fs::write(dir.join("notes.txt"), b"symmetric payload 2026").unwrap();
    let sym_pw = "sym-pass-12345";
    let (code_enc, sig_enc, out_enc) = run_with_pty(
        &dir,
        &["encrypt", "notes.txt", "-c"],
        &[("Enter encryption password", sym_pw), ("Confirm password", sym_pw)],
    );
    assert_eq!(sig_enc, None);
    assert_eq!(code_enc, 0, "symmetric encrypt failed: {}", out_enc);
    let sym_enc_file = find_single_file_with_ext(&dir, "enc");
    assert!(
        !sym_enc_file.file_name().unwrap().to_string_lossy().contains("notes.txt"),
        "default symmetric output must be anonymous, got {:?}",
        sym_enc_file
    );

    // 2. Inspect symmetric file (passwordless) & verify SGPGv3 length padding + STREAM + CTX
    assert!(fs::metadata(&sym_enc_file).unwrap().len() > 1024);
    let out_insp =
        isolated_cmd(&dir).args(["inspect", sym_enc_file.to_str().unwrap()]).output().unwrap();
    assert!(out_insp.status.success(), "inspect failed: {:?}", out_insp);
    let insp_stdout = String::from_utf8_lossy(&out_insp.stdout);
    for expected in [
        "SGPGv3 (Password-Based Encrypted Container)",
        "STREAM + CTX",
        "Symmetric Password-Encrypted File (type=file)",
        "Enabled (Length-Hiding Random + Padme)",
    ] {
        assert!(insp_stdout.contains(expected), "missing '{}' in:\n{}", expected, insp_stdout);
    }

    // 3. Auto-detect symmetric decrypt via `yacrypt decrypt <anon>.enc` (without --private-key)
    let (code_dec, sig_dec, out_dec) = run_with_pty(
        &dir,
        &["decrypt", sym_enc_file.to_str().unwrap(), "-o", "notes_recovered.txt"],
        &[("Enter decryption password", sym_pw)],
    );
    assert_eq!(sig_dec, None);
    assert_eq!(code_dec, 0, "symmetric decrypt failed: {}", out_dec);
    assert_eq!(fs::read(dir.join("notes_recovered.txt")).unwrap(), b"symmetric payload 2026");

    // 3b. Retired unpadded SGPGv1 symmetric file (type=file) MUST be rejected preflight by both `inspect` and `decrypt`
    let legacy_salt = [0x61u8; 16];
    let legacy_nonce = [0x72u8; 24];
    let legacy_k = yacrypt_core::crypto::derive_key(sym_pw, &legacy_salt, 256, 1, 1).unwrap();
    let legacy_ct = yacrypt_core::crypto::encrypt_with_aad(
        &legacy_k,
        &legacy_nonce,
        b"legacy sgpgv1 doc",
        b"type=file",
    )
    .unwrap();
    let legacy_blob = yacrypt_core::crypto::pack_encrypted_blob(
        256,
        1,
        1,
        &legacy_salt,
        &legacy_nonce,
        b"type=file",
        &legacy_ct,
    )
    .unwrap();
    fs::write(dir.join("legacy_sym.enc"), &legacy_blob).unwrap();
    let leg_insp = isolated_cmd(&dir).args(["inspect", "legacy_sym.enc"]).output().unwrap();
    assert!(!leg_insp.status.success(), "inspect must reject retired SGPGv1 type=file");
    assert!(String::from_utf8_lossy(&leg_insp.stderr).contains("retired"));
    let leg_dec = isolated_cmd(&dir)
        .args(["decrypt", "legacy_sym.enc", "-o", "legacy_sym_recovered.txt"])
        .output()
        .unwrap();
    assert!(!leg_dec.status.success(), "decrypt must reject retired SGPGv1 type=file preflight");
    assert!(String::from_utf8_lossy(&leg_dec.stderr).contains("retired"));
    assert!(!dir.join("legacy_sym_recovered.txt").exists());

    // 4. Generate a keypair with --label and verify `key-list`
    let (code_kp, sig_kp, out_kp) = run_with_pty(
        &dir,
        &["gen-keypair", "--label", "alice-main"],
        &[("Auto-generate backup encryption password", "y")],
    );
    assert_eq!(sig_kp, None);
    assert_eq!(code_kp, 0, "gen-keypair failed: {}", out_kp);

    let out_kl = isolated_cmd(&dir).args(["key-list"]).output().unwrap();
    assert!(out_kl.status.success(), "key-list failed: {:?}", out_kl);
    let kl_stdout = String::from_utf8_lossy(&out_kl.stdout);
    assert!(kl_stdout.contains("1 keypair(s) found"));
    assert!(kl_stdout.contains("[alice-main]"));
    assert!(!kl_stdout.contains(&attacker.fingerprint), "CWD ./keystore hijacked key-list!");
    assert!(kl_stdout.contains("pub=✅ priv=✅"));

    // Encrypting to label "alice-main" works even though a directory "./alice-main" exists in CWD!
    let enc_by_lbl = isolated_cmd(&dir)
        .args(["encrypt", "notes.txt", "--key", "alice-main", "-o", "lbl_out.pubenc"])
        .output()
        .unwrap();
    assert!(
        enc_by_lbl.status.success(),
        "CWD directory './alice-main' shadowed keyring label: {}",
        String::from_utf8_lossy(&enc_by_lbl.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::cognitive_complexity)] // 连续 CLI 护栏场景复用单密钥库夹具，避免重复 Argon2id 耗时
fn cli_phase0_to_phase3_guardrails_bundles_password_rotation_and_completions() {
    let dir = std::env::temp_dir().join(format!("yacrypt_phase0_3_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let alice_ks = dir.join("alice_ks");
    let bob_ks = dir.join("bob_ks");
    let pw1 = "alice-pass-12345";
    let pw2 = "alice-rotated-67890";
    let bob_pw = "bob-pass-1234567";

    // 1. Non-TTY no-arg invocation prints Help and exits 0; explicit `tui` on non-TTY exits != 0
    let no_arg = isolated_cmd(&dir).output().unwrap();
    assert!(no_arg.status.success(), "non-TTY no-arg should print help and exit 0");
    assert!(String::from_utf8_lossy(&no_arg.stdout).contains("Usage:"));

    let explicit_tui = isolated_cmd(&dir).arg("tui").output().unwrap();
    assert!(!explicit_tui.status.success());
    assert!(String::from_utf8_lossy(&explicit_tui.stderr).contains("requires a terminal"));

    // 2. Shell completions generate valid scripts (syntax-checked via bash -n / zsh -n)
    for (sh, checker) in [
        ("bash", Some("/bin/bash")),
        ("zsh", Some("/bin/zsh")),
        ("fish", None),
        ("powershell", None),
    ] {
        let comp = isolated_cmd(&dir).args(["completions", sh]).output().unwrap();
        assert!(comp.status.success(), "completions {} failed", sh);
        assert!(!comp.stdout.is_empty());
        if let Some(bin) = checker {
            if Path::new(bin).exists() {
                let script_path = dir.join(format!("comp.{}", sh));
                fs::write(&script_path, &comp.stdout).unwrap();
                let check = Command::new(bin).arg("-n").arg(&script_path).output().unwrap();
                assert!(
                    check.status.success(),
                    "{} -n failed: {}",
                    bin,
                    String::from_utf8_lossy(&check.stderr)
                );
            }
        }
    }

    // 3. Phase 0.5: Bare extra positional args on `encrypt` are rejected (no silent filename swallowing)
    fs::write(dir.join("a.txt"), b"doc a").unwrap();
    fs::write(dir.join("b.txt"), b"doc b").unwrap();
    let multi_pos = isolated_cmd(&dir).args(["encrypt", "a.txt", "b.txt"]).output().unwrap();
    assert!(!multi_pos.status.success());

    // 4. Generate Alice & Bob keypairs in separate --keystore-dir directories
    let (c_a, _, out_a) = run_with_pty(
        &dir,
        &["--keystore-dir", alice_ks.to_str().unwrap(), "gen-keypair", "--label", "self"],
        &[
            ("Auto-generate backup encryption password", "n"),
            ("Enter backup encryption password", pw1),
            ("Confirm password", pw1),
        ],
    );
    assert_eq!(c_a, 0, "alice gen-keypair failed: {}", out_a);
    let alice_fp = out_a
        .lines()
        .find_map(|l| l.split("Fingerprint:").nth(1).map(|s| s.trim().to_string()))
        .unwrap();

    let (c_b, _, out_b) = run_with_pty(
        &dir,
        &["--keystore-dir", bob_ks.to_str().unwrap(), "gen-keypair", "--label", "self"],
        &[
            ("Auto-generate backup encryption password", "n"),
            ("Enter backup encryption password", bob_pw),
            ("Confirm password", bob_pw),
        ],
    );
    assert_eq!(c_b, 0, "bob gen-keypair failed: {}", out_b);
    let bob_fp = out_b
        .lines()
        .find_map(|l| l.split("Fingerprint:").nth(1).map(|s| s.trim().to_string()))
        .unwrap();

    // 5. Phase 0.1 & Phase 1.4: Algorithm swap guardrails & SGPGv1 key-backup zero-password routing
    let alice_ed_pub = alice_ks.join(format!("public_{}.asc", alice_fp));
    let alice_x_pub = alice_ks.join(format!("x25519_public_{}.asc", alice_fp));
    let alice_ed_priv = alice_ks.join(format!("private_{}.asc.enc", alice_fp));

    let bad_enc = isolated_cmd(&dir)
        .args(["encrypt", "a.txt", "--key", alice_ed_pub.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad_enc.status.success());
    let bad_enc_err = String::from_utf8_lossy(&bad_enc.stderr);
    assert!(bad_enc_err.contains("Ed25519 signing public key"));
    assert!(bad_enc_err.contains("x25519_public_"));

    // Same-inode overwrite blocked BEFORE prompting even with --force
    let same_ino = isolated_cmd(&dir)
        .args([
            "encrypt",
            "a.txt",
            "--key",
            alice_x_pub.to_str().unwrap(),
            "-o",
            "a.txt",
            "--force",
        ])
        .output()
        .unwrap();
    assert!(!same_ino.status.success());
    assert!(String::from_utf8_lossy(&same_ino.stderr).contains("same file inode"));
    assert_eq!(fs::read(dir.join("a.txt")).unwrap(), b"doc a");

    // Passing SGPGv1 private key backup to `decrypt` fails immediately WITHOUT password prompt
    let sgpg_priv =
        isolated_cmd(&dir).args(["decrypt", alice_ed_priv.to_str().unwrap()]).output().unwrap();
    assert!(!sgpg_priv.status.success());
    assert!(String::from_utf8_lossy(&sgpg_priv.stderr).contains("decrypt-private-key"));

    // 6. Phase 2.2: key-export / key-import (with self-signature verification) + cross-user signed encrypt/decrypt + --no-instructions
    let bob_bundle = dir.join("bob.bundle.asc");
    let (c_exp, _, out_exp) = run_with_pty(
        &dir,
        &[
            "--keystore-dir",
            bob_ks.to_str().unwrap(),
            "key-export",
            "self",
            "-o",
            bob_bundle.to_str().unwrap(),
        ],
        &[("Enter Ed25519 signing key password", bob_pw)],
    );
    assert_eq!(c_exp, 0, "key-export failed: {}", out_exp);

    // Tampered bundle is rejected by key-import
    let tampered_bundle = dir.join("bob_tampered.bundle.asc");
    let bundle_str = fs::read_to_string(&bob_bundle).unwrap();
    let tampered_str = bundle_str.replacen("x25519_pub=", "x25519_pub=AAAA", 1);
    fs::write(&tampered_bundle, tampered_str).unwrap();
    let bad_imp = isolated_cmd(&dir)
        .args([
            "--keystore-dir",
            alice_ks.to_str().unwrap(),
            "key-import",
            tampered_bundle.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_imp.status.success());

    // Valid import of Bob into Alice's keystore, and Alice into Bob's keystore
    let ok_imp_bob = isolated_cmd(&dir)
        .args([
            "--keystore-dir",
            alice_ks.to_str().unwrap(),
            "key-import",
            bob_bundle.to_str().unwrap(),
            "--label",
            "bob",
        ])
        .output()
        .unwrap();
    assert!(ok_imp_bob.status.success());

    let alice_bundle = dir.join("alice.bundle.asc");
    let (c_exp_a, _, _) = run_with_pty(
        &dir,
        &[
            "--keystore-dir",
            alice_ks.to_str().unwrap(),
            "key-export",
            &alice_fp[..16],
            "-o",
            alice_bundle.to_str().unwrap(),
        ],
        &[("Enter Ed25519 signing key password", pw1)],
    );
    assert_eq!(c_exp_a, 0);
    let ok_imp_alice = isolated_cmd(&dir)
        .args([
            "--keystore-dir",
            bob_ks.to_str().unwrap(),
            "key-import",
            alice_bundle.to_str().unwrap(),
            "--label",
            "alice",
        ])
        .output()
        .unwrap();
    assert!(ok_imp_alice.status.success());

    // Alice encrypts report.pdf TO bob, SIGNED BY self (default: anonymous output + no .decrypt.txt)
    fs::write(dir.join("report.pdf"), b"Q4 financial report").unwrap();
    let (c_enc_ab, _, out_enc_ab) = run_with_pty(
        &dir,
        &[
            "--keystore-dir",
            alice_ks.to_str().unwrap(),
            "encrypt",
            "report.pdf",
            "--key",
            "bob",
            "--sign-key",
            "self",
        ],
        &[("Enter signing private key password", pw1)],
    );
    assert_eq!(c_enc_ab, 0, "cross-user encrypt failed: {}", out_enc_ab);
    let anon_pubenc = find_single_file_with_ext(&dir, "pubenc");
    let anon_fname = anon_pubenc.file_name().unwrap().to_string_lossy().into_owned();
    assert!(!anon_fname.contains("report.pdf"), "default output leaked filename: {}", anon_fname);
    assert!(
        !dir.join(format!("{}.decrypt.txt", anon_fname)).exists(),
        "default encrypt must skip .decrypt.txt"
    );

    // Binary privacy & length-hiding checks on signed SCFv3 pubenc:
    // outer header must not expose Alice's Ed25519 pubkey/fingerprint or 19-byte exact length
    let raw_pubenc = fs::read(&anon_pubenc).unwrap();
    assert!(raw_pubenc.starts_with(b"SCFv3\x00"));
    assert!(
        raw_pubenc.len() > 1024,
        "expected padded SCFv3 > 1024 bytes, got {}",
        raw_pubenc.len()
    );
    let alice_vk_bytes = yacrypt_core::pubkey::decode_ed25519_pubkey_str(
        &fs::read_to_string(&alice_ed_pub).unwrap(),
    )
    .unwrap();
    assert_eq!(alice_vk_bytes.len(), 32);
    assert!(!raw_pubenc.windows(32).any(|w| w == alice_vk_bytes.as_slice()));
    assert!(!String::from_utf8_lossy(&raw_pubenc).to_ascii_uppercase().contains(&alice_fp));

    let insp_ab = isolated_cmd(&dir)
        .args([
            "--keystore-dir",
            bob_ks.to_str().unwrap(),
            "inspect",
            anon_pubenc.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(insp_ab.status.success(), "inspect failed: {:?}", insp_ab);
    let insp_ab_out = String::from_utf8_lossy(&insp_ab.stdout);
    assert!(insp_ab_out.contains("SCFv3"));
    assert!(insp_ab_out.contains("Concealed inside AEAD payload"));
    assert!(insp_ab_out.contains("Enabled (Length-Hiding Random + Padme)"));
    assert!(!insp_ab_out.to_ascii_uppercase().contains(&alice_fp));

    // Passing X25519 pubkey as --signer is rejected BEFORE prompting for Bob's decryption password
    fs::remove_file(dir.join("report.pdf")).unwrap();
    let bob_x_pub_in_ks = bob_ks.join(format!("x25519_public_{}.asc", alice_fp));
    let bad_signer = isolated_cmd(&dir)
        .args([
            "--keystore-dir",
            bob_ks.to_str().unwrap(),
            "decrypt",
            anon_pubenc.to_str().unwrap(),
            "--private-key",
            "self",
            "--signer",
            bob_x_pub_in_ks.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_signer.status.success());
    assert!(
        String::from_utf8_lossy(&bad_signer.stderr).contains("X25519 encryption public key"),
        "stderr was: {}",
        String::from_utf8_lossy(&bad_signer.stderr)
    );
    assert!(!dir.join("report.pdf").exists());

    // Rotate Bob's password via `change-key-password`
    let (c_rot, _, out_rot) = run_with_pty(
        &dir,
        &["--keystore-dir", bob_ks.to_str().unwrap(), "change-key-password", &bob_fp[..16]],
        &[
            ("Enter current password", bob_pw),
            ("Enter new backup password", pw2),
            ("Confirm password", pw2),
        ],
    );
    assert_eq!(c_rot, 0, "change-key-password failed: {}", out_rot);

    // Bob decrypts anon_pubenc (using rotated password pw2, --private-key self, --signer alice, -o report.pdf) -> restores report.pdf!
    let (c_dec_ba, _, out_dec_ba) = run_with_pty(
        &dir,
        &[
            "--keystore-dir",
            bob_ks.to_str().unwrap(),
            "decrypt",
            anon_pubenc.to_str().unwrap(),
            "--private-key",
            "self",
            "--signer",
            "alice",
            "-o",
            "report.pdf",
        ],
        &[("Enter private key password", pw2)],
    );
    assert_eq!(c_dec_ba, 0, "cross-user decrypt failed: {}", out_dec_ba);
    assert_eq!(fs::read(dir.join("report.pdf")).unwrap(), b"Q4 financial report");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::cognitive_complexity)] // 连续交互选钥与安全回归场景复用单密钥库夹具，避免重复 Argon2id 耗时
fn cli_interactive_select_picker_security_bypasses_fifo_and_completions() {
    let dir = std::env::temp_dir().join(format!("yacrypt_picker_sec_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let ks = dir.join("ks");
    fs::create_dir_all(&ks).unwrap();

    // 1. Empty keystore on interactive PTY `key-export` fails cleanly without hanging
    let (c_empty, sig_empty, out_empty) = run_with_pty(
        &dir,
        &["--keystore-dir", ks.to_str().unwrap(), "key-export", "-o", "unused.bundle.asc"],
        &[],
    );
    assert_eq!(sig_empty, None);
    assert_ne!(c_empty, 0);
    assert!(out_empty.contains("No signable keypair"), "unexpected output: {}", out_empty);

    // 2. Multi-byte UTF-8 <12-char password ("🔑🔑🔑" = 3 chars, 12 bytes) is rejected on PTY
    //    IMMEDIATELY before prompting for confirmation, then re-prompted and accepted with a valid 12-char password
    let pw_alpha = "alpha-pass-1234";
    let pw_beta = "beta-pass-56789";
    let (c_utf8, sig_utf8, out_utf8) = run_with_pty(
        &dir,
        &["--keystore-dir", ks.to_str().unwrap(), "gen-keypair", "--label", "alpha"],
        &[
            ("Auto-generate backup encryption password", "n"),
            ("Enter backup encryption password", "🔑🔑🔑"),
            ("Password too short; must be >= 12 chars", pw_alpha),
            ("Confirm password", pw_alpha),
        ],
    );
    assert_eq!(sig_utf8, None);
    assert_eq!(c_utf8, 0, "gen-keypair alpha failed: {}", out_utf8);

    let (c_beta, sig_beta, out_beta) = run_with_pty(
        &dir,
        &["--keystore-dir", ks.to_str().unwrap(), "gen-keypair", "--label", "beta"],
        &[
            ("Auto-generate backup encryption password", "n"),
            ("Enter backup encryption password", pw_beta),
            ("Confirm password", pw_beta),
        ],
    );
    assert_eq!(sig_beta, None);
    assert_eq!(c_beta, 0, "gen-keypair beta failed: {}", out_beta);

    // Determine sorted order in `scan_keystore` via `key-list`
    let kl = isolated_cmd(&dir)
        .args(["--keystore-dir", ks.to_str().unwrap(), "key-list"])
        .output()
        .unwrap();
    let kl_str = String::from_utf8_lossy(&kl.stdout);
    let alpha_pos = kl_str.find("[alpha]").expect("alpha in key-list");
    let beta_pos = kl_str.find("[beta]").expect("beta in key-list");
    let (idx0_label, idx0_pw, _idx1_label, idx1_pw) = if alpha_pos < beta_pos {
        ("alpha", pw_alpha, "beta", pw_beta)
    } else {
        ("beta", pw_beta, "alpha", pw_alpha)
    };

    // 3. `encrypt <file> --sign-key <key>` WITHOUT `--key` MUST be rejected by Clap (`requires = "key"`)
    fs::write(dir.join("msg.txt"), b"interactive picker payload").unwrap();
    let sign_without_key = isolated_cmd(&dir)
        .args(["--keystore-dir", ks.to_str().unwrap(), "encrypt", "msg.txt", "--sign-key", "alpha"])
        .output()
        .unwrap();
    assert!(
        !sign_without_key.status.success(),
        "--sign-key without --key must fail instead of silently generating a new keypair"
    );
    assert!(!dir.join("msg.txt.pubenc").exists());

    // 4. Real PTY `dialoguer::Select` navigation:
    //    - `encrypt msg.txt --key --sign-key` (omitting values on both flags!)
    //      Recipient picker: send Down arrow (`\x1b[B`) -> selects index 1
    //      Signing picker: send empty (`""` -> Enter) -> selects index 0
    let (c_pick_enc, sig_pick_enc, out_pick_enc) = run_with_pty(
        &dir,
        &["--keystore-dir", ks.to_str().unwrap(), "encrypt", "msg.txt", "--key", "--sign-key"],
        &[
            ("Select recipient X25519 public key", "\x1b[B"),
            ("Select own Ed25519 signing key", ""),
            ("Enter signing private key password", idx0_pw),
        ],
    );
    assert_eq!(sig_pick_enc, None);
    assert_eq!(c_pick_enc, 0, "PTY picker encrypt failed: {}", out_pick_enc);
    let msg_pubenc = find_single_file_with_ext(&dir, "pubenc");

    //    - `decrypt <msg_pubenc> --signer <idx0_label> -o msg_dec.txt` (signature required by default)
    //      Omitting `--private-key` launches `dialoguer::Select`: send Down arrow (`\x1b[B`) -> selects index 1!
    let (c_pick_dec, sig_pick_dec, out_pick_dec) = run_with_pty(
        &dir,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "decrypt",
            msg_pubenc.to_str().unwrap(),
            "--signer",
            idx0_label,
            "-o",
            "msg_dec.txt",
        ],
        &[
            ("Select X25519 decryption private key", "\x1b[B"),
            ("Enter private key password", idx1_pw),
        ],
    );
    assert_eq!(sig_pick_dec, None);
    assert_eq!(c_pick_dec, 0, "PTY picker decrypt failed: {}", out_pick_dec);
    assert_eq!(fs::read(dir.join("msg_dec.txt")).unwrap(), b"interactive picker payload");

    //    - `key-export -o picked.bundle.asc` (omitting key!) launches `dialoguer::Select`: index 0
    let (c_pick_exp, sig_pick_exp, out_pick_exp) = run_with_pty(
        &dir,
        &["--keystore-dir", ks.to_str().unwrap(), "key-export", "-o", "picked.bundle.asc"],
        &[
            ("Select own keypair to export signed public key bundle", ""),
            ("Enter Ed25519 signing key password", idx0_pw),
        ],
    );
    assert_eq!(sig_pick_exp, None);
    assert_eq!(c_pick_exp, 0, "PTY picker key-export failed: {}", out_pick_exp);
    assert!(dir.join("picked.bundle.asc").exists());

    // 5. Security regression: symmetric `SGPGv2` (`type=file`) MUST reject `--require-signature` and `--signer`
    //    BEFORE prompting for password and MUST NOT write unsigned plaintext
    fs::write(dir.join("sym.txt"), b"unsigned symmetric data").unwrap();
    let sym_pw = "symmetric-pass-123";
    let (c_sym, _, out_sym) = run_with_pty(
        &dir,
        &["encrypt", "sym.txt", "-c"],
        &[("Enter encryption password", sym_pw), ("Confirm password", sym_pw)],
    );
    assert_eq!(c_sym, 0, "sym encrypt failed: {}", out_sym);
    let sym_enc = find_single_file_with_ext(&dir, "enc");

    let bypass_req_sig = isolated_cmd(&dir)
        .args(["decrypt", sym_enc.to_str().unwrap(), "--require-signature", "-o", "leak_req.txt"])
        .output()
        .unwrap();
    assert!(
        !bypass_req_sig.status.success(),
        "symmetric decrypt with --require-signature MUST fail!"
    );
    assert!(
        String::from_utf8_lossy(&bypass_req_sig.stderr).contains("no Ed25519 signature"),
        "stderr was: {}",
        String::from_utf8_lossy(&bypass_req_sig.stderr)
    );
    assert!(!dir.join("leak_req.txt").exists());

    let bypass_signer = isolated_cmd(&dir)
        .args([
            "--keystore-dir",
            ks.to_str().unwrap(),
            "decrypt",
            sym_enc.to_str().unwrap(),
            "--signer",
            "alpha",
            "-o",
            "leak_signer.txt",
        ])
        .output()
        .unwrap();
    assert!(!bypass_signer.status.success(), "symmetric decrypt with --signer MUST fail!");
    assert!(String::from_utf8_lossy(&bypass_signer.stderr).contains("no Ed25519 signature"));
    assert!(!dir.join("leak_signer.txt").exists());

    // 6. Non-blocking FIFO (`mkfifo`), directory `EISDIR`, and M-1 stripped signature detection in `inspect`
    let fifo_path = dir.join("trap.fifo");
    let c_fifo_path = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_fifo_path.as_ptr(), 0o600) }, 0);

    let fifo_insp = isolated_cmd(&dir).args(["inspect", "trap.fifo"]).output().unwrap();
    assert!(!fifo_insp.status.success());
    assert!(
        String::from_utf8_lossy(&fifo_insp.stderr).contains("non-regular file"),
        "stderr was: {}",
        String::from_utf8_lossy(&fifo_insp.stderr)
    );

    let dir_insp = isolated_cmd(&dir).args(["inspect", ks.to_str().unwrap()]).output().unwrap();
    assert!(!dir_insp.status.success());
    assert!(
        String::from_utf8_lossy(&dir_insp.stderr).contains("non-regular file"),
        "directory inspect must not report bad magic: {}",
        String::from_utf8_lossy(&dir_insp.stderr)
    );

    // Verify `msg_pubenc` is SCFv3 (hides signature & signer identity from outer bytes)
    // AND verify retired SCFv1 headers are rejected preflight BEFORE prompting for password
    let signed_bytes = fs::read(&msg_pubenc).unwrap();
    assert_eq!(&signed_bytes[..5], b"SCFv3");
    assert_eq!(signed_bytes[5], 0x00);

    let mut stripped = Vec::new();
    stripped.extend_from_slice(b"SCFv1\x00");
    stripped.extend_from_slice(&[0x33u8; 32 + 24]);
    stripped.extend_from_slice(&0u16.to_be_bytes());
    stripped.extend_from_slice(&32u64.to_be_bytes());
    stripped.extend_from_slice(&[0x44u8; 32]);
    fs::write(dir.join("stripped_m1.pubenc"), &stripped).unwrap();

    let m1_insp = isolated_cmd(&dir).args(["inspect", "stripped_m1.pubenc"]).output().unwrap();
    assert!(!m1_insp.status.success(), "inspect must reject retired SCFv1 header");
    assert!(
        String::from_utf8_lossy(&m1_insp.stderr).contains("retired"),
        "stderr was: {}",
        String::from_utf8_lossy(&m1_insp.stderr)
    );

    // `decrypt` on retired SCFv1 file must also fail preflight BEFORE prompting for password
    let m1_dec = isolated_cmd(&dir)
        .args([
            "--keystore-dir",
            ks.to_str().unwrap(),
            "decrypt",
            "stripped_m1.pubenc",
            "--private-key",
            "alpha",
        ])
        .output()
        .unwrap();
    assert!(!m1_dec.status.success());
    assert!(String::from_utf8_lossy(&m1_dec.stderr).contains("retired"));

    // 7. Orphan `labels.tsv` pruning: deleting a key's `.asc` files invalidates its label as `--signer`
    //    and allows reusing that label on `gen-keypair`
    let orphan_ks = dir.join("orphan_ks");
    fs::create_dir_all(&orphan_ks).unwrap();
    let (c_o1, _, _) = run_with_pty(
        &dir,
        &["--keystore-dir", orphan_ks.to_str().unwrap(), "gen-keypair", "--label", "ghost"],
        &[("Auto-generate backup encryption password", "y")],
    );
    assert_eq!(c_o1, 0);
    // Delete all key files in orphan_ks EXCEPT labels.tsv
    for entry in fs::read_dir(&orphan_ks).unwrap() {
        let p = entry.unwrap().path();
        if p.file_name().and_then(|n| n.to_str()) != Some("labels.tsv") {
            fs::remove_file(p).unwrap();
        }
    }
    assert!(orphan_ks.join("labels.tsv").exists());

    // Reusing `--label ghost` succeeds because orphaned labels.tsv entries are pruned
    let (c_o2, _, out_o2) = run_with_pty(
        &dir,
        &["--keystore-dir", orphan_ks.to_str().unwrap(), "gen-keypair", "--label", "ghost"],
        &[("Auto-generate backup encryption password", "y")],
    );
    assert_eq!(c_o2, 0, "reusing orphaned label failed: {}", out_o2);

    // 8. Completions structure & syntax checks (bash -n, zsh -n, fish single --keystore-dir, powershell options)
    let bash_comp = isolated_cmd(&dir).args(["completions", "bash"]).output().unwrap();
    assert!(bash_comp.status.success());
    let bash_src = String::from_utf8_lossy(&bash_comp.stdout);
    assert!(bash_src.contains("pwsh"));
    fs::write(dir.join("comp.bash"), bash_comp.stdout).unwrap();
    assert!(Command::new("/bin/bash")
        .args(["-n", dir.join("comp.bash").to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    let zsh_comp = isolated_cmd(&dir).args(["completions", "zsh"]).output().unwrap();
    assert!(zsh_comp.status.success());
    let zsh_src = String::from_utf8_lossy(&zsh_comp.stdout);
    assert!(zsh_src.contains("--keystore-dir=[") && zsh_src.contains("pwsh"));
    if let Some(zsh_bin) = ["/bin/zsh", "/usr/bin/zsh"].iter().find(|p| Path::new(p).exists()) {
        fs::write(dir.join("comp.zsh"), zsh_comp.stdout).unwrap();
        assert!(Command::new(zsh_bin)
            .args(["-n", dir.join("comp.zsh").to_str().unwrap()])
            .status()
            .unwrap()
            .success());
    }

    let fish_comp = isolated_cmd(&dir).args(["completions", "fish"]).output().unwrap();
    assert!(fish_comp.status.success());
    let fish_src = String::from_utf8_lossy(&fish_comp.stdout);
    assert_eq!(
        fish_src.matches("-l keystore-dir").count(),
        1,
        "duplicate --keystore-dir in fish:\n{}",
        fish_src
    );

    let pwsh_comp = isolated_cmd(&dir).args(["completions", "pwsh"]).output().unwrap();
    assert!(pwsh_comp.status.success());
    let pwsh_src = String::from_utf8_lossy(&pwsh_comp.stdout);
    assert!(
        pwsh_src.contains("'--instructions'")
            && pwsh_src.contains("'--allow-unsigned'")
            && pwsh_src.contains("'--no-instructions'")
            && pwsh_src.contains("'pwsh'")
            && pwsh_src.contains("CompleteFilename($wordToComplete)")
            && pwsh_src.contains("ProviderContainer")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_stderr_sanitization_and_self_overwrite_preflight_guards() {
    let dir = std::env::temp_dir().join(format!("yacrypt_cli_batch1_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let ks = dir.join("ks");
    fs::create_dir_all(&ks).unwrap();

    // 1. Top-level stderr MUST escape ANSI ESC & Unicode BiDi / zero-width chars from untrusted paths
    let evil_name = "missing_\x1b]52;c;pwn\x07_\u{202e}rlo_\u{200b}zw.pubenc";
    let evil_out = isolated_cmd(&dir).args(["inspect", evil_name]).output().unwrap();
    assert!(!evil_out.status.success());
    let evil_stderr = String::from_utf8_lossy(&evil_out.stderr);
    assert!(!evil_stderr.contains('\x1b'), "raw ESC leaked to stderr: {:?}", evil_stderr);
    assert!(!evil_stderr.contains('\u{202e}'), "raw BiDi RLO leaked to stderr: {:?}", evil_stderr);
    assert!(!evil_stderr.contains('\u{200b}'), "raw ZWSP leaked to stderr: {:?}", evil_stderr);
    assert!(
        evil_stderr.contains("\\u{202e}"),
        "expected escaped BiDi in stderr: {:?}",
        evil_stderr
    );

    // 2. Self-overwrite preflight MUST block overwriting --sign-key, recipient pubkey, key-export source keys,
    //    and --signer pubkey BEFORE password prompt even with --force
    let pw = "batch1-e2e-pass-1234";
    let alpha =
        yacrypt_core::keystore::generate_and_store_keys_with_label(&ks, Some(pw), Some("alpha"))
            .unwrap();
    let beta =
        yacrypt_core::keystore::generate_and_store_keys_with_label(&ks, Some(pw), Some("beta"))
            .unwrap();
    let msg = dir.join("msg.txt");
    fs::write(&msg, b"cli self-overwrite guard").unwrap();
    let msg_pubenc = yacrypt_core::file_ops::encrypt_file_with_key(
        &msg,
        &beta.x25519_pub_path,
        None,
        Some(&alpha.signing_key),
        false,
    )
    .unwrap();

    let ed_enc_before = fs::read(&alpha.enc_path).unwrap();
    let x_enc_before = fs::read(&alpha.x25519_enc_path).unwrap();
    let ed_pub_before = fs::read(&alpha.pub_path).unwrap();
    let x_pub_before = fs::read(&alpha.x25519_pub_path).unwrap();

    for args in [
        vec![
            "--keystore-dir",
            ks.to_str().unwrap(),
            "encrypt-file-with-key",
            "-i",
            "msg.txt",
            "-p",
            "alpha",
            "--sign-key",
            "alpha",
            "--force",
            "-o",
            alpha.enc_path.to_str().unwrap(),
        ],
        vec![
            "--keystore-dir",
            ks.to_str().unwrap(),
            "encrypt",
            "msg.txt",
            "--key",
            "alpha",
            "--sign-key",
            "alpha",
            "--force",
            "-o",
            alpha.enc_path.to_str().unwrap(),
        ],
        vec![
            "--keystore-dir",
            ks.to_str().unwrap(),
            "encrypt",
            "msg.txt",
            "--key",
            "alpha",
            "--force",
            "-o",
            alpha.x25519_pub_path.to_str().unwrap(),
        ],
        vec![
            "--keystore-dir",
            ks.to_str().unwrap(),
            "key-export",
            "alpha",
            "--force",
            "-o",
            alpha.enc_path.to_str().unwrap(),
        ],
        vec![
            "--keystore-dir",
            ks.to_str().unwrap(),
            "key-export",
            "alpha",
            "--force",
            "-o",
            alpha.x25519_enc_path.to_str().unwrap(),
        ],
        vec![
            "--keystore-dir",
            ks.to_str().unwrap(),
            "decrypt",
            msg_pubenc.to_str().unwrap(),
            "--private-key",
            "beta",
            "--signer",
            "alpha",
            "--force",
            "-o",
            alpha.pub_path.to_str().unwrap(),
        ],
    ] {
        let res = isolated_cmd(&dir).args(&args).output().unwrap();
        assert!(
            !res.status.success(),
            "expected preflight self-overwrite refusal for {:?}, stdout={}",
            args,
            String::from_utf8_lossy(&res.stdout)
        );
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(
            stderr.contains("same file inode"),
            "expected same-inode refusal for {:?}, got stderr={}",
            args,
            stderr
        );
    }
    assert_eq!(fs::read(&alpha.enc_path).unwrap(), ed_enc_before);
    assert_eq!(fs::read(&alpha.x25519_enc_path).unwrap(), x_enc_before);
    assert_eq!(fs::read(&alpha.pub_path).unwrap(), ed_pub_before);
    assert_eq!(fs::read(&alpha.x25519_pub_path).unwrap(), x_pub_before);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_bech32m_inline_keys_cross_machine_rejection_and_rfc9106_argon2_defaults() {
    let dir = std::env::temp_dir().join(format!("yacrypt_bech32m_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let alice_ks = dir.join("alice_ks");
    let bob_ks = dir.join("bob_ks");
    let empty_ks = dir.join("empty_ks");
    fs::create_dir_all(&empty_ks).unwrap();

    let pw = "bech32m-e2e-password-1234";
    let alice =
        yacrypt_core::keystore::generate_and_store_keys_with_label(&alice_ks, Some(pw), Some("me"))
            .unwrap();
    let bob =
        yacrypt_core::keystore::generate_and_store_keys_with_label(&bob_ks, Some(pw), Some("bob"))
            .unwrap();

    let bob_x_bech = fs::read_to_string(&bob.x25519_pub_path).unwrap();
    let alice_ed_bech = fs::read_to_string(&alice.pub_path).unwrap();
    assert!(bob_x_bech.starts_with("ycxpub1"));
    assert!(alice_ed_bech.starts_with("ycedpub1"));

    let plain = dir.join("memo.txt");
    fs::write(&plain, b"inline bech32m confidential payload").unwrap();

    // 1. CLI encrypt-file-with-key accepts inline ycxpub1... directly (no local file or keyring import needed)
    let pubenc_unsigned = dir.join("inline_unsigned.pubenc");
    let enc_u = isolated_cmd(&dir)
        .args([
            "--keystore-dir",
            empty_ks.to_str().unwrap(),
            "encrypt-file-with-key",
            "-i",
            plain.to_str().unwrap(),
            "-p",
            bob_x_bech.trim(),
            "-o",
            pubenc_unsigned.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(enc_u.status.success(), "inline encrypt failed: {:?}", enc_u);

    // 2. CLI rejects inline ycedpub1... passed to --key / --public-key immediately
    let bad_enc = isolated_cmd(&dir)
        .args([
            "--keystore-dir",
            empty_ks.to_str().unwrap(),
            "encrypt",
            plain.to_str().unwrap(),
            "--key",
            alice_ed_bech.trim(),
            "-o",
            dir.join("should_not_exist.pubenc").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_enc.status.success());
    assert!(String::from_utf8_lossy(&bad_enc.stderr).contains("Ed25519 signing public key"));
    assert!(!dir.join("should_not_exist.pubenc").exists());

    // 3. Signed encrypt using inline ycxpub1... + Bob decrypts using inline --signer ycedpub1...
    let signed_pubenc = dir.join("inline_signed.pubenc");
    let (c_enc, _, out_enc) = run_with_pty(
        &dir,
        &[
            "--keystore-dir",
            alice_ks.to_str().unwrap(),
            "encrypt",
            plain.to_str().unwrap(),
            "--key",
            bob_x_bech.trim(),
            "--sign-key",
            "me",
            "-o",
            signed_pubenc.to_str().unwrap(),
        ],
        &[("Enter signing private key password", pw)],
    );
    assert_eq!(c_enc, 0, "inline signed encrypt failed: {}", out_enc);
    assert!(
        out_enc.contains("⏳ Deriving key (Argon2id)"),
        "encrypt --sign-key must render Argon2id progress feedback on TTY stderr: {}",
        out_enc
    );

    // Reject inline ycxpub1... passed to --signer BEFORE prompting for Bob's password
    let bad_signer = isolated_cmd(&dir)
        .args([
            "--keystore-dir",
            bob_ks.to_str().unwrap(),
            "decrypt",
            signed_pubenc.to_str().unwrap(),
            "--private-key",
            "bob",
            "--signer",
            bob_x_bech.trim(),
            "-o",
            dir.join("should_not_dec.txt").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_signer.status.success());
    assert!(String::from_utf8_lossy(&bad_signer.stderr).contains("X25519 encryption public key"));

    let restored = dir.join("restored.txt");
    let (c_dec, _, out_dec) = run_with_pty(
        &dir,
        &[
            "--keystore-dir",
            bob_ks.to_str().unwrap(),
            "decrypt",
            signed_pubenc.to_str().unwrap(),
            "--private-key",
            "bob",
            "--signer",
            alice_ed_bech.trim(),
            "-o",
            restored.to_str().unwrap(),
        ],
        &[("Enter private key password", pw)],
    );
    assert_eq!(c_dec, 0, "inline signer decrypt failed: {}", out_dec);
    assert!(
        !out_dec.contains("Step 1/2"),
        "decrypt output must not leave an orphaned Step 1/2 line: {}",
        out_dec
    );
    assert!(
        out_dec.contains("Unlocking private key and decrypting file..."),
        "expected unified decrypt status line: {}",
        out_dec
    );
    assert!(out_dec.contains(&format!("signer fingerprint: {}", alice.fingerprint)));
    assert_eq!(fs::read(&restored).unwrap(), b"inline bech32m confidential payload");

    // 4. `inspect` reports uniform RFC 9106 Argon2id defaults (64 MiB, t=3, p=4) on key backup & symmetric file
    let sym_enc = dir.join("sym.enc");
    yacrypt_core::file_ops::encrypt_file_symmetric(&plain, pw, Some(&sym_enc), false).unwrap();
    for target in [&bob.x25519_enc_path, &sym_enc] {
        let insp = isolated_cmd(&dir).args(["inspect", target.to_str().unwrap()]).output().unwrap();
        assert!(insp.status.success());
        let stdout = String::from_utf8_lossy(&insp.stdout);
        assert!(
            stdout.contains("m_cost=65536 KiB (64 MiB), t_cost=3, p_cost=4"),
            "expected RFC 9106 Argon2id params in inspect output: {}",
            stdout
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::cognitive_complexity)] // 端到端 PTY 夹具复用单密钥库以控制 Argon2id 耗时
fn cli_p0_key_show_stdout_export_verify_retries_bare_encrypt_and_sym_auto() {
    let dir = std::env::temp_dir().join(format!("yacrypt_cli_p0_ux_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let ks = dir.join("ks");
    let pw = "p0-e2e-initial-pass-1234";
    let alice =
        yacrypt_core::keystore::generate_and_store_keys_with_label(&ks, Some(pw), Some("alice"))
            .unwrap();
    let expected_x = fs::read_to_string(&alice.x25519_pub_path).unwrap().trim().to_string();
    let expected_ed = fs::read_to_string(&alice.pub_path).unwrap().trim().to_string();

    // 1. `key-show` (auto-selects single key in non-TTY pipe!) + --x25519-only + --ed25519-only
    let ks_str = ks.to_str().unwrap();
    let show_all =
        isolated_cmd(&dir).args(["--keystore-dir", ks_str, "key-show"]).output().unwrap();
    assert!(show_all.status.success(), "stderr: {}", String::from_utf8_lossy(&show_all.stderr));
    let show_out = String::from_utf8_lossy(&show_all.stdout);
    assert!(show_out.contains(&expected_x), "missing ycxpub1 in key-show:\n{}", show_out);
    assert!(show_out.contains(&expected_ed), "missing ycedpub1 in key-show:\n{}", show_out);
    assert!(show_out.contains(&alice.fingerprint));

    let show_x = isolated_cmd(&dir)
        .args(["--keystore-dir", ks_str, "key-show", "--x25519-only"])
        .output()
        .unwrap();
    assert!(show_x.status.success());
    assert_eq!(String::from_utf8_lossy(&show_x.stdout).trim(), expected_x);

    let show_ed = isolated_cmd(&dir)
        .args(["--keystore-dir", ks_str, "key-show", "alice", "--ed25519-only"])
        .output()
        .unwrap();
    assert!(show_ed.status.success());
    assert_eq!(String::from_utf8_lossy(&show_ed.stdout).trim(), expected_ed);

    // 2. `key-export alice -o -` on PTY: wrong password retries, right password emits clean bundle importable by Bob
    let (c_exp, sig_exp, out_exp) = run_with_pty(
        &dir,
        &["--keystore-dir", ks_str, "key-export", "alice", "-o", "-"],
        &[("Enter Ed25519 signing key password", "wrong-exp-pw-1"), ("2 attempt(s) remaining", pw)],
    );
    assert_eq!(sig_exp, None);
    assert_eq!(c_exp, 0, "key-export -o - failed:\n{}", out_exp);
    assert!(out_exp.contains("attempt(s) remaining"), "expected retry hint:\n{}", out_exp);
    let begin_idx = out_exp
        .find("-----BEGIN YACRYPT PUBLIC KEY BUNDLE V1-----")
        .expect("armored bundle header in stdout");
    let end_marker = "-----END YACRYPT PUBLIC KEY BUNDLE V1-----";
    let end_idx = out_exp[begin_idx..].find(end_marker).expect("armored bundle footer")
        + begin_idx
        + end_marker.len();
    let extracted_bundle = out_exp[begin_idx..end_idx].replace("\r\n", "\n");
    let piped_bundle = dir.join("from_stdout.asc");
    fs::write(&piped_bundle, format!("{}\n", extracted_bundle)).unwrap();
    let bob_ks = dir.join("bob_ks");
    let imp_bob = isolated_cmd(&dir)
        .args([
            "--keystore-dir",
            bob_ks.to_str().unwrap(),
            "key-import",
            piped_bundle.to_str().unwrap(),
            "--label",
            "alice-peer",
        ])
        .output()
        .unwrap();
    assert!(imp_bob.status.success(), "stderr: {}", String::from_utf8_lossy(&imp_bob.stderr));

    // 3. `key-verify alice` on PTY: wrong password retries, right password passes strict 0700/0600,
    //    and permissive 0644 private key surfaces chmod 0600 remediation warning
    let (c_ver, _, out_ver) = run_with_pty(
        &dir,
        &["--keystore-dir", ks_str, "key-verify", "alice"],
        &[("Enter backup password to verify", "wrong-ver-pw-1"), ("2 attempt(s) remaining", pw)],
    );
    assert_eq!(c_ver, 0, "key-verify failed:\n{}", out_ver);
    assert!(out_ver.contains("All checked paths meet 0700/0600 baseline"), "out:\n{}", out_ver);
    assert!(out_ver.contains("Zero plaintext written to disk"), "out:\n{}", out_ver);

    fs::set_permissions(&alice.x25519_enc_path, fs::Permissions::from_mode(0o644)).unwrap();
    let (c_ver_lax, _, out_ver_lax) = run_with_pty(
        &dir,
        &["--keystore-dir", ks_str, "key-verify", "alice"],
        &[("Enter backup password to verify", pw)],
    );
    fs::set_permissions(&alice.x25519_enc_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(c_ver_lax, 0, "lax key-verify failed:\n{}", out_ver_lax);
    assert!(out_ver_lax.contains("chmod 0600"), "expected chmod 0600 warning:\n{}", out_ver_lax);

    // 4. `change-key-password alice`: wrong old password retries BEFORE asking for new password twice!
    let pw2 = "p0-e2e-rotated-pass-5678";
    let (c_rot, _, out_rot) = run_with_pty(
        &dir,
        &["--keystore-dir", ks_str, "change-key-password", "alice"],
        &[
            ("Enter current password", "wrong-old-pw-1"),
            ("2 attempt(s) remaining", pw),
            ("Enter new backup password", pw2),
            ("Confirm password", pw2),
        ],
    );
    assert_eq!(c_rot, 0, "change-key-password failed:\n{}", out_rot);
    let first_retry_pos = out_rot.find("attempt(s) remaining").expect("old password retry message");
    let new_pw_pos = out_rot.find("Enter new backup password").expect("new password prompt");
    assert!(
        first_retry_pos < new_pw_pos,
        "old password must be verified BEFORE prompting for new password:\n{}",
        out_rot
    );

    // 5. Bare `yacrypt encrypt <file>` when keystore already has [alice] prompts reuse/new/symmetric
    //    Choosing default (0: Reuse existing key) + default (0: alice) + default sign (y) reuses [alice] without creating a 2nd key!
    let doc = dir.join("bare_doc.txt");
    fs::write(&doc, b"bare encrypt reuse payload").unwrap();
    let reused_out = dir.join("reused.pubenc");
    let (c_bare, _, out_bare) = run_with_pty(
        &dir,
        &[
            "--keystore-dir",
            ks_str,
            "encrypt",
            doc.to_str().unwrap(),
            "-o",
            reused_out.to_str().unwrap(),
        ],
        &[
            ("Existing keypair(s) found in keystore", ""),
            ("Select recipient X25519 public key", ""),
            ("Sign file with this keypair's Ed25519 key?", ""),
            ("Enter signing private key password", pw2),
        ],
    );
    assert_eq!(c_bare, 0, "bare encrypt reuse failed:\n{}", out_bare);
    assert_eq!(
        yacrypt_core::keystore::scan_keystore(&ks).unwrap().len(),
        1,
        "bare encrypt reuse must NOT generate a duplicate keypair"
    );

    // `--new-key` skips the reuse prompt deterministically
    let newkey_out = dir.join("explicit_new.pubenc");
    let (c_nk, _, out_nk) = run_with_pty(
        &dir,
        &[
            "--keystore-dir",
            ks_str,
            "encrypt",
            doc.to_str().unwrap(),
            "--new-key",
            "-o",
            newkey_out.to_str().unwrap(),
        ],
        &[("Auto-generate backup encryption password", "y")],
    );
    assert_eq!(c_nk, 0, "--new-key encrypt failed:\n{}", out_nk);
    assert!(!out_nk.contains("Existing keypair(s) found in keystore"));
    assert_eq!(yacrypt_core::keystore::scan_keystore(&ks).unwrap().len(), 2);

    // 6. `decrypt` retries wrong password (succeeds on 2nd attempt; fails after 3 wrong attempts with zero output)
    let dec_ok = dir.join("reused_dec.txt");
    let (c_dec_retry, _, out_dec_retry) = run_with_pty(
        &dir,
        &[
            "--keystore-dir",
            ks_str,
            "decrypt",
            reused_out.to_str().unwrap(),
            "--private-key",
            "alice",
            "-o",
            dec_ok.to_str().unwrap(),
        ],
        &[("Enter private key password", "wrong-dec-pw-1"), ("2 attempt(s) remaining", pw2)],
    );
    assert_eq!(c_dec_retry, 0, "decrypt retry failed:\n{}", out_dec_retry);
    assert_eq!(fs::read(&dec_ok).unwrap(), b"bare encrypt reuse payload");

    let dec_fail3 = dir.join("should_not_exist_3fail.txt");
    let (c_fail3, _, out_fail3) = run_with_pty(
        &dir,
        &[
            "--keystore-dir",
            ks_str,
            "decrypt",
            reused_out.to_str().unwrap(),
            "--private-key",
            "alice",
            "-o",
            dec_fail3.to_str().unwrap(),
        ],
        &[
            ("Enter private key password", "bad-1"),
            ("2 attempt(s) remaining", "bad-2"),
            ("1 attempt(s) remaining", "bad-3"),
        ],
    );
    assert_ne!(c_fail3, 0, "3 wrong passwords must fail:\n{}", out_fail3);
    assert!(!dec_fail3.exists());

    // 7. Symmetric `-c --auto-password` (non-TTY!) & interactive empty-Enter auto-generate + symmetric decrypt retry
    let sym_auto_out = dir.join("sym_auto.enc");
    let auto_cmd = isolated_cmd(&dir)
        .args([
            "encrypt",
            doc.to_str().unwrap(),
            "-c",
            "--auto-password",
            "-o",
            sym_auto_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(auto_cmd.status.success(), "stderr: {}", String::from_utf8_lossy(&auto_cmd.stderr));
    let auto_stdout = String::from_utf8_lossy(&auto_cmd.stdout);
    let auto_pw = auto_stdout
        .lines()
        .skip_while(|l| !l.contains("Encryption password generated:"))
        .nth(1)
        .expect("printed auto password line")
        .trim()
        .to_string();
    assert_eq!(auto_pw.len(), 64);

    let sym_dec_out = dir.join("sym_auto_dec.txt");
    let (c_sdec, _, out_sdec) = run_with_pty(
        &dir,
        &["decrypt", sym_auto_out.to_str().unwrap(), "-o", sym_dec_out.to_str().unwrap()],
        &[("Enter decryption password", "wrong-sym-pw-1"), ("2 attempt(s) remaining", &auto_pw)],
    );
    assert_eq!(c_sdec, 0, "symmetric decrypt retry failed:\n{}", out_sdec);
    assert_eq!(fs::read(&sym_dec_out).unwrap(), b"bare encrypt reuse payload");

    let sym_empty_out = dir.join("sym_empty_enter.enc");
    let (c_empty, _, out_empty) = run_with_pty(
        &dir,
        &["encrypt", doc.to_str().unwrap(), "-c", "-o", sym_empty_out.to_str().unwrap()],
        &[
            ("Enter encryption password", ""),
            ("Auto-generate a 64-char high-entropy encryption password?", "y"),
        ],
    );
    assert_eq!(c_empty, 0, "interactive empty-enter auto-gen failed:\n{}", out_empty);
    assert!(out_empty.contains("Encryption password generated:"), "out:\n{}", out_empty);
    assert!(sym_empty_out.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_p0_sigint_cooperative_cancel_exits_130_and_cleans_up_temp_files() {
    use std::io::Read;
    use std::os::fd::FromRawFd;
    use std::os::unix::process::{CommandExt, ExitStatusExt};

    let dir = std::env::temp_dir().join(format!("yacrypt_cli_sigint_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let home = dir.join("_test_home");
    fs::create_dir_all(&home).unwrap();

    // Create a 16 MiB input file so Argon2id + STREAM gives a wide deterministic window after "Deriving key"
    let big_in = dir.join("big_input.bin");
    let f = fs::File::create(&big_in).unwrap();
    f.set_len(16 * 1024 * 1024).unwrap();
    drop(f);
    let target_out = dir.join("cancelled_out.enc");

    let mut master_fd: libc::c_int = -1;
    let mut slave_fd: libc::c_int = -1;
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        },
        0
    );
    unsafe {
        libc::fcntl(master_fd, libc::F_SETFD, libc::FD_CLOEXEC);
    }
    let slave_hold_fd = unsafe { libc::dup(slave_fd) };
    assert!(slave_hold_fd >= 0);
    unsafe {
        libc::fcntl(slave_hold_fd, libc::F_SETFD, libc::FD_CLOEXEC);
    }
    let slave_hold = unsafe { fs::File::from_raw_fd(slave_hold_fd) };

    let slave_in = unsafe { fs::File::from_raw_fd(libc::dup(slave_fd)) };
    let slave_out = unsafe { fs::File::from_raw_fd(libc::dup(slave_fd)) };
    let slave_err = unsafe { fs::File::from_raw_fd(slave_fd) };

    let mut cmd = Command::new(yacrypt_bin());
    cmd.current_dir(&dir)
        .env("HOME", &home)
        .env_remove("YACRYPT_KEYSTORE")
        .args([
            "encrypt",
            big_in.to_str().unwrap(),
            "-c",
            "--auto-password",
            "-o",
            target_out.to_str().unwrap(),
        ])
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
    let mut sent_sigint = false;
    let mut buf = [0u8; 1024];
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            panic!("SIGINT E2E test timed out; transcript:\n{}", transcript);
        }
        match master.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                transcript.push_str(&String::from_utf8_lossy(&buf[..n]));
                if !sent_sigint
                    && (transcript.contains("⏳ Deriving key")
                        || transcript.contains("⏳ Encrypting ["))
                {
                    unsafe {
                        libc::kill(child.id() as libc::pid_t, libc::SIGINT);
                    }
                    sent_sigint = true;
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
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(_) => break,
        }
    }
    drop(slave_hold);

    let status = child.wait().unwrap();
    assert!(sent_sigint, "progress bar did not appear before exit; transcript:\n{}", transcript);
    assert_eq!(status.signal(), None, "child must exit cooperatively, not die from raw signal");
    assert_eq!(
        status.code(),
        Some(130),
        "expected cooperative cancel exit code 130, got {:?}; transcript:\n{}",
        status.code(),
        transcript
    );
    assert!(
        transcript.contains("Cancelled by user"),
        "expected cooperative cancellation notice:\n{}",
        transcript
    );
    assert!(!target_out.exists(), "cancelled encrypt must not leave partial output file");
    assert!(
        fs::read_dir(&dir).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".yacrypt_")),
        "cancelled encrypt must leave zero temp files"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::cognitive_complexity)] // 集中验证 CLI P0 边界回归，复用单套密钥夹具控制 Argon2id 耗时
fn cli_p0_edge_cases_split_stdout_wrong_key_no_retry_key_verify_0500_and_bare_modes() {
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;

    let dir = std::env::temp_dir().join(format!("yacrypt_cli_p0_edges_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let home = dir.join("_test_home");
    fs::create_dir_all(&home).unwrap();

    let alice_ks = dir.join("alice_ks");
    let bob_ks = dir.join("bob_ks");
    let pw = "p0-edges-pass-123456";
    let alice = yacrypt_core::keystore::generate_and_store_keys_with_label(
        &alice_ks,
        Some(pw),
        Some("alice"),
    )
    .unwrap();
    let bob =
        yacrypt_core::keystore::generate_and_store_keys_with_label(&bob_ks, Some(pw), Some("bob"))
            .unwrap();

    // 1. `key-export alice -o -` with SPLIT stdout=PIPE while stdin/stderr=PTY:
    //    stdout MUST contain ONLY the raw armored bundle with zero ANSI escapes or prompt text!
    let piped_stdout = {
        let mut master_fd: libc::c_int = -1;
        let mut slave_fd: libc::c_int = -1;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master_fd,
                    &mut slave_fd,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0
        );
        unsafe { libc::fcntl(master_fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        let hold_fd = unsafe { libc::dup(slave_fd) };
        unsafe { libc::fcntl(hold_fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        let _hold = unsafe { fs::File::from_raw_fd(hold_fd) };
        let s_in = unsafe { fs::File::from_raw_fd(libc::dup(slave_fd)) };
        let s_err = unsafe { fs::File::from_raw_fd(slave_fd) };

        let mut cmd = Command::new(yacrypt_bin());
        cmd.current_dir(&dir)
            .env("HOME", &home)
            .env_remove("YACRYPT_KEYSTORE")
            .args(["--keystore-dir", alice_ks.to_str().unwrap(), "key-export", "alice", "-o", "-"])
            .stdin(s_in)
            .stdout(Stdio::piped())
            .stderr(s_err);
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                libc::ioctl(0, libc::TIOCSCTTY as _, 0);
                Ok(())
            });
        }
        let mut child = cmd.spawn().unwrap();
        drop(cmd);
        let mut stdout_pipe = child.stdout.take().unwrap();
        let stdout_thread = std::thread::spawn(move || {
            let mut out = Vec::new();
            stdout_pipe.read_to_end(&mut out).unwrap();
            out
        });

        let mut master = unsafe { fs::File::from_raw_fd(master_fd) };
        unsafe {
            let flags = libc::fcntl(master_fd, libc::F_GETFL);
            libc::fcntl(master_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        let mut err_transcript = String::new();
        let mut replied = false;
        let mut buf = [0u8; 1024];
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            assert!(std::time::Instant::now() < deadline, "split stdout key-export timed out");
            match master.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    err_transcript.push_str(&String::from_utf8_lossy(&buf[..n]));
                    if !replied && err_transcript.contains("Enter Ed25519 signing key password") {
                        if wait_for_pty_echo_disabled(master.as_raw_fd(), &mut child, deadline) {
                            let _ = master.write_all(format!("{}\n", pw).as_bytes());
                            let _ = master.flush();
                        }
                        replied = true;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if let Ok(Some(_)) = child.try_wait() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        let status = child.wait().unwrap();
        assert!(status.success(), "split stdout key-export failed; stderr:\n{}", err_transcript);
        String::from_utf8(stdout_thread.join().unwrap()).unwrap()
    };
    assert!(
        piped_stdout.starts_with("-----BEGIN YACRYPT PUBLIC KEY BUNDLE V1-----\n"),
        "stdout polluted before BEGIN:\n{:?}",
        piped_stdout
    );
    assert!(
        piped_stdout.ends_with("-----END YACRYPT PUBLIC KEY BUNDLE V1-----\n"),
        "stdout polluted after END:\n{:?}",
        piped_stdout
    );
    assert!(!piped_stdout.contains('\x1b'), "stdout contains ANSI escapes:\n{:?}", piped_stdout);
    let peer_bundle = dir.join("pure_alice.asc");
    fs::write(&peer_bundle, &piped_stdout).unwrap();

    // 2. Wrong-key `.pubenc` decrypt with CORRECT private key password MUST NOT spuriously retry password!
    let msg = dir.join("for_bob.txt");
    fs::write(&msg, b"only bob can decrypt this").unwrap();
    let bob_pubenc = dir.join("for_bob.pubenc");
    yacrypt_core::file_ops::encrypt_file_with_key(
        &msg,
        &bob.x25519_pub_path,
        Some(&bob_pubenc),
        None,
        false,
    )
    .unwrap();
    let wrong_dec_out = dir.join("wrong_key_out.txt");
    let (c_wrong_key, _, out_wrong_key) = run_with_pty(
        &dir,
        &[
            "--keystore-dir",
            alice_ks.to_str().unwrap(),
            "decrypt",
            bob_pubenc.to_str().unwrap(),
            "--private-key",
            "alice",
            "--allow-unsigned",
            "-o",
            wrong_dec_out.to_str().unwrap(),
        ],
        &[("Enter private key password", pw)],
    );
    assert_ne!(c_wrong_key, 0, "wrong-key decrypt must fail");
    assert!(
        !out_wrong_key.contains("attempt(s) remaining"),
        "wrong-key .pubenc decrypt with CORRECT password must NOT retry password:\n{}",
        out_wrong_key
    );
    assert!(!wrong_dec_out.exists());

    // 3. `key-verify` auto-selects single keypair & passes cleanly on read-only 0500 keystore dir
    fs::set_permissions(&alice_ks, fs::Permissions::from_mode(0o500)).unwrap();
    let (c_ro_ver, _, out_ro_ver) = run_with_pty(
        &dir,
        &["--keystore-dir", alice_ks.to_str().unwrap(), "key-verify"],
        &[("Enter backup password to verify", pw)],
    );
    fs::set_permissions(&alice_ks, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(c_ro_ver, 0, "0500 read-only single-key key-verify failed:\n{}", out_ro_ver);
    assert!(
        out_ro_ver.contains("All checked paths meet 0700/0600 baseline"),
        "0500 read-only dir must not trigger permissive warning:\n{}",
        out_ro_ver
    );
    assert!(!out_ro_ver.contains("Permissive"), "0500 falsely called Permissive:\n{}", out_ro_ver);

    // 4. `key-show` with >1 keys on non-TTY errors clearly, and handles missing Ed25519 pubkey with --x25519-only
    let peer_only_ks = dir.join("peer_only_ks");
    yacrypt_core::keystore::import_public_key_bundle(
        &peer_only_ks,
        &peer_bundle,
        Some("alice-peer"),
        false,
    )
    .unwrap();
    // Copy alice's x25519 key into a partial keystore missing public_<FP>.asc
    let partial_ks = dir.join("partial_ks");
    fs::create_dir_all(&partial_ks).unwrap();
    fs::copy(&alice.x25519_pub_path, partial_ks.join(alice.x25519_pub_path.file_name().unwrap()))
        .unwrap();
    let show_x_partial = isolated_cmd(&dir)
        .args(["--keystore-dir", partial_ks.to_str().unwrap(), "key-show", "--x25519-only"])
        .output()
        .unwrap();
    assert!(show_x_partial.status.success());
    assert!(String::from_utf8_lossy(&show_x_partial.stdout).trim().starts_with("ycxpub1"));
    let show_ed_partial = isolated_cmd(&dir)
        .args(["--keystore-dir", partial_ks.to_str().unwrap(), "key-show", "--ed25519-only"])
        .output()
        .unwrap();
    assert!(!show_ed_partial.status.success());

    // Multi-key non-TTY `key-show` and `key-verify` error clearly
    let multi_ks = dir.join("multi_ks");
    yacrypt_core::keystore::generate_and_store_keys_with_label(&multi_ks, Some(pw), Some("k1"))
        .unwrap();
    yacrypt_core::keystore::generate_and_store_keys_with_label(&multi_ks, Some(pw), Some("k2"))
        .unwrap();
    let multi_show = isolated_cmd(&dir)
        .args(["--keystore-dir", multi_ks.to_str().unwrap(), "key-show"])
        .output()
        .unwrap();
    assert!(!multi_show.status.success());
    assert!(String::from_utf8_lossy(&multi_show.stderr).contains("Multiple keypairs found"));
    let multi_verify = isolated_cmd(&dir)
        .args(["--keystore-dir", multi_ks.to_str().unwrap(), "key-verify"])
        .output()
        .unwrap();
    assert!(!multi_verify.status.success());
    assert!(String::from_utf8_lossy(&multi_verify.stderr).contains("Multiple keypairs found"));

    // 5. Bare `yacrypt encrypt <file>` interactive branches:
    //    (a) Option 0 on peer-only keyring (no own Ed25519 signing key -> encrypts unsigned cleanly)
    let peer_out = dir.join("bare_peer.pubenc");
    let (c_peer, _, out_peer) = run_with_pty(
        &dir,
        &[
            "--keystore-dir",
            peer_only_ks.to_str().unwrap(),
            "encrypt",
            msg.to_str().unwrap(),
            "-o",
            peer_out.to_str().unwrap(),
        ],
        &[
            ("Existing keypair(s) found in keystore", ""),
            ("Select recipient X25519 public key", ""),
        ],
    );
    assert_eq!(c_peer, 0, "bare encrypt peer-only reuse failed:\n{}", out_peer);
    assert!(peer_out.exists());
    //    (b) Option 2 (Symmetric .enc) in bare encrypt menu
    let bare_sym_out = dir.join("bare_sym.enc");
    let (c_bsym, _, out_bsym) = run_with_pty(
        &dir,
        &[
            "--keystore-dir",
            peer_only_ks.to_str().unwrap(),
            "encrypt",
            msg.to_str().unwrap(),
            "-o",
            bare_sym_out.to_str().unwrap(),
        ],
        &[
            ("Existing keypair(s) found in keystore", "\x1b[B\x1b[B"),
            ("Enter encryption password", ""),
            ("Auto-generate a 64-char high-entropy encryption password?", "y"),
        ],
    );
    assert_eq!(c_bsym, 0, "bare encrypt symmetric choice failed:\n{}", out_bsym);
    assert!(bare_sym_out.exists());
    //    (c) Option 1 (New keypair) in bare encrypt menu
    let bare_new_out = dir.join("bare_new.pubenc");
    let (c_bnew, _, out_bnew) = run_with_pty(
        &dir,
        &[
            "--keystore-dir",
            peer_only_ks.to_str().unwrap(),
            "encrypt",
            msg.to_str().unwrap(),
            "-o",
            bare_new_out.to_str().unwrap(),
        ],
        &[
            ("Existing keypair(s) found in keystore", "\x1b[B"),
            ("Auto-generate backup encryption password?", "y"),
        ],
    );
    assert_eq!(c_bnew, 0, "bare encrypt new-keypair choice failed:\n{}", out_bnew);
    assert!(bare_new_out.exists());
    assert_eq!(yacrypt_core::keystore::scan_keystore(&peer_only_ks).unwrap().len(), 2);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_p0_sigint_decrypt_force_preserves_target_and_live_pty_tui_smoke() {
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::{CommandExt, ExitStatusExt};

    let dir =
        std::env::temp_dir().join(format!("yacrypt_cli_p0_sigdec_tui_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let home = dir.join("_test_home");
    fs::create_dir_all(&home).unwrap();
    let alice_ks = dir.join("alice_ks");
    let pw = "p0-sigdec-tui-pass-1234";
    yacrypt_core::keystore::generate_and_store_keys_with_label(&alice_ks, Some(pw), Some("alice"))
        .unwrap();

    // 1. Real SIGINT during `decrypt --force` preserves pre-existing target & exits 130 with zero temp files
    let big_src = dir.join("big_dec_src.bin");
    let f = fs::File::create(&big_src).unwrap();
    f.set_len(16 * 1024 * 1024).unwrap();
    drop(f);
    let big_enc = dir.join("big_dec_src.enc");
    yacrypt_core::file_ops::encrypt_file_symmetric(&big_src, pw, Some(&big_enc), false).unwrap();
    let existing_target = dir.join("preserve_on_sigint_dec.bin");
    fs::write(&existing_target, b"ORIGINAL_MUST_SURVIVE_SIGINT").unwrap();
    {
        let mut master_fd: libc::c_int = -1;
        let mut slave_fd: libc::c_int = -1;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master_fd,
                    &mut slave_fd,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0
        );
        unsafe { libc::fcntl(master_fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        let hold_fd = unsafe { libc::dup(slave_fd) };
        unsafe { libc::fcntl(hold_fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        let _hold = unsafe { fs::File::from_raw_fd(hold_fd) };
        let s_in = unsafe { fs::File::from_raw_fd(libc::dup(slave_fd)) };
        let s_out = unsafe { fs::File::from_raw_fd(libc::dup(slave_fd)) };
        let s_err = unsafe { fs::File::from_raw_fd(slave_fd) };

        let mut cmd = Command::new(yacrypt_bin());
        cmd.current_dir(&dir)
            .env("HOME", &home)
            .env_remove("YACRYPT_KEYSTORE")
            .args([
                "decrypt",
                big_enc.to_str().unwrap(),
                "--force",
                "-o",
                existing_target.to_str().unwrap(),
            ])
            .stdin(s_in)
            .stdout(s_out)
            .stderr(s_err);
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
        let mut tr = String::new();
        let mut sent_pw = false;
        let mut sent_sigint = false;
        let mut buf = [0u8; 1024];
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            assert!(std::time::Instant::now() < deadline, "SIGINT decrypt timed out:\n{}", tr);
            match master.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    tr.push_str(&String::from_utf8_lossy(&buf[..n]));
                    if !sent_pw && tr.contains("Enter decryption password") {
                        if wait_for_pty_echo_disabled(master.as_raw_fd(), &mut child, deadline) {
                            let _ = master.write_all(format!("{}\n", pw).as_bytes());
                            let _ = master.flush();
                        }
                        sent_pw = true;
                    }
                    if sent_pw
                        && !sent_sigint
                        && (tr.contains("⏳ Deriving key") || tr.contains("⏳ Decrypting ["))
                    {
                        unsafe {
                            libc::kill(child.id() as libc::pid_t, libc::SIGINT);
                        }
                        sent_sigint = true;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if let Ok(Some(_)) = child.try_wait() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        let status = child.wait().unwrap();
        assert!(sent_sigint, "decrypt progress bar did not appear:\n{}", tr);
        assert_eq!(status.signal(), None);
        assert_eq!(status.code(), Some(130), "decrypt SIGINT exit code:\n{}", tr);
    }
    assert_eq!(fs::read(&existing_target).unwrap(), b"ORIGINAL_MUST_SURVIVE_SIGINT");
    assert!(fs::read_dir(&dir).unwrap().all(|e| !e
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".yacrypt_")));

    // 7. Live 80x24 PTY smoke test for `yacrypt tui` (`y` pubkey copy view -> `Esc` -> `q` clean exit + terminal restore)
    {
        let mut master_fd: libc::c_int = -1;
        let mut slave_fd: libc::c_int = -1;
        let mut ws = libc::winsize { ws_row: 24, ws_col: 80, ws_xpixel: 0, ws_ypixel: 0 };
        // macOS `libc::openpty` takes `*mut libc::winsize` while Linux glibc takes `*const libc::winsize`.
        #[allow(clippy::unnecessary_mut_passed)]
        let rc = unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut ws,
            )
        };
        assert_eq!(rc, 0);
        unsafe { libc::fcntl(master_fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        let hold_fd = unsafe { libc::dup(slave_fd) };
        unsafe { libc::fcntl(hold_fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        let _hold = unsafe { fs::File::from_raw_fd(hold_fd) };
        let s_in = unsafe { fs::File::from_raw_fd(libc::dup(slave_fd)) };
        let s_out = unsafe { fs::File::from_raw_fd(libc::dup(slave_fd)) };
        let s_err = unsafe { fs::File::from_raw_fd(slave_fd) };

        let mut cmd = Command::new(yacrypt_bin());
        cmd.current_dir(&dir)
            .env("HOME", &home)
            .env_remove("YACRYPT_KEYSTORE")
            .args(["--keystore-dir", alice_ks.to_str().unwrap(), "tui"])
            .stdin(s_in)
            .stdout(s_out)
            .stderr(s_err);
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
        let mut tui_bytes = Vec::new();
        let mut buf = [0u8; 4096];
        let mut drain_for = |m: &mut fs::File, ms: u64| {
            let end = std::time::Instant::now() + std::time::Duration::from_millis(ms);
            while std::time::Instant::now() < end {
                match m.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => tui_bytes.extend_from_slice(&buf[..n]),
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
                }
            }
        };
        drain_for(&mut master, 250);
        master.write_all(b"y").unwrap();
        master.flush().unwrap();
        drain_for(&mut master, 200);
        master.write_all(b"\x1b").unwrap();
        master.flush().unwrap();
        drain_for(&mut master, 150);
        master.write_all(b"q").unwrap();
        master.flush().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        while child.try_wait().unwrap().is_none() {
            assert!(std::time::Instant::now() < deadline, "live PTY TUI failed to exit on 'q'");
            drain_for(&mut master, 25);
        }
        drain_for(&mut master, 50);
        let status = child.wait().unwrap();
        assert!(status.success(), "live PTY TUI exited non-zero: {:?}", status);
        let tui_text = String::from_utf8_lossy(&tui_bytes);
        assert!(tui_text.contains("ycxpub1"), "live PTY TUI did not render ycxpub1");
        assert!(tui_text.contains("ycedpub1"), "live PTY TUI did not render ycedpub1");
        assert!(
            tui_text.contains("\x1b[?1049l"),
            "live PTY TUI must leave alternate screen cleanly on exit"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_p0_sigint_mid_argon2_decrypt_private_key_and_sign_key_exit_130() {
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::{CommandExt, ExitStatusExt};

    let dir = std::env::temp_dir().join(format!("yacrypt_cli_sigint_kdf_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let home = dir.join("_test_home");
    fs::create_dir_all(&home).unwrap();
    let alice_ks = dir.join("alice_ks");
    let pw = "p0-sigint-kdf-pass-1234";
    yacrypt_core::keystore::generate_and_store_keys_with_label(&alice_ks, Some(pw), Some("alice"))
        .unwrap();
    let src = dir.join("payload.bin");
    fs::write(&src, b"signed encrypt payload").unwrap();

    let run_sigint_after_argon2 = |args: &[&str],
                                   pw_prompt: &str|
     -> (Option<i32>, Option<i32>, String) {
        let mut master_fd: libc::c_int = -1;
        let mut slave_fd: libc::c_int = -1;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master_fd,
                    &mut slave_fd,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0
        );
        unsafe { libc::fcntl(master_fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        let hold_fd = unsafe { libc::dup(slave_fd) };
        assert!(hold_fd >= 0);
        unsafe { libc::fcntl(hold_fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        let slave_hold = unsafe { fs::File::from_raw_fd(hold_fd) };
        let s_in = unsafe { fs::File::from_raw_fd(libc::dup(slave_fd)) };
        let s_out = unsafe { fs::File::from_raw_fd(libc::dup(slave_fd)) };
        let s_err = unsafe { fs::File::from_raw_fd(slave_fd) };

        let mut cmd = Command::new(yacrypt_bin());
        cmd.current_dir(&dir)
            .env("HOME", &home)
            .env_remove("YACRYPT_KEYSTORE")
            .args(args)
            .stdin(s_in)
            .stdout(s_out)
            .stderr(s_err);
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
        let mut tr = String::new();
        let mut sent_pw = false;
        let mut sent_sigint = false;
        let mut buf = [0u8; 1024];
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            if std::time::Instant::now() > deadline {
                let _ = child.kill();
                panic!("SIGINT mid-Argon2id timed out for {:?}:\n{}", args, tr);
            }
            match master.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    tr.push_str(&String::from_utf8_lossy(&buf[..n]));
                    if !sent_pw && tr.contains(pw_prompt) {
                        if wait_for_pty_echo_disabled(master.as_raw_fd(), &mut child, deadline) {
                            let _ = master.write_all(format!("{}\n", pw).as_bytes());
                            let _ = master.flush();
                        }
                        sent_pw = true;
                    }
                    if sent_pw && !sent_sigint && tr.contains("⏳ Deriving key (Argon2id)") {
                        unsafe {
                            libc::kill(child.id() as libc::pid_t, libc::SIGINT);
                        }
                        sent_sigint = true;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if let Ok(Some(_)) = child.try_wait() {
                        // YC-011: drain remaining PTY bytes while slave_hold is still open
                        loop {
                            match master.read(&mut buf) {
                                Ok(0) => break,
                                Ok(n) => tr.push_str(&String::from_utf8_lossy(&buf[..n])),
                                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {
                                    continue
                                }
                                Err(_) => break,
                            }
                        }
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        drop(slave_hold);
        let status = child.wait().unwrap();
        assert!(sent_sigint, "Argon2id progress bar did not appear for {:?}:\n{}", args, tr);
        (status.code(), status.signal(), tr)
    };

    let existing_der = dir.join("preserve_on_sigint.der");
    fs::write(&existing_der, b"EXISTING_DER_SENTINEL").unwrap();
    let (der_code, der_sig, der_tr) = run_sigint_after_argon2(
        &[
            "--keystore-dir",
            alice_ks.to_str().unwrap(),
            "decrypt-private-key",
            "alice",
            "--force",
            "-o",
            existing_der.to_str().unwrap(),
        ],
        "Enter backup password",
    );
    assert_eq!(der_sig, None, "decrypt-private-key must unwind cooperatively:\n{}", der_tr);
    assert_eq!(der_code, Some(130), "decrypt-private-key SIGINT must exit 130:\n{}", der_tr);
    assert!(
        der_tr.contains("Cancelled by user"),
        "decrypt-private-key SIGINT must report cooperative cancellation:\n{}",
        der_tr
    );
    assert_eq!(
        fs::read(&existing_der).unwrap(),
        b"EXISTING_DER_SENTINEL",
        "cancelled decrypt-private-key --force must preserve existing target untouched"
    );

    let cancelled_signed_out = dir.join("cancelled_signed.pubenc");
    let (sk_code, sk_sig, sk_tr) = run_sigint_after_argon2(
        &[
            "--keystore-dir",
            alice_ks.to_str().unwrap(),
            "encrypt",
            src.to_str().unwrap(),
            "--key",
            "alice",
            "--sign-key",
            "alice",
            "-o",
            cancelled_signed_out.to_str().unwrap(),
        ],
        "Enter signing private key password",
    );
    assert_eq!(sk_sig, None, "encrypt --sign-key must unwind cooperatively:\n{}", sk_tr);
    assert_eq!(sk_code, Some(130), "encrypt --sign-key SIGINT must exit 130:\n{}", sk_tr);
    assert!(
        sk_tr.contains("Cancelled by user"),
        "encrypt --sign-key SIGINT must report cooperative cancellation:\n{}",
        sk_tr
    );
    assert!(
        !cancelled_signed_out.exists(),
        "cancelled encrypt --sign-key must leave zero .pubenc output"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
fn run_cli_with_fd3(
    bin: &str,
    work_dir: &Path,
    home: &Path,
    args: &[&str],
    fd3_payload: &[u8],
) -> std::process::Output {
    use std::io::Write;
    use std::os::fd::FromRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;

    let mut fds = [0 as libc::c_int; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe failed");
    let read_fd = fds[0];
    let write_fd = fds[1];
    {
        let mut writer = unsafe { fs::File::from_raw_fd(write_fd) };
        writer.write_all(fd3_payload).unwrap();
        writer.flush().unwrap();
    }

    let mut cmd = Command::new(bin);
    cmd.current_dir(work_dir)
        .env("HOME", home)
        .env_remove("YACRYPT_KEYSTORE")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(move || {
            if read_fd != 3 {
                if libc::dup2(read_fd, 3) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                libc::close(read_fd);
            } else {
                let flags = libc::fcntl(3, libc::F_GETFD);
                if flags >= 0 {
                    libc::fcntl(3, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                }
            }
            Ok(())
        });
    }
    let output = cmd.output().unwrap();
    unsafe {
        libc::close(read_fd);
    }
    output
}

#[cfg(unix)]
fn p1_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("yacrypt_cli_e2e_{}_{}", tag, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
#[test]
fn cli_p1_passphrase_fd_lifecycle_and_fail_closed() {
    use std::process::Stdio;

    let dir = p1_temp_dir("p1_passphrase_fd");
    let home = dir.join("home");
    let ks = dir.join("keystore");
    let work = dir.join("work");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&work).unwrap();
    let bin = env!("CARGO_BIN_EXE_yacrypt");

    let pw1 = "Strong-FD3-Passphrase-2026!";
    let pw2 = "Rotated-FD3-Passphrase-2027!";

    // 1. gen-keypair --passphrase-fd 3 rejects <12 char password, accepts strong password
    let short_gen = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "gen-keypair",
            "--label",
            "auto",
            "--passphrase-fd",
            "3",
        ],
        b"short\n",
    );
    assert!(!short_gen.status.success(), "short fd password must fail");

    let gen_ok = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "gen-keypair",
            "--label",
            "auto",
            "--passphrase-fd",
            "3",
        ],
        format!("{pw1}\n").as_bytes(),
    );
    assert!(
        gen_ok.status.success(),
        "gen-keypair --passphrase-fd 3 failed: {}",
        String::from_utf8_lossy(&gen_ok.stderr)
    );

    // 2. key-verify & key-export -o - via --passphrase-fd 3
    let ver_ok = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &["--keystore-dir", ks.to_str().unwrap(), "key-verify", "auto", "--passphrase-fd", "3"],
        format!("{pw1}\n").as_bytes(),
    );
    assert!(
        ver_ok.status.success(),
        "key-verify failed: {}",
        String::from_utf8_lossy(&ver_ok.stderr)
    );

    let exp_ok = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "key-export",
            "auto",
            "-o",
            "-",
            "--passphrase-fd",
            "3",
        ],
        format!("{pw1}\n").as_bytes(),
    );
    assert!(
        exp_ok.status.success(),
        "key-export failed: {}",
        String::from_utf8_lossy(&exp_ok.stderr)
    );
    assert!(String::from_utf8_lossy(&exp_ok.stdout).contains("BEGIN YACRYPT PUBLIC KEY BUNDLE"));

    // 3. Signed pubenc encrypt & decrypt via --passphrase-fd 3 (and unsigned --key rejects unused --passphrase-fd)
    let src = work.join("payload.bin");
    fs::write(&src, b"fd3-signed-payload").unwrap();

    let unused_fd = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "encrypt",
            src.to_str().unwrap(),
            "--key",
            "auto",
            "--passphrase-fd",
            "3",
        ],
        format!("{pw1}\n").as_bytes(),
    );
    assert!(!unused_fd.status.success(), "unused --passphrase-fd without --sign-key must fail");

    let pub_out = work.join("signed_fd3.pubenc");
    let enc_signed = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "encrypt",
            src.to_str().unwrap(),
            "--key",
            "auto",
            "--sign-key",
            "auto",
            "--passphrase-fd",
            "3",
            "-o",
            pub_out.to_str().unwrap(),
        ],
        format!("{pw1}\n").as_bytes(),
    );
    assert!(
        enc_signed.status.success(),
        "signed encrypt failed: {}",
        String::from_utf8_lossy(&enc_signed.stderr)
    );

    // Wrong password on fd 3 fails closed with zero plaintext written
    let bad_dec_out = work.join("should_not_exist.bin");
    let dec_wrong = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "decrypt",
            pub_out.to_str().unwrap(),
            "-p",
            "auto",
            "--passphrase-fd",
            "3",
            "-o",
            bad_dec_out.to_str().unwrap(),
        ],
        b"wrong-password-1234\n",
    );
    assert!(!dec_wrong.status.success());
    assert!(!bad_dec_out.exists());

    // Correct password on fd 3 decrypts & verifies
    let good_dec_out = work.join("restored_pub.bin");
    let dec_ok = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "decrypt",
            pub_out.to_str().unwrap(),
            "-p",
            "auto",
            "--passphrase-fd",
            "3",
            "-o",
            good_dec_out.to_str().unwrap(),
        ],
        format!("{pw1}\n").as_bytes(),
    );
    assert!(
        dec_ok.status.success(),
        "pubenc decrypt failed: {}",
        String::from_utf8_lossy(&dec_ok.stderr)
    );
    assert_eq!(fs::read(&good_dec_out).unwrap(), b"fd3-signed-payload");

    // 4. Symmetric encrypt + decrypt via stdin (--passphrase-fd 0)
    let sym_out = work.join("sym_fd0.enc");
    let mut enc_sym_child = Command::new(bin)
        .current_dir(&work)
        .env("HOME", &home)
        .env_remove("YACRYPT_KEYSTORE")
        .args([
            "encrypt",
            src.to_str().unwrap(),
            "-c",
            "--passphrase-fd",
            "0",
            "-o",
            sym_out.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        enc_sym_child.stdin.as_mut().unwrap().write_all(format!("{pw1}\n").as_bytes()).unwrap();
    }
    let enc_sym = enc_sym_child.wait_with_output().unwrap();
    assert!(
        enc_sym.status.success(),
        "sym encrypt fd 0 failed: {}",
        String::from_utf8_lossy(&enc_sym.stderr)
    );

    let sym_dec_out = work.join("restored_sym.bin");
    let dec_sym = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &[
            "decrypt",
            sym_out.to_str().unwrap(),
            "--passphrase-fd",
            "3",
            "-o",
            sym_dec_out.to_str().unwrap(),
        ],
        format!("{pw1}\n").as_bytes(),
    );
    assert!(
        dec_sym.status.success(),
        "sym decrypt fd 3 failed: {}",
        String::from_utf8_lossy(&dec_sym.stderr)
    );
    assert_eq!(fs::read(&sym_dec_out).unwrap(), b"fd3-signed-payload");

    // 5. change-key-password reads line 1 and line 2 sequentially when both point to fd 3
    let rot_ok = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "change-key-password",
            "auto",
            "--passphrase-fd",
            "3",
            "--new-passphrase-fd",
            "3",
        ],
        format!("{pw1}\n{pw2}\n").as_bytes(),
    );
    assert!(
        rot_ok.status.success(),
        "change-key-password fd 3 failed: {}",
        String::from_utf8_lossy(&rot_ok.stderr)
    );

    // Old password now fails, new password succeeds on key-verify
    let ver_old = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &["--keystore-dir", ks.to_str().unwrap(), "key-verify", "auto", "--passphrase-fd", "3"],
        format!("{pw1}\n").as_bytes(),
    );
    assert!(!ver_old.status.success(), "old password must fail after rotation");
    let ver_new = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &["--keystore-dir", ks.to_str().unwrap(), "key-verify", "auto", "--passphrase-fd", "3"],
        format!("{pw2}\n").as_bytes(),
    );
    assert!(ver_new.status.success(), "new password must succeed after rotation");

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn cli_p1_passphrase_fd_edge_cases_utf8_pty_and_fail_fast() {
    let dir = p1_temp_dir("p1_fd_edges");
    let home = dir.join("home");
    let ks = dir.join("keystore");
    let work = dir.join("work");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&work).unwrap();
    let bin = env!("CARGO_BIN_EXE_yacrypt");
    let src = work.join("payload.bin");
    fs::write(&src, b"fd3-utf8-and-pty-payload").unwrap();

    // 1. Non-ASCII UTF-8 + CRLF passphrase via fd 3 across gen-keypair, decrypt-private-key, and encrypt-file-with-key --sign-key
    let pw_utf8 = "秘密密码测试测试123456";
    let gen_u8 = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "gen-keypair",
            "--label",
            "utf8key",
            "--passphrase-fd",
            "3",
        ],
        format!("{pw_utf8}\r\n").as_bytes(),
    );
    assert!(
        gen_u8.status.success(),
        "UTF-8 CRLF gen-keypair failed: {}",
        String::from_utf8_lossy(&gen_u8.stderr)
    );

    // 2. Fail-fast preflight on missing or invalid --new-passphrase-fd (must reject BEFORE running Argon2id)
    let rot_missing_new = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "change-key-password",
            "utf8key",
            "--passphrase-fd",
            "3",
        ],
        b"wrong-old-pass-not-even-read\n",
    );
    assert!(!rot_missing_new.status.success());
    assert!(
        String::from_utf8_lossy(&rot_missing_new.stderr).contains("--new-passphrase-fd"),
        "expected missing --new-passphrase-fd preflight error, got: {}",
        String::from_utf8_lossy(&rot_missing_new.stderr)
    );
    let rot_bad_new = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "change-key-password",
            "utf8key",
            "--passphrase-fd",
            "3",
            "--new-passphrase-fd",
            "1",
        ],
        b"wrong-old-pass-not-even-read\n",
    );
    assert!(!rot_bad_new.status.success());
    assert!(
        String::from_utf8_lossy(&rot_bad_new.stderr).contains("stdout/stderr"),
        "expected invalid --new-passphrase-fd 1 preflight error, got: {}",
        String::from_utf8_lossy(&rot_bad_new.stderr)
    );

    let der_out = work.join("utf8key.der");
    let dec_priv = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "decrypt-private-key",
            "utf8key",
            "-o",
            der_out.to_str().unwrap(),
            "--passphrase-fd",
            "3",
        ],
        format!("{pw_utf8}\r\n").as_bytes(),
    );
    assert!(
        dec_priv.status.success() && der_out.exists(),
        "decrypt-private-key --passphrase-fd 3 failed: {}",
        String::from_utf8_lossy(&dec_priv.stderr)
    );
    let efwk_out = work.join("efwk_fd3.pubenc");
    let efwk = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "encrypt-file-with-key",
            "-i",
            src.to_str().unwrap(),
            "-p",
            "utf8key",
            "--sign-key",
            "utf8key",
            "-o",
            efwk_out.to_str().unwrap(),
            "--passphrase-fd",
            "3",
        ],
        format!("{pw_utf8}\r\n").as_bytes(),
    );
    assert!(
        efwk.status.success() && efwk_out.exists(),
        "encrypt-file-with-key --sign-key --passphrase-fd 3 failed: {}",
        String::from_utf8_lossy(&efwk.stderr)
    );

    // 3. Bare `encrypt <file> --passphrase-fd 3` on a real PTY when keystore ALREADY has keys
    //    MUST stay deterministic (bypass interactive mode menu and create a fresh keypair without prompting)
    {
        use std::io::Write;
        use std::os::fd::FromRawFd;
        use std::os::unix::process::CommandExt;

        let mut pipe_fds = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
        {
            let mut w = unsafe { fs::File::from_raw_fd(pipe_fds[1]) };
            w.write_all(b"Bare-PTY-FD3-Passphrase-2026\n").unwrap();
        }
        let read_fd = pipe_fds[0];
        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0
        );
        let slave_stdout = unsafe { libc::dup(slave) };
        let slave_stderr = unsafe { libc::dup(slave) };
        let pty_out = work.join("bare_pty_fd3.pubenc");
        let mut cmd = Command::new(bin);
        cmd.current_dir(&work)
            .env("HOME", &home)
            .env_remove("YACRYPT_KEYSTORE")
            .args([
                "--keystore-dir",
                ks.to_str().unwrap(),
                "encrypt",
                src.to_str().unwrap(),
                "--passphrase-fd",
                "3",
                "-o",
                pty_out.to_str().unwrap(),
            ])
            .stdin(unsafe { std::process::Stdio::from_raw_fd(slave) })
            .stdout(unsafe { std::process::Stdio::from_raw_fd(slave_stdout) })
            .stderr(unsafe { std::process::Stdio::from_raw_fd(slave_stderr) });
        unsafe {
            cmd.pre_exec(move || {
                if read_fd != 3 {
                    if libc::dup2(read_fd, 3) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    libc::close(read_fd);
                } else {
                    let flags = libc::fcntl(3, libc::F_GETFD);
                    if flags >= 0 {
                        libc::fcntl(3, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                    }
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn().unwrap();
        unsafe {
            libc::close(read_fd);
            let mflags = libc::fcntl(master, libc::F_GETFL);
            if mflags >= 0 {
                libc::fcntl(master, libc::F_SETFL, mflags | libc::O_NONBLOCK);
            }
        }
        let mut transcript = Vec::new();
        let mut buf = [0u8; 4096];
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let status = loop {
            loop {
                let n = unsafe {
                    libc::read(master, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len())
                };
                if n > 0 {
                    transcript.extend_from_slice(&buf[..n as usize]);
                } else {
                    break;
                }
            }
            if let Some(st) = child.try_wait().unwrap() {
                break st;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "bare encrypt --passphrase-fd 3 on PTY hung (probably prompted interactively): {}",
                String::from_utf8_lossy(&transcript)
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        unsafe {
            libc::close(master);
        }
        let pty_text = String::from_utf8_lossy(&transcript);
        assert!(
            status.success(),
            "bare encrypt --passphrase-fd 3 on PTY must succeed: {}",
            pty_text
        );
        assert!(
            !pty_text.contains("Existing keypair(s) found"),
            "bare encrypt --passphrase-fd 3 must bypass interactive mode menu: {}",
            pty_text
        );
        assert!(pty_out.exists(), "bare encrypt --passphrase-fd 3 must produce output");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn cli_p1_json_outputs_directory_hint_and_post_decrypt_file_type_detection() {
    let dir = p1_temp_dir("p1_json_dir_magic");
    let home = dir.join("home");
    let ks = dir.join("keystore");
    let work = dir.join("work");
    let subdir = work.join("folder_to_pack");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&subdir).unwrap();
    let bin = env!("CARGO_BIN_EXE_yacrypt");

    // 1. Empty keystore `key-list --json` produces valid JSON with count 0
    let empty_kl = Command::new(bin)
        .current_dir(&work)
        .env("HOME", &home)
        .env_remove("YACRYPT_KEYSTORE")
        .args(["--keystore-dir", ks.to_str().unwrap(), "key-list", "--json"])
        .output()
        .unwrap();
    assert!(empty_kl.status.success());
    let empty_json = String::from_utf8_lossy(&empty_kl.stdout);
    assert!(empty_json.contains("\"count\": 0") && empty_json.contains("\"keys\": []"));

    // 2. Single-file-only commands (e.g. `decrypt <dir>`) give friendly single-file + tar hint while keeping "non-regular file"
    let dir_dec = Command::new(bin)
        .current_dir(&work)
        .env("HOME", &home)
        .env_remove("YACRYPT_KEYSTORE")
        .args(["decrypt", subdir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!dir_dec.status.success());
    let dir_err = String::from_utf8_lossy(&dir_dec.stderr);
    assert!(
        dir_err.contains("non-regular file")
            && dir_err.contains("directory")
            && dir_err.contains("tar -cf"),
        "expected friendly directory tar hint on single-file command, got:\n{}",
        dir_err
    );

    // 3. Create keypair + anonymous encrypted PDF, verify inspect --json, key-list --json, and post-decrypt magic hint
    let pw = "Strong-Json-Magic-Pass-2026";
    let gen = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "gen-keypair",
            "--label",
            "alice",
            "--passphrase-fd",
            "3",
        ],
        format!("{pw}\n").as_bytes(),
    );
    assert!(gen.status.success());

    let kl = Command::new(bin)
        .current_dir(&work)
        .env("HOME", &home)
        .env_remove("YACRYPT_KEYSTORE")
        .args(["--keystore-dir", ks.to_str().unwrap(), "key-list", "--json"])
        .output()
        .unwrap();
    assert!(kl.status.success());
    let kl_stdout = String::from_utf8_lossy(&kl.stdout);
    assert!(
        kl_stdout.contains("\"count\": 1")
            && kl_stdout.contains("\"label\": \"alice\"")
            && kl_stdout.contains("\"role\": \"own\"")
            && kl_stdout.contains("ycxpub1")
            && kl_stdout.contains("ycedpub1")
            && !kl_stdout.contains("BEGIN PRIVATE KEY"),
        "unexpected key-list --json:\n{}",
        kl_stdout
    );

    let pdf_src = work.join("confidential.pdf");
    fs::write(&pdf_src, b"%PDF-1.7\n%mock pdf content\n").unwrap();
    let enc_pdf = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "encrypt",
            pdf_src.to_str().unwrap(),
            "--key",
            "alice",
            "--sign-key",
            "alice",
            "--passphrase-fd",
            "3",
        ],
        format!("{pw}\n").as_bytes(),
    );
    assert!(enc_pdf.status.success(), "stderr: {}", String::from_utf8_lossy(&enc_pdf.stderr));
    let anon_pubenc = fs::read_dir(&work)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("pubenc"))
        .expect("anonymous .pubenc not found");

    // inspect --json on .pubenc
    let insp_pub = Command::new(bin)
        .current_dir(&work)
        .env("HOME", &home)
        .env_remove("YACRYPT_KEYSTORE")
        .args([
            "--keystore-dir",
            ks.to_str().unwrap(),
            "inspect",
            anon_pubenc.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(insp_pub.status.success());
    let insp_pub_stdout = String::from_utf8_lossy(&insp_pub.stdout);
    assert!(
        insp_pub_stdout.contains("\"container\": \"pubenc\"")
            && insp_pub_stdout.contains("\"format\": \"SCFv3\"")
            && insp_pub_stdout.contains("\"embedded_signature\": \"concealed_in_aead\""),
        "unexpected inspect --json:\n{}",
        insp_pub_stdout
    );

    // Validate generated JSON (including adversarial filename with quotes, backslashes, newlines, ANSI ESC, C1 CSI, BiDi, ZWSP, emoji)
    let evil_pubenc = work.join("f\"\\_\n_\x1b[31m_\u{009b}_\u{202e}_\u{200b}_🔐.pubenc");
    fs::copy(&anon_pubenc, &evil_pubenc).unwrap();
    let insp_evil = Command::new(bin)
        .current_dir(&work)
        .env("HOME", &home)
        .env_remove("YACRYPT_KEYSTORE")
        .args([
            "--keystore-dir",
            ks.to_str().unwrap(),
            "inspect",
            evil_pubenc.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(insp_evil.status.success());
    let insp_evil_stdout = String::from_utf8_lossy(&insp_evil.stdout);
    assert!(
        !insp_evil_stdout.contains('\x1b')
            && !insp_evil_stdout.contains('\u{009b}')
            && !insp_evil_stdout.contains('\u{202e}')
            && !insp_evil_stdout.contains('\u{200b}')
            && insp_evil_stdout.contains("\\u009b")
            && insp_evil_stdout.contains('🔐'),
        "inspect --json leaked unescaped terminal control/BiDi chars:\n{:?}",
        insp_evil_stdout
    );

    if let Ok(py) = Command::new("python3")
        .args([
            "-c",
            "import json, sys; a=json.loads(sys.argv[1]); b=json.loads(sys.argv[2]); c=json.loads(sys.argv[3]); assert a['count']==1 and b['format']=='SCFv3' and c['format']=='SCFv3' and '🔐' in c['file']",
            kl_stdout.as_ref(),
            insp_pub_stdout.as_ref(),
            insp_evil_stdout.as_ref(),
        ])
        .output()
    {
        assert!(py.status.success(), "python3 JSON parse check failed: {}", String::from_utf8_lossy(&py.stderr));
    }

    // Decrypt anonymous .pubenc with default output (extensionless <16hex>) -> prints PDF file type hint without renaming!
    let dec_anon = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "decrypt",
            anon_pubenc.to_str().unwrap(),
            "-p",
            "alice",
            "--passphrase-fd",
            "3",
        ],
        format!("{pw}\n").as_bytes(),
    );
    assert!(dec_anon.status.success(), "stderr: {}", String::from_utf8_lossy(&dec_anon.stderr));
    let dec_anon_stdout = String::from_utf8_lossy(&dec_anon.stdout);
    assert!(
        dec_anon_stdout.contains("Detected file type: PDF document (.pdf)"),
        "expected post-decrypt PDF file type hint:\n{}",
        dec_anon_stdout
    );
    let expected_extless = anon_pubenc.with_extension("");
    assert!(expected_extless.exists(), "output must NOT be auto-renamed");
    assert_eq!(fs::read(&expected_extless).unwrap(), b"%PDF-1.7\n%mock pdf content\n");

    // Decrypt with explicit -o named.pdf -> omits redundant file type hint
    let explicit_pdf = work.join("named.pdf");
    let dec_named = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "decrypt",
            anon_pubenc.to_str().unwrap(),
            "-p",
            "alice",
            "--passphrase-fd",
            "3",
            "-o",
            explicit_pdf.to_str().unwrap(),
        ],
        format!("{pw}\n").as_bytes(),
    );
    assert!(dec_named.status.success());
    assert!(
        !String::from_utf8_lossy(&dec_named.stdout).contains("Detected file type:"),
        "explicit extension output should not print redundant file type hint"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
fn p2_setup_sample_dir(proj: &Path) -> Vec<u8> {
    let long_sub = proj.join("a".repeat(70));
    fs::create_dir_all(&long_sub).unwrap();
    fs::create_dir_all(proj.join("empty_folder")).unwrap();
    fs::write(proj.join("hello.txt"), b"hello world").unwrap();
    fs::write(proj.join(".secret_env"), b"TOKEN=abc").unwrap();
    let long_file = long_sub.join(format!("{}_报表.bin", "b".repeat(50)));
    let payload: Vec<u8> = (0..90_000).map(|i| ((i * 13) % 251) as u8).collect();
    fs::write(&long_file, &payload).unwrap();

    std::os::unix::fs::symlink(proj.join("hello.txt"), proj.join("evil_link")).unwrap();
    let fifo = proj.join("trap.fifo");
    let c_fifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
    payload
}

#[cfg(unix)]
fn p2_verify_pubenc_dir_roundtrip(
    bin: &str,
    dir: &Path,
    work: &Path,
    home: &Path,
    ks: &Path,
    proj: &Path,
    pw: &str,
    payload: &[u8],
) {
    use std::os::unix::fs::PermissionsExt;

    let enc_dir = run_cli_with_fd3(
        bin,
        work,
        home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "encrypt",
            proj.to_str().unwrap(),
            "--skip-special",
            "--key",
            "alice",
            "--sign-key",
            "alice",
            "--passphrase-fd",
            "3",
        ],
        format!("{pw}\n").as_bytes(),
    );
    assert!(enc_dir.status.success(), "stderr: {}", String::from_utf8_lossy(&enc_dir.stderr));
    let enc_stdout = String::from_utf8_lossy(&enc_dir.stdout);
    let enc_stderr = String::from_utf8_lossy(&enc_dir.stderr);
    assert!(enc_stdout.contains("3 file(s) (1 hidden), 3 dir(s)"), "stdout:\n{}", enc_stdout);
    assert!(enc_stderr.contains("Skipped 2 special file(s)"), "stderr:\n{}", enc_stderr);

    let pubencs: Vec<PathBuf> = fs::read_dir(work)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("pubenc"))
        .collect();
    assert_eq!(pubencs.len(), 1);
    let arch_pubenc = &pubencs[0];
    assert_eq!(arch_pubenc.file_stem().unwrap().to_str().unwrap().len(), 16);
    assert!(!fs::read_dir(work)
        .unwrap()
        .filter_map(|e| e.ok())
        .any(|e| { e.path().extension().and_then(|s| s.to_str()) == Some("tar") }));

    // Decrypt WITHOUT --extract does NOT auto-extract; outputs tar bytes + hints TAR archive
    let dec_no_extract = run_cli_with_fd3(
        bin,
        work,
        home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "decrypt",
            arch_pubenc.to_str().unwrap(),
            "-p",
            "alice",
            "--passphrase-fd",
            "3",
        ],
        format!("{pw}\n").as_bytes(),
    );
    assert!(dec_no_extract.status.success());
    let dec_no_ext_stdout = String::from_utf8_lossy(&dec_no_extract.stdout);
    assert!(
        dec_no_ext_stdout.contains("TAR archive (.tar)"),
        "expected TAR type hint without auto-extract:\n{}",
        dec_no_ext_stdout
    );
    assert!(arch_pubenc.with_extension("").is_file());

    // Decrypt WITH --extract (-x) verifies signature first and extracts with strict 0700/0600 perms
    let extract_dir = dir.join("restored_pubenc");
    let dec_ext = run_cli_with_fd3(
        bin,
        work,
        home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "decrypt",
            arch_pubenc.to_str().unwrap(),
            "-p",
            "alice",
            "--extract",
            extract_dir.to_str().unwrap(),
            "--passphrase-fd",
            "3",
        ],
        format!("{pw}\n").as_bytes(),
    );
    assert!(dec_ext.status.success(), "stderr: {}", String::from_utf8_lossy(&dec_ext.stderr));
    assert!(String::from_utf8_lossy(&dec_ext.stdout).contains("3 file(s), 3 dir(s)"));
    assert_eq!(fs::metadata(&extract_dir).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(
        fs::metadata(extract_dir.join("project_资料/hello.txt")).unwrap().permissions().mode()
            & 0o777,
        0o600
    );
    assert_eq!(fs::read(extract_dir.join("project_资料/hello.txt")).unwrap(), b"hello world");
    assert_eq!(fs::read(extract_dir.join("project_资料/.secret_env")).unwrap(), b"TOKEN=abc");
    assert_eq!(
        fs::read(
            extract_dir
                .join("project_资料")
                .join("a".repeat(70))
                .join(format!("{}_报表.bin", "b".repeat(50)))
        )
        .unwrap(),
        payload
    );
    assert!(extract_dir.join("project_资料/empty_folder").is_dir());
    assert!(!extract_dir.join("project_资料/evil_link").exists());
    assert!(!extract_dir.join("project_资料/trap.fifo").exists());
}

#[cfg(unix)]
fn p2_verify_multifile_sym_and_guards(bin: &str, dir: &Path, home: &Path, ks: &Path, pw: &str) {
    let multi_work = dir.join("multi_work");
    let extra_dir = dir.join("extra_sub");
    fs::create_dir_all(&multi_work).unwrap();
    fs::create_dir_all(&extra_dir).unwrap();
    let standalone = dir.join("notes.txt");
    fs::write(&standalone, b"standalone note").unwrap();
    fs::write(extra_dir.join("inner.txt"), b"inner content").unwrap();

    let multi_enc = run_cli_with_fd3(
        bin,
        &multi_work,
        home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "encrypt",
            standalone.to_str().unwrap(),
            extra_dir.to_str().unwrap(),
            "-c",
            "--passphrase-fd",
            "3",
        ],
        format!("{pw}\n").as_bytes(),
    );
    assert!(multi_enc.status.success(), "stderr: {}", String::from_utf8_lossy(&multi_enc.stderr));
    let sym_encs: Vec<PathBuf> = fs::read_dir(&multi_work)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("enc"))
        .collect();
    assert_eq!(sym_encs.len(), 1, "multi-input default output must land in CWD");

    let multi_ext_dir = dir.join("multi_restored");
    let multi_dec = run_cli_with_fd3(
        bin,
        &multi_work,
        home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "decrypt",
            sym_encs[0].to_str().unwrap(),
            "-x",
            multi_ext_dir.to_str().unwrap(),
            "--passphrase-fd",
            "3",
        ],
        format!("{pw}\n").as_bytes(),
    );
    assert!(multi_dec.status.success(), "stderr: {}", String::from_utf8_lossy(&multi_dec.stderr));
    assert_eq!(fs::read(multi_ext_dir.join("notes.txt")).unwrap(), b"standalone note");
    assert_eq!(fs::read(multi_ext_dir.join("extra_sub/inner.txt")).unwrap(), b"inner content");

    // Extracting a non-tar encrypted file fails cleanly in Pass 1 without creating extract_dir
    let plain_enc = dir.join("plain_not_tar.enc");
    let enc_single = run_cli_with_fd3(
        bin,
        &multi_work,
        home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "encrypt",
            standalone.to_str().unwrap(),
            "-c",
            "--passphrase-fd",
            "3",
            "-o",
            plain_enc.to_str().unwrap(),
        ],
        format!("{pw}\n").as_bytes(),
    );
    assert!(enc_single.status.success());
    let bad_ext_dir = dir.join("must_not_be_created");
    let dec_non_tar = run_cli_with_fd3(
        bin,
        &multi_work,
        home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "decrypt",
            plain_enc.to_str().unwrap(),
            "-x",
            bad_ext_dir.to_str().unwrap(),
            "--passphrase-fd",
            "3",
        ],
        format!("{pw}\n").as_bytes(),
    );
    assert!(!dec_non_tar.status.success());
    assert!(!bad_ext_dir.exists(), "Pass 1 failure must not create extract_dir");

    // Symlink target dir rejected before password prompt
    let sym_out_dir = dir.join("sym_target");
    std::os::unix::fs::symlink(&multi_ext_dir, &sym_out_dir).unwrap();
    let dec_sym_dir = Command::new(bin)
        .current_dir(&multi_work)
        .env("HOME", home)
        .env_remove("YACRYPT_KEYSTORE")
        .args([
            "--keystore-dir",
            ks.to_str().unwrap(),
            "decrypt",
            sym_encs[0].to_str().unwrap(),
            "-x",
            sym_out_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!dec_sym_dir.status.success());
    assert!(String::from_utf8_lossy(&dec_sym_dir.stderr).contains("symlink"));
}

#[cfg(unix)]
#[test]
fn cli_p2_streaming_directory_multifile_archive_and_safe_extract_e2e() {
    let dir = p1_temp_dir("p2_archive_e2e");
    let home = dir.join("home");
    let ks = dir.join("keystore");
    let work = dir.join("work");
    let proj = work.join("project_资料");
    fs::create_dir_all(&home).unwrap();
    let payload = p2_setup_sample_dir(&proj);

    let bin = env!("CARGO_BIN_EXE_yacrypt");
    let pw = "Strong-P2-Archive-Pass-2026";

    let gen = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "gen-keypair",
            "--label",
            "alice",
            "--passphrase-fd",
            "3",
        ],
        format!("{pw}\n").as_bytes(),
    );
    assert!(gen.status.success(), "gen stderr: {}", String::from_utf8_lossy(&gen.stderr));

    // 1. Fail-Closed rejects special files by default with zero ciphertext created
    let fail_special = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "encrypt",
            proj.to_str().unwrap(),
            "--key",
            "alice",
            "--sign-key",
            "alice",
            "--passphrase-fd",
            "3",
        ],
        format!("{pw}\n").as_bytes(),
    );
    assert!(!fail_special.status.success());
    assert!(String::from_utf8_lossy(&fail_special.stderr).contains("--skip-special"));

    // 2. Output inside input directory is rejected before encryption
    let fail_inside = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "encrypt",
            proj.to_str().unwrap(),
            "--skip-special",
            "-c",
            "--passphrase-fd",
            "3",
            "-o",
            proj.join("inside.enc").to_str().unwrap(),
        ],
        format!("{pw}\n").as_bytes(),
    );
    assert!(!fail_inside.status.success());
    assert!(String::from_utf8_lossy(&fail_inside.stderr).contains("inside input directory"));

    // 3-5. Pubenc directory roundtrip, no-auto-extract check, and strict -x extraction
    p2_verify_pubenc_dir_roundtrip(bin, &dir, &work, &home, &ks, &proj, pw, &payload);

    // 6-8. Multi-input symmetric archive, non-tar Pass 1 failure, and symlink target rejection
    p2_verify_multifile_sym_and_guards(bin, &dir, &home, &ks, pw);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn cli_p2_review_regressions_trailing_slash_dot_dir_and_sigint_extract_rollback() {
    let dir = p1_temp_dir("p2_review_reg");
    let home = dir.join("home");
    let ks = dir.join("keystore");
    let work = dir.join("work");
    let victim = dir.join("victim_dir");
    let ext_victim = dir.join("ext_victim");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&victim).unwrap();
    fs::create_dir_all(&ext_victim).unwrap();
    fs::write(victim.join("secret.txt"), b"OUTSIDE_VICTIM").unwrap();

    let sym_in = dir.join("sym_in");
    let sym_ext = dir.join("sym_ext");
    std::os::unix::fs::symlink(&victim, &sym_in).unwrap();
    std::os::unix::fs::symlink(&ext_victim, &sym_ext).unwrap();

    let bin = env!("CARGO_BIN_EXE_yacrypt");
    let pw = "Strong-P2-Review-Pass-2026";

    // 1. Trailing '/' and '/.' on symlink input dir MUST fail-closed (no symlink follow)
    for suffix in ["/", "/."] {
        let arg = format!("{}{}", sym_in.display(), suffix);
        let out_try = dir.join("must_not_encrypt.enc");
        let res = run_cli_with_fd3(
            bin,
            &work,
            &home,
            &[
                "--keystore-dir",
                ks.to_str().unwrap(),
                "encrypt",
                &arg,
                "-c",
                "--passphrase-fd",
                "3",
                "-o",
                out_try.to_str().unwrap(),
            ],
            format!("{pw}\n").as_bytes(),
        );
        assert!(!res.status.success(), "encrypt '{}' must fail-closed on symlink", arg);
        assert!(
            String::from_utf8_lossy(&res.stderr).contains("symlink"),
            "stderr: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        assert!(!out_try.exists());
    }

    // 2. `yacrypt encrypt .` without `-o` fails cleanly (inside input dir); with `-o ../dot.enc` round-trips
    let dot_src = dir.join("dot_src");
    fs::create_dir_all(dot_src.join("nested")).unwrap();
    fs::write(dot_src.join("root_file.txt"), b"from dot").unwrap();
    fs::write(dot_src.join("nested/child.txt"), b"nested child").unwrap();
    let dot_no_out = run_cli_with_fd3(
        bin,
        &dot_src,
        &home,
        &["--keystore-dir", ks.to_str().unwrap(), "encrypt", ".", "-c", "--passphrase-fd", "3"],
        format!("{pw}\n").as_bytes(),
    );
    assert!(!dot_no_out.status.success());
    assert!(String::from_utf8_lossy(&dot_no_out.stderr).contains("inside input directory"));

    let dot_enc = dir.join("dot_arch.enc");
    let dot_ok = run_cli_with_fd3(
        bin,
        &dot_src,
        &home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "encrypt",
            ".",
            "-c",
            "--passphrase-fd",
            "3",
            "-o",
            "../dot_arch.enc",
        ],
        format!("{pw}\n").as_bytes(),
    );
    assert!(dot_ok.status.success(), "dot stderr: {}", String::from_utf8_lossy(&dot_ok.stderr));
    assert!(dot_enc.exists());

    // 3. `decrypt -x sym_ext/` and `-x sym_ext/.` MUST refuse symlink target with zero writes
    for suffix in ["/", "/."] {
        let target = format!("{}{}", sym_ext.display(), suffix);
        let res = run_cli_with_fd3(
            bin,
            &work,
            &home,
            &[
                "--keystore-dir",
                ks.to_str().unwrap(),
                "decrypt",
                dot_enc.to_str().unwrap(),
                "-x",
                &target,
                "--passphrase-fd",
                "3",
            ],
            format!("{pw}\n").as_bytes(),
        );
        assert!(!res.status.success(), "decrypt -x '{}' must reject symlink", target);
        assert!(
            String::from_utf8_lossy(&res.stderr).contains("symlink"),
            "stderr: {}",
            String::from_utf8_lossy(&res.stderr)
        );
    }
    assert!(fs::read_dir(&ext_victim).unwrap().next().is_none());

    // Valid extract of `dot_arch.enc` restores direct children at top level
    let dot_out = dir.join("dot_restored");
    let dot_dec = run_cli_with_fd3(
        bin,
        &work,
        &home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "decrypt",
            dot_enc.to_str().unwrap(),
            "-x",
            dot_out.to_str().unwrap(),
            "--passphrase-fd",
            "3",
        ],
        format!("{pw}\n").as_bytes(),
    );
    assert!(dot_dec.status.success(), "stderr: {}", String::from_utf8_lossy(&dot_dec.stderr));
    assert_eq!(fs::read(dot_out.join("root_file.txt")).unwrap(), b"from dot");
    assert_eq!(fs::read(dot_out.join("nested/child.txt")).unwrap(), b"nested child");

    // 4. Real SIGINT during `decrypt -x` via PTY exits 130 with zero partial extracted dir or `.yacrypt_` temp files
    p2_verify_cli_sigint_extract_rollback(bin, &dir, &work, &home, &ks, pw);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
fn p2_verify_cli_sigint_extract_rollback(
    bin: &str,
    dir: &Path,
    work: &Path,
    home: &Path,
    ks: &Path,
    pw: &str,
) {
    let sigint_src = dir.join("sigint_src");
    fs::create_dir_all(&sigint_src).unwrap();
    fs::write(sigint_src.join("big.bin"), vec![0x5Au8; 6 * 1024 * 1024]).unwrap();
    let sigint_enc = dir.join("sigint_arch.enc");
    let enc_big = run_cli_with_fd3(
        bin,
        work,
        home,
        &[
            "--keystore-dir",
            ks.to_str().unwrap(),
            "encrypt",
            sigint_src.to_str().unwrap(),
            "-c",
            "--passphrase-fd",
            "3",
            "-o",
            sigint_enc.to_str().unwrap(),
        ],
        format!("{pw}\n").as_bytes(),
    );
    assert!(enc_big.status.success());

    let sigint_ext_dir = dir.join("sigint_ext_must_rollback");
    {
        use std::io::{Read, Write};
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::process::{CommandExt, ExitStatusExt};

        let mut master_fd: libc::c_int = -1;
        let mut slave_fd: libc::c_int = -1;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master_fd,
                    &mut slave_fd,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0
        );
        unsafe { libc::fcntl(master_fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        let hold_fd = unsafe { libc::dup(slave_fd) };
        unsafe { libc::fcntl(hold_fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        let _hold = unsafe { fs::File::from_raw_fd(hold_fd) };
        let s_in = unsafe { fs::File::from_raw_fd(libc::dup(slave_fd)) };
        let s_out = unsafe { fs::File::from_raw_fd(libc::dup(slave_fd)) };
        let s_err = unsafe { fs::File::from_raw_fd(slave_fd) };

        let mut cmd = Command::new(bin);
        cmd.current_dir(dir)
            .env("HOME", home)
            .env_remove("YACRYPT_KEYSTORE")
            .args([
                "--keystore-dir",
                ks.to_str().unwrap(),
                "decrypt",
                sigint_enc.to_str().unwrap(),
                "-x",
                sigint_ext_dir.to_str().unwrap(),
            ])
            .stdin(s_in)
            .stdout(s_out)
            .stderr(s_err);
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
        let mut tr = String::new();
        let mut sent_pw = false;
        let mut sent_sigint = false;
        let mut buf = [0u8; 1024];
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            assert!(std::time::Instant::now() < deadline, "SIGINT extract timed out:\n{}", tr);
            match master.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    tr.push_str(&String::from_utf8_lossy(&buf[..n]));
                    if !sent_pw && tr.contains("Enter decryption password") {
                        if wait_for_pty_echo_disabled(master.as_raw_fd(), &mut child, deadline) {
                            let _ = master.write_all(format!("{pw}\n").as_bytes());
                            let _ = master.flush();
                        }
                        sent_pw = true;
                    }
                    if sent_pw
                        && !sent_sigint
                        && (tr.contains("⏳ Deriving key")
                            || tr.contains("⏳ Decrypting [")
                            || tr.contains("⏳ Extracting ["))
                    {
                        unsafe {
                            libc::kill(child.id() as libc::pid_t, libc::SIGINT);
                        }
                        sent_sigint = true;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if let Ok(Some(_)) = child.try_wait() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        let status = child.wait().unwrap();
        assert!(sent_sigint, "extract progress bar did not appear:\n{}", tr);
        assert_eq!(status.signal(), None);
        assert_eq!(status.code(), Some(130), "decrypt -x SIGINT exit code:\n{}", tr);
    }
    assert!(!sigint_ext_dir.exists(), "SIGINT during decrypt -x must leave no partial extract dir");
    assert!(fs::read_dir(dir).unwrap().all(|e| !e
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".yacrypt_")));
}
