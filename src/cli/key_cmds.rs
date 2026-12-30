//! CLI 密钥管理、口令生成与免密透视子命令实现

use super::{
    helpers::{
        is_interactive_tty, preflight_validate_new_label, preflight_validate_passphrase_fd,
        print_generated_keys_notice, prompt_password_confirm, read_passphrase_from_fd,
        resolve_backup_password_choice, safe_path, select_keyring_entry_interactively,
        unlock_private_key_with_source,
    },
    json::{format_inspect_json, format_key_list_json},
    progress::run_with_cli_progress_symmetric,
};
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
};
use yacrypt_core::{
    constants::MAX_KEY_BACKUP_BYTES,
    keystore::{
        decrypt_backup_with_password_with_control, find_keyring_entry,
        generate_and_store_keys_with_label_with_control, import_public_key_bundle,
        read_keyring_entry_public_keys, resolve_signing_key_arg, scan_keystore, set_key_label,
        PreparedKeyBundleExport, PreparedKeyPasswordChange, PreparedKeyVerify,
    },
    password::generate_strong_password,
    utils::{
        default_der_output_path, preflight_check_input_file_bounded, preflight_check_output_path,
        sanitize_for_terminal,
    },
    workflow::{inspect_file, InspectedFile},
};

pub fn cmd_inspect_file(
    path: &Path,
    keystore_dir: &Path,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let info = inspect_file(path)?;
    let keyring = scan_keystore(keystore_dir).unwrap_or_default();

    if json {
        println!("{}", format_inspect_json(path, &info, &keyring));
        return Ok(());
    }

    println!("🔍 File Inspection: {}", safe_path(path));
    println!("========================================");
    match info {
        InspectedFile::Pubenc(p) => {
            println!(
                "Format:             SCFv{} (Hybrid Public-Key Encrypted File · STREAM + CTX)",
                p.format_version
            );
            println!("Algorithm Suite:    X25519 ECDH + HKDF-SHA256 + XChaCha20-Poly1305 STREAM + CTX (CMT-4)");
            println!(
                "Length Padding:     {}",
                if p.padding_enabled { "Enabled (Length-Hiding Random + Padme)" } else { "None" }
            );
            println!("Ephemeral X25519:   {}", p.ephemeral_pub_hex);
            println!("Ciphertext Size:    {} bytes", p.ciphertext_len);
            println!(
                "Embedded Signature: 🔒 Concealed inside AEAD payload (verified upon decryption)"
            );
        }
        InspectedFile::Sgpg(s) => {
            let other_sanitized;
            let kind_desc = match s.blob_type.as_deref() {
                Some("file") => "Symmetric Password-Encrypted File (type=file)",
                Some("ed25519") => "Encrypted Ed25519 Signing Private Key Backup (type=ed25519)",
                Some("x25519") => "Encrypted X25519 Decryption Private Key Backup (type=x25519)",
                Some(other) => {
                    other_sanitized = sanitize_for_terminal(other);
                    other_sanitized.as_str()
                }
                None => "Unknown SGPG payload",
            };
            println!(
                "Format:             SGPGv{} (Password-Based Encrypted Container)",
                s.format_version
            );
            println!("Payload Type:       {}", kind_desc);
            let suite = if s.format_version >= 3 {
                "Argon2id + XChaCha20-Poly1305 STREAM + CTX (CMT-4)"
            } else {
                "Argon2id + XChaCha20-Poly1305"
            };
            println!("Algorithm Suite:    {}", suite);
            println!(
                "Length Padding:     {}",
                if s.padding_enabled {
                    "Enabled (Length-Hiding Random + Padme)"
                } else {
                    "None (SGPGv1 Key Backup)"
                }
            );
            let mib_desc = if s.mem_kib >= 1024 && s.mem_kib.is_multiple_of(1024) {
                format!("{} MiB", s.mem_kib / 1024)
            } else {
                format!("{:.2} MiB", s.mem_kib as f64 / 1024.0)
            };
            println!(
                "Argon2id Params:    m_cost={} KiB ({}), t_cost={}, p_cost={}",
                s.mem_kib, mib_desc, s.t_cost, s.p_cost
            );
            println!("Ciphertext Size:    {} bytes", s.ciphertext_len);
            if let Some(fp) = s.fingerprint {
                println!("Bound Fingerprint:  {}", fp);
                if let Some(matched) =
                    keyring.iter().find(|k| k.fingerprint.eq_ignore_ascii_case(&fp))
                {
                    match matched.label {
                        Some(ref lbl) => println!(
                            "Local Keyring:      ✅ Present [{}] in {}",
                            sanitize_for_terminal(lbl),
                            safe_path(keystore_dir)
                        ),
                        None => {
                            println!(
                                "Local Keyring:      ✅ Present in {}",
                                safe_path(keystore_dir)
                            )
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn cmd_key_list(keystore_dir: &Path, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let entries = scan_keystore(keystore_dir)?;
    if json {
        println!("{}", format_key_list_json(keystore_dir, &entries));
        return Ok(());
    }
    if entries.is_empty() {
        println!("📭 No keypairs found in {} directory.", safe_path(keystore_dir));
        println!("   Run 'yacrypt gen-keypair --label <alias>' to generate one.");
        return Ok(());
    }

    println!(
        "🔑 Local Keystore ({} keypair(s) found in {}):",
        entries.len(),
        safe_path(keystore_dir)
    );
    println!("========================================");
    for (idx, entry) in entries.iter().enumerate() {
        match entry.label {
            Some(ref lbl) => {
                println!(
                    "[{}] Label: [{}]  Fingerprint: {}",
                    idx + 1,
                    sanitize_for_terminal(lbl),
                    entry.fingerprint
                )
            }
            None => println!("[{}] Fingerprint: {}", idx + 1, entry.fingerprint),
        }
        let mark = |opt: &Option<PathBuf>| if opt.is_some() { "✅" } else { "❌" };
        println!(
            "    Ed25519 (Sign/Verify): pub={} priv={}",
            mark(&entry.ed25519_pub_path),
            mark(&entry.ed25519_enc_path)
        );
        println!(
            "    X25519  (ECDH Crypt):  pub={} priv={}",
            mark(&entry.x25519_pub_path),
            mark(&entry.x25519_enc_path)
        );
        if let Some(ref x_enc) = entry.x25519_enc_path {
            println!("    Decrypt Private Key:   {}", safe_path(x_enc));
        }
    }
    Ok(())
}

pub fn cmd_key_show(
    keystore_dir: &Path,
    selector: Option<&str>,
    x25519_only: bool,
    ed25519_only: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let entry = match selector {
        Some(sel) => find_keyring_entry(keystore_dir, sel)?,
        None => {
            let entries = scan_keystore(keystore_dir)?;
            match entries.len() {
                0 => {
                    return Err(format!(
                        "No keypairs found in {}; run 'yacrypt gen-keypair' first",
                        safe_path(keystore_dir)
                    )
                    .into());
                }
                1 => entries.into_iter().next().unwrap(),
                _ if is_interactive_tty() => select_keyring_entry_interactively(
                    keystore_dir,
                    "Select keypair to display Bech32m public keys",
                    "No keypairs found in keystore",
                    |_| true,
                )?,
                _ => {
                    return Err(
                        "Multiple keypairs found; specify <label|fingerprint> or run on an interactive TTY"
                            .into(),
                    );
                }
            }
        }
    };

    let display = read_keyring_entry_public_keys(&entry)?;
    if x25519_only {
        let x_pub = display.x25519_bech32.ok_or_else(|| {
            format!("Key {} is missing its X25519 public key", entry.display_name())
        })?;
        println!("{}", x_pub);
        return Ok(());
    }
    if ed25519_only {
        let ed_pub = display.ed25519_bech32.ok_or_else(|| {
            format!("Key {} is missing its Ed25519 public key", entry.display_name())
        })?;
        println!("{}", ed_pub);
        return Ok(());
    }

    println!("🔑 Public Key Details");
    println!("========================================");
    if let Some(ref lbl) = display.label {
        println!("Label:             [{}]", sanitize_for_terminal(lbl));
    }
    println!("Fingerprint:       {}", display.fingerprint);
    match display.x25519_bech32 {
        Some(ref x) => println!("X25519  (Encrypt): {}", x),
        None => println!("X25519  (Encrypt): ❌ Missing"),
    }
    match display.ed25519_bech32 {
        Some(ref ed) => println!("Ed25519 (Verify):  {}", ed),
        None => println!("Ed25519 (Verify):  ❌ Missing"),
    }
    Ok(())
}

pub fn cmd_key_verify(
    keystore_dir: &Path,
    selector: Option<&str>,
    passphrase_fd: Option<u32>,
) -> Result<(), Box<dyn std::error::Error>> {
    let entry = match selector {
        Some(sel) => find_keyring_entry(keystore_dir, sel)?,
        None => {
            let candidates: Vec<_> = scan_keystore(keystore_dir)?
                .into_iter()
                .filter(|e| e.ed25519_enc_path.is_some() && e.x25519_enc_path.is_some())
                .collect();
            match candidates.len() {
                0 => {
                    return Err(format!(
                        "No local keypair with encrypted private keys found in {}",
                        safe_path(keystore_dir)
                    )
                    .into());
                }
                1 => candidates.into_iter().next().unwrap(),
                _ if is_interactive_tty() => select_keyring_entry_interactively(
                    keystore_dir,
                    "Select keypair to verify backup integrity and password",
                    "No local keypair with encrypted private keys found in keystore",
                    |e| e.ed25519_enc_path.is_some() && e.x25519_enc_path.is_some(),
                )?,
                _ => {
                    return Err(
                        "Multiple keypairs found; specify <label|fingerprint> or run on an interactive TTY"
                            .into(),
                    );
                }
            }
        }
    };

    let prepared = PreparedKeyVerify::prepare(keystore_dir, &entry.fingerprint)?;
    let safe_disp = sanitize_for_terminal(&prepared.display_name());
    let prompt = format!("Enter backup password to verify {}", safe_disp);
    let report = unlock_private_key_with_source(&prompt, passphrase_fd, |pass| {
        run_with_cli_progress_symmetric(|ctrl| prepared.execute_with_control(pass, ctrl))
    })?;

    println!("🔎 Keypair Backup Integrity Self-Check (Read-Only)");
    println!("========================================");
    if let Some(ref lbl) = report.label {
        println!("Label:                [{}]", sanitize_for_terminal(lbl));
    }
    println!("Fingerprint:          {}", report.fingerprint);
    println!(
        "Ed25519 Private Key:  ✅ Unlocked & verified (m={} KiB, t={}, p={}) [mode {:04o}]",
        report.ed25519_argon2.0,
        report.ed25519_argon2.1,
        report.ed25519_argon2.2,
        report.ed25519_priv_mode
    );
    println!(
        "Ed25519 Public Key:   {}",
        if report.ed25519_pub_verified {
            "✅ Matches public_<FP>.asc & SHA-256 fingerprint"
        } else {
            "⚠️  public_<FP>.asc not present (AAD fingerprint verified)"
        }
    );
    println!(
        "X25519  Private Key:  ✅ Unlocked & verified (m={} KiB, t={}, p={}) [mode {:04o}]",
        report.x25519_argon2.0,
        report.x25519_argon2.1,
        report.x25519_argon2.2,
        report.x25519_priv_mode
    );
    println!(
        "X25519  Public Key:   {}",
        if report.x25519_pub_verified {
            "✅ Matches derived public key in x25519_public_<FP>.asc"
        } else {
            "⚠️  x25519_public_<FP>.asc not present (derived key valid)"
        }
    );
    println!(
        "Keystore Directory:   {} [mode {:04o}, expected 0700]",
        if report.keystore_dir_strict { "✅ Strict" } else { "⚠️  Permissive" },
        report.keystore_dir_mode
    );

    if report.permission_warnings.is_empty() {
        println!("Permissions Audit:    ✅ All checked paths meet 0700/0600 baseline");
    } else {
        println!(
            "Permissions Audit:    ⚠️  {} warning(s) detected:",
            report.permission_warnings.len()
        );
        for warn in &report.permission_warnings {
            println!(
                "   - {} has mode {:04o} (expected {:04o}); fix: chmod {:04o} {}",
                safe_path(&warn.path),
                warn.actual_mode,
                warn.expected_mode,
                warn.expected_mode,
                safe_path(&warn.path)
            );
        }
    }
    println!("🔒 Zero plaintext written to disk; all unlocked private keys zeroized in memory.");
    Ok(())
}

pub fn cmd_key_label(
    keystore_dir: &Path,
    selector: &str,
    label: Option<&str>,
    clear: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let entry = find_keyring_entry(keystore_dir, selector)?;
    if clear {
        set_key_label(keystore_dir, &entry.fingerprint, None)?;
        println!("✅ Cleared local label for key {}", entry.fingerprint);
        return Ok(());
    }
    let Some(lbl) = label.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err("Provide a <LABEL> to set, or pass --clear to remove an existing label".into());
    };
    set_key_label(keystore_dir, &entry.fingerprint, Some(lbl))?;
    println!(
        "✅ Assigned local label [{}] to key {}",
        sanitize_for_terminal(lbl),
        entry.fingerprint
    );
    Ok(())
}

pub fn cmd_key_export(
    keystore_dir: &Path,
    selector: Option<&str>,
    output: Option<&Path>,
    passphrase_fd: Option<u32>,
    force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let entry = match selector {
        Some(sel) => find_keyring_entry(keystore_dir, sel)?,
        None if is_interactive_tty() => select_keyring_entry_interactively(
            keystore_dir,
            "Select own keypair to export signed public key bundle",
            "No signable keypair (with Ed25519 private key) found in keystore",
            |e| {
                e.ed25519_pub_path.is_some()
                    && e.x25519_pub_path.is_some()
                    && e.ed25519_enc_path.is_some()
            },
        )?,
        None => {
            return Err(
                "Missing key selector <label|fingerprint>; specify one or run on an interactive TTY"
                    .into(),
            );
        }
    };

    let to_stdout = output.is_some_and(|p| p == Path::new("-"));
    let prepared = if to_stdout {
        PreparedKeyBundleExport::prepare_to_stdout(keystore_dir, &entry.fingerprint)?
    } else {
        PreparedKeyBundleExport::prepare(keystore_dir, &entry.fingerprint, output, force)?
    };
    let safe_disp = sanitize_for_terminal(prepared.display_name());
    let prompt = format!("Enter Ed25519 signing key password to sign bundle ({})", safe_disp);

    if to_stdout {
        let (_fp, bundle_text) = unlock_private_key_with_source(&prompt, passphrase_fd, |pass| {
            run_with_cli_progress_symmetric(|ctrl| {
                prepared.execute_to_string_attempt_with_control(pass, ctrl)
            })
        })?;
        let mut out = io::stdout().lock();
        out.write_all(bundle_text.as_bytes())?;
        out.flush()?;
        return Ok(());
    }

    let (fp, out_path) = unlock_private_key_with_source(&prompt, passphrase_fd, |pass| {
        run_with_cli_progress_symmetric(|ctrl| prepared.execute_attempt_with_control(pass, ctrl))
    })?;
    println!("✅ Signed Ed25519 + X25519 public key bundle exported: {}", safe_path(&out_path));
    println!("   Fingerprint: {}", fp);
    println!(
        "   Share this file with peers; they can run: yacrypt key-import {}",
        safe_path(&out_path)
    );
    Ok(())
}

pub fn cmd_key_import(
    keystore_dir: &Path,
    bundle: &Path,
    label: Option<&str>,
    force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let fp = import_public_key_bundle(keystore_dir, bundle, label, force)?;
    println!(
        "✅ Verified self-signature and imported peer public keys into {}",
        safe_path(keystore_dir)
    );
    println!("   Fingerprint: {}", fp);
    if let Some(lbl) = label.map(str::trim).filter(|s| !s.is_empty()) {
        println!("   Local Label: [{}]", sanitize_for_terminal(lbl));
    }
    Ok(())
}

pub fn cmd_change_key_password(
    keystore_dir: &Path,
    selector: Option<&str>,
    passphrase_fd: Option<u32>,
    new_passphrase_fd: Option<u32>,
) -> Result<(), Box<dyn std::error::Error>> {
    let entry = match selector {
        Some(sel) => find_keyring_entry(keystore_dir, sel)?,
        None if is_interactive_tty() => select_keyring_entry_interactively(
            keystore_dir,
            "Select keypair to rotate backup encryption password",
            "No local keypair with encrypted private keys found in keystore",
            |e| e.ed25519_enc_path.is_some() && e.x25519_enc_path.is_some(),
        )?,
        None => {
            return Err(
                "Missing key selector <label|fingerprint>; specify one or run on an interactive TTY"
                    .into(),
            );
        }
    };

    if let Some(new_fd) = new_passphrase_fd {
        preflight_validate_passphrase_fd(new_fd)?;
    } else if passphrase_fd.is_some() && !is_interactive_tty() {
        return Err(
            "Non-interactive password rotation requires --new-passphrase-fd <FD> (may match --passphrase-fd to read line 2)"
                .into(),
        );
    }

    let prepared = PreparedKeyPasswordChange::prepare(keystore_dir, &entry.fingerprint)?;
    let safe_disp = sanitize_for_terminal(&prepared.display_name());
    let old_prompt = format!("Enter current password for {}", safe_disp);
    // 先验证当前旧口令（--passphrase-fd 单次非交互，或交互式 TTY 最多 3 次重试），通过后再获取新口令
    let unlocked = unlock_private_key_with_source(&old_prompt, passphrase_fd, |old_pass| {
        run_with_cli_progress_symmetric(|ctrl| {
            prepared.unlock_with_old_password_with_control(old_pass, ctrl)
        })
    })?;

    let new_pass = if let Some(new_fd) = new_passphrase_fd {
        read_passphrase_from_fd(new_fd, true)?
    } else {
        match prompt_password_confirm("Enter new backup password") {
            Some(p) => p,
            None => return Err("Failed to read new password".into()),
        }
    };

    let fp = run_with_cli_progress_symmetric(|ctrl| {
        unlocked.finish_rotation_with_control(&new_pass, ctrl)
    })?;
    println!("✅ Rotated backup password for Ed25519 + X25519 private keys ({})", fp);
    Ok(())
}

pub fn cmd_generate_strong_password(length: usize) -> Result<(), Box<dyn std::error::Error>> {
    let pw = generate_strong_password(length)?;
    println!("{}", pw.as_str());
    Ok(())
}

pub fn cmd_generate_protected_key(
    keystore_dir: &Path,
    label: Option<&str>,
    passphrase_fd: Option<u32>,
) -> Result<(), Box<dyn std::error::Error>> {
    preflight_validate_new_label(keystore_dir, label)?;
    let user_pass = resolve_backup_password_choice(passphrase_fd)?;
    let keys = run_with_cli_progress_symmetric(|ctrl| {
        generate_and_store_keys_with_label_with_control(
            keystore_dir,
            user_pass.as_deref().map(|s| s.as_str()),
            label,
            ctrl,
        )
    })?;
    print_generated_keys_notice(&keys, label);

    println!(
        "✅ Ed25519 keypair generated and encrypted backup written to: {}",
        safe_path(&keys.enc_path)
    );
    println!("✅ Ed25519 public key written to: {}", safe_path(&keys.pub_path));
    println!("✅ X25519 keypair generated for encryption");
    println!("✅ X25519 public key written to: {}", safe_path(&keys.x25519_pub_path));
    println!("✅ X25519 private key encrypted: {}", safe_path(&keys.x25519_enc_path));
    println!("Fingerprint: {}", keys.fingerprint);

    Ok(())
}

pub fn cmd_decrypt_backup(
    keystore_dir: &Path,
    enc_arg: Option<&str>,
    out: Option<&Path>,
    passphrase_fd: Option<u32>,
    force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let enc_path = match enc_arg.filter(|s| !s.trim().is_empty()) {
        Some(arg) => resolve_signing_key_arg(keystore_dir, arg)?,
        None if is_interactive_tty() => {
            let entry = select_keyring_entry_interactively(
                keystore_dir,
                "Select Ed25519 private key backup to export as PKCS#8 DER",
                "No Ed25519 private key backups found in keystore",
                |e| e.ed25519_enc_path.is_some(),
            )?;
            entry.ed25519_enc_path.unwrap()
        }
        None => {
            return Err(
                "Missing <enc_path|label|fingerprint>; specify one or run on an interactive TTY"
                    .into(),
            );
        }
    };

    preflight_check_input_file_bounded(
        &enc_path,
        MAX_KEY_BACKUP_BYTES,
        "Encrypted file not found",
    )?;
    match inspect_file(&enc_path)? {
        InspectedFile::Sgpg(s) => match s.blob_type.as_deref() {
            Some("ed25519") => {}
            Some(other) => {
                return Err(format!(
                    "Cannot export '{}' key as PKCS#8 DER — only Ed25519 signing keys are supported",
                    sanitize_for_terminal(other)
                )
                .into());
            }
            None => {
                return Err(
                    "Missing key 'type' in AAD — refusing to export unverified key blob".into()
                );
            }
        },
        InspectedFile::Pubenc(p) => {
            return Err(format!(
                "'{}' is a public-key encrypted data file (SCFv{} / .pubenc), not an Ed25519 private key backup; use 'yacrypt decrypt' instead",
                safe_path(&enc_path),
                p.format_version
            )
            .into());
        }
    }

    let planned_out = match out {
        Some(p) => p.to_path_buf(),
        None => default_der_output_path(&enc_path),
    };
    preflight_check_output_path(Some(&enc_path), &planned_out, force)?;

    let out_path =
        unlock_private_key_with_source("Enter backup password", passphrase_fd, |pass| {
            run_with_cli_progress_symmetric(|ctrl| {
                decrypt_backup_with_password_with_control(&enc_path, pass, out, force, ctrl)
            })
        })?;

    println!(
        "✅ Decrypted plaintext Ed25519 private key (PKCS#8 DER, mode 0600) written to: {}",
        safe_path(&out_path)
    );
    println!(
        "⚠️  SENSITIVE PLAINTEXT PRIVATE KEY: protect this .der file and securely delete it once no longer needed."
    );
    Ok(())
}
