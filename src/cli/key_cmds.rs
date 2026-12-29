//! CLI 密钥管理、口令生成与免密透视子命令实现

use super::helpers::{
    is_interactive_tty, preflight_validate_new_label, print_generated_keys_notice,
    prompt_backup_password_choice, prompt_password_confirm, safe_path,
    select_keyring_entry_interactively,
};
use dialoguer::Password;
use std::path::{Path, PathBuf};
use yacrypt_core::{
    constants::MAX_KEY_BACKUP_BYTES,
    keystore::{
        change_keypair_password, decrypt_backup_with_password, default_bundle_output_path,
        export_public_key_bundle, find_keyring_entry, generate_and_store_keys_with_label,
        import_public_key_bundle, resolve_signing_key_arg, scan_keystore, set_key_label,
    },
    password::generate_strong_password,
    utils::{
        default_der_output_path, preflight_check_input_file_bounded, preflight_check_output_path,
        preflight_check_output_path_against, sanitize_for_terminal,
    },
    workflow::{inspect_file, preflight_expect_key_backup_type, InspectedFile},
};
use zeroize::Zeroizing;

pub fn cmd_inspect_file(
    path: &Path,
    keystore_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let info = inspect_file(path)?;
    let keyring = scan_keystore(keystore_dir).unwrap_or_default();

    println!("🔍 File Inspection: {}", safe_path(path));
    println!("========================================");
    match info {
        InspectedFile::Pubenc(p) => {
            println!(
                "Format:             SCFv{} (Hybrid Public-Key Encrypted File)",
                p.format_version
            );
            println!("Algorithm Suite:    X25519 ECDH + HKDF-SHA256 + XChaCha20-Poly1305");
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
            println!("Algorithm Suite:    Argon2id + XChaCha20-Poly1305");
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

pub fn cmd_key_list(keystore_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let entries = scan_keystore(keystore_dir)?;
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

    let safe_disp = sanitize_for_terminal(&entry.display_name());
    let Some(ref ed_enc_path) = entry.ed25519_enc_path else {
        return Err(format!(
            "Cannot sign public key bundle for {}: Ed25519 private key backup is not in local keystore",
            safe_disp
        )
        .into());
    };
    let (Some(ref ed_pub_path), Some(ref x_pub_path)) =
        (&entry.ed25519_pub_path, &entry.x25519_pub_path)
    else {
        return Err(format!(
            "Cannot export public key bundle for {}: missing Ed25519 or X25519 public key file in {}",
            safe_disp,
            safe_path(keystore_dir)
        )
        .into());
    };
    preflight_expect_key_backup_type(ed_enc_path, "ed25519", "Ed25519 signing key")?;

    let planned_out = match output {
        Some(p) => p.to_path_buf(),
        None => default_bundle_output_path(&entry.fingerprint),
    };
    let mut protected: Vec<&Path> =
        vec![ed_pub_path.as_path(), x_pub_path.as_path(), ed_enc_path.as_path()];
    if let Some(ref x_enc_path) = entry.x25519_enc_path {
        protected.push(x_enc_path.as_path());
    }
    if let Some(ref instr_path) = entry.instr_path {
        protected.push(instr_path.as_path());
    }
    preflight_check_output_path_against(&protected, &planned_out, force)?;

    let pass = Zeroizing::new(
        Password::new()
            .with_prompt(format!(
                "Enter Ed25519 signing key password to sign bundle ({})",
                safe_disp
            ))
            .interact()?,
    );

    let (fp, out_path) =
        export_public_key_bundle(keystore_dir, &entry.fingerprint, &pass, output, force)?;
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

    let safe_disp = sanitize_for_terminal(&entry.display_name());
    let (Some(ref ed_enc_path), Some(ref x_enc_path)) =
        (&entry.ed25519_enc_path, &entry.x25519_enc_path)
    else {
        return Err(format!(
            "Key {} does not have both encrypted private keys in {}",
            safe_disp,
            safe_path(keystore_dir)
        )
        .into());
    };
    preflight_expect_key_backup_type(ed_enc_path, "ed25519", "Ed25519 signing key")?;
    preflight_expect_key_backup_type(x_enc_path, "x25519", "X25519 decryption key")?;

    let old_pass = Zeroizing::new(
        Password::new()
            .with_prompt(format!("Enter current password for {}", safe_disp))
            .interact()?,
    );
    let new_pass = match prompt_password_confirm("Enter new backup password") {
        Some(p) => p,
        None => return Err("Failed to read new password".into()),
    };

    let fp = change_keypair_password(keystore_dir, &entry.fingerprint, &old_pass, &new_pass)?;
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
) -> Result<(), Box<dyn std::error::Error>> {
    preflight_validate_new_label(keystore_dir, label)?;
    let user_pass = prompt_backup_password_choice()?;
    let keys = generate_and_store_keys_with_label(
        keystore_dir,
        user_pass.as_deref().map(|s| s.as_str()),
        label,
    )?;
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

    let pass = Zeroizing::new(Password::new().with_prompt("Enter backup password").interact()?);
    let out_path = decrypt_backup_with_password(&enc_path, &pass, out, force)?;

    println!(
        "✅ Decrypted plaintext Ed25519 private key (PKCS#8 DER, mode 0600) written to: {}",
        safe_path(&out_path)
    );
    println!(
        "⚠️  SENSITIVE PLAINTEXT PRIVATE KEY: protect this .der file and securely delete it once no longer needed."
    );
    Ok(())
}
