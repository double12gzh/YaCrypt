//! CLI 文件加解密工作流子命令实现

use super::helpers::{
    is_interactive_tty, preflight_validate_new_label, print_generated_keys_notice,
    prompt_backup_password_choice, prompt_password_confirm, resolve_optional_signing_key,
    safe_path, select_keyring_entry_interactively, sgpg_non_file_guidance,
};
use dialoguer::Password;
use std::path::Path;
use yacrypt_core::{
    constants::{MAX_IN_MEMORY_CONTAINER_BYTES, MAX_IN_MEMORY_FILE_BYTES},
    file_ops::{
        encrypt_file_with_key_in_dir, encrypt_file_with_pubkey_bytes,
        preflight_validate_recipient_pubkey, PreparedSymmetricDecrypt, PreparedSymmetricEncrypt,
    },
    keystore::{
        load_signing_key_with_password, resolve_decrypt_key_arg, resolve_recipient_key_target,
        ResolvedRecipientKey,
    },
    pubkey::encode_x25519_pubkey,
    utils::{
        companion_instructions_path, default_pubenc_output_path,
        preflight_check_input_file_bounded, preflight_check_output_path,
        preflight_check_output_path_against, sanitize_for_terminal,
    },
    workflow::{
        encrypt_workflow_with_existing_key_in_dir, encrypt_workflow_with_inline_pubkey,
        encrypt_workflow_with_new_keys_opts, inspect_file, DecryptOptions, InspectedFile,
        PreparedPubencDecrypt,
    },
};
use zeroize::Zeroizing;

pub fn cmd_encrypt_file_with_key_cli(
    keystore_dir: &Path,
    input: &Path,
    public_key: Option<&str>,
    output: Option<&Path>,
    sign_key: Option<&str>,
    force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    preflight_check_input_file_bounded(input, MAX_IN_MEMORY_FILE_BYTES, "Input file not found")?;

    let pub_key_target = match public_key.filter(|s| !s.trim().is_empty()) {
        Some(arg) => resolve_recipient_key_target(keystore_dir, arg)?,
        None if is_interactive_tty() => {
            let entry = select_keyring_entry_interactively(
                keystore_dir,
                "Select recipient X25519 public key",
                "No recipient X25519 public keys found in keystore",
                |e| e.x25519_pub_path.is_some(),
            )?;
            ResolvedRecipientKey::File(entry.x25519_pub_path.unwrap())
        }
        None => {
            return Err(
                "Missing --public-key <ycxpub1...|path|label|fingerprint>; specify one or run on an interactive TTY"
                    .into(),
            );
        }
    };

    let planned_out = match output {
        Some(p) => p.to_path_buf(),
        None => default_pubenc_output_path(input),
    };
    match &pub_key_target {
        ResolvedRecipientKey::File(pub_key_path) => {
            preflight_validate_recipient_pubkey(pub_key_path, Some(keystore_dir))?;
            preflight_check_output_path_against(
                &[input, pub_key_path.as_path()],
                &planned_out,
                force,
            )?;
        }
        ResolvedRecipientKey::Inline(_) => {
            preflight_check_output_path(Some(input), &planned_out, force)?;
        }
    }

    let resolved_sign_key = resolve_optional_signing_key(keystore_dir, sign_key)?;
    if let Some(ref sk_path) = resolved_sign_key {
        preflight_check_output_path(Some(sk_path), &planned_out, force)?;
    }

    let loaded_sk = match resolved_sign_key {
        Some(ref sk_path) => {
            let pass = Zeroizing::new(
                Password::new().with_prompt("Enter signing private key password").interact()?,
            );
            Some(load_signing_key_with_password(sk_path, &pass)?)
        }
        None => None,
    };

    let out_path = match pub_key_target {
        ResolvedRecipientKey::File(ref pub_key_path) => encrypt_file_with_key_in_dir(
            input,
            pub_key_path,
            Some(planned_out.as_path()),
            loaded_sk.as_ref(),
            force,
            Some(keystore_dir),
        )?,
        ResolvedRecipientKey::Inline(ref pub_bytes) => encrypt_file_with_pubkey_bytes(
            input,
            pub_bytes,
            &[],
            Some(planned_out.as_path()),
            loaded_sk.as_ref(),
            force,
        )?,
    };
    println!("✅ File encrypted with public key: {}", safe_path(&out_path));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_encrypt_workflow(
    keystore_dir: &Path,
    input: &Path,
    output: Option<&Path>,
    existing_key: Option<&str>,
    sign_key: Option<&str>,
    label: Option<&str>,
    symmetric: bool,
    write_instructions: bool,
    force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    preflight_check_input_file_bounded(input, MAX_IN_MEMORY_FILE_BYTES, "Input file not found")?;

    if symmetric {
        let prepared = PreparedSymmetricEncrypt::prepare(input, output, force)?;

        println!("🔐 Encrypting file in symmetric password mode (SGPGv2)...");
        let pass = match prompt_password_confirm("Enter encryption password") {
            Some(p) => p,
            None => return Err("Failed to read encryption password".into()),
        };
        let out_path = prepared.execute(&pass)?;
        println!("✅ File symmetrically encrypted: {}", safe_path(&out_path));
        println!("📋 To decrypt, run: yacrypt decrypt {}", safe_path(&out_path));
        return Ok(());
    }

    let planned_out = match output {
        Some(p) => p.to_path_buf(),
        None => default_pubenc_output_path(input),
    };
    preflight_check_output_path(Some(input), &planned_out, force)?;

    if let Some(key_arg) = existing_key {
        let key_target = if key_arg.trim().is_empty() {
            if !is_interactive_tty() {
                return Err(
                    "Missing value for --key <ycxpub1...|path|label|fingerprint>; specify one or run on an interactive TTY"
                        .into(),
                );
            }
            let entry = select_keyring_entry_interactively(
                keystore_dir,
                "Select recipient X25519 public key",
                "No recipient X25519 public keys found in keystore",
                |e| e.x25519_pub_path.is_some(),
            )?;
            ResolvedRecipientKey::File(entry.x25519_pub_path.unwrap())
        } else {
            resolve_recipient_key_target(keystore_dir, key_arg)?
        };
        if let ResolvedRecipientKey::File(ref key_path) = key_target {
            preflight_validate_recipient_pubkey(key_path, Some(keystore_dir))?;
            preflight_check_output_path_against(&[input, key_path.as_path()], &planned_out, force)?;
        }

        let resolved_sk_path = resolve_optional_signing_key(keystore_dir, sign_key)?;
        if let Some(ref sk_path) = resolved_sk_path {
            preflight_check_output_path(Some(sk_path), &planned_out, force)?;
            if write_instructions && force {
                let instr_path = companion_instructions_path(&planned_out);
                preflight_check_output_path(Some(sk_path), &instr_path, true)?;
            }
        }

        let loaded_sk = match resolved_sk_path {
            Some(ref sk_path) => {
                let pass = Zeroizing::new(
                    Password::new().with_prompt("Enter signing private key password").interact()?,
                );
                Some(load_signing_key_with_password(sk_path, &pass)?)
            }
            None => None,
        };

        let outcome = match key_target {
            ResolvedRecipientKey::File(ref key_path) => {
                println!("🔐 Encrypting file with existing key: {}", safe_path(key_path));
                encrypt_workflow_with_existing_key_in_dir(
                    Some(keystore_dir),
                    input,
                    key_path,
                    Some(planned_out.as_path()),
                    loaded_sk.as_ref(),
                    write_instructions,
                    force,
                )?
            }
            ResolvedRecipientKey::Inline(ref pub_bytes) => {
                println!(
                    "🔐 Encrypting file with inline Bech32m key: {}",
                    encode_x25519_pubkey(pub_bytes)
                );
                encrypt_workflow_with_inline_pubkey(
                    input,
                    pub_bytes,
                    Some(planned_out.as_path()),
                    loaded_sk.as_ref(),
                    write_instructions,
                    force,
                )?
            }
        };
        println!("✅ File encrypted with public key: {}", safe_path(&outcome.encrypted_file));

        if !outcome.instructions_skipped && !outcome.instructions_written {
            let reason = outcome
                .instructions_error
                .as_deref()
                .unwrap_or("already exists? use --force to overwrite");
            eprintln!(
                "⚠️  Failed to write decryption instructions to {}: {}",
                safe_path(&outcome.instructions_file),
                sanitize_for_terminal(reason)
            );
        }

        if outcome.signed_fingerprint.is_some() {
            println!("✅ File signed and encrypted with existing key");
        } else {
            println!("✅ File encrypted (no signature — use full workflow or --sign-key for signed encryption)");
        }
        println!();
        println!("📋 To decrypt, you need the corresponding encrypted private key:");
        println!(
            "   yacrypt decrypt {} --private-key <x25519_private_*.asc.enc | label>",
            safe_path(&outcome.encrypted_file)
        );
        println!();
        if outcome.instructions_written {
            println!(
                "📄 Decryption instructions saved to: {}",
                safe_path(&outcome.instructions_file)
            );
        }
    } else {
        preflight_validate_new_label(keystore_dir, label)?;

        println!("🔐 Step 1/2: Generating keypair and encrypting keys...");
        let user_pass = prompt_backup_password_choice()?;
        let outcome = encrypt_workflow_with_new_keys_opts(
            keystore_dir,
            input,
            user_pass.as_deref().map(|s| s.as_str()),
            Some(planned_out.as_path()),
            label,
            write_instructions,
            force,
        )?;

        print_generated_keys_notice(&outcome.keys, label);
        println!("✅ Keys generated and encrypted. Fingerprint: {}", outcome.keys.fingerprint);
        println!("🔐 Step 2/2: Signing and encrypting file...");
        println!("✅ File encrypted with public key: {}", safe_path(&outcome.encrypted_file));

        if !outcome.instructions_skipped && !outcome.instructions_written {
            let reason = outcome
                .instructions_error
                .as_deref()
                .unwrap_or("already exists? use --force to overwrite");
            eprintln!(
                "⚠️  Failed to write decryption instructions to {}: {}",
                safe_path(&outcome.instructions_file),
                sanitize_for_terminal(reason)
            );
        }

        println!("✅ Complete encryption workflow finished!");
        println!();
        println!("📦 Generated files:");
        println!("   - Encrypted file:        {}", safe_path(&outcome.encrypted_file));
        println!("   - Public key:            {}", safe_path(&outcome.keys.x25519_pub_path));
        println!("   - Encrypted private key: {}", safe_path(&outcome.keys.x25519_enc_path));
        println!("   - Fingerprint:           {}", outcome.keys.fingerprint);
        println!();
        println!("📋 To decrypt this file, run:");
        println!("   yacrypt decrypt {} \\", safe_path(&outcome.encrypted_file));
        println!("       --private-key {}", safe_path(&outcome.keys.x25519_enc_path));
        println!();
        if outcome.instructions_written {
            println!(
                "📄 Decryption instructions saved to: {}",
                safe_path(&outcome.instructions_file)
            );
        }
        println!("⚠️  Keep your encryption password safe! It is required for decryption.");
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_decrypt_workflow(
    keystore_dir: &Path,
    input: &Path,
    private_key_arg: Option<&str>,
    output: Option<&Path>,
    signer: Option<&str>,
    require_signature: bool,
    allow_unsigned: bool,
    symmetric: bool,
    force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    preflight_check_input_file_bounded(
        input,
        MAX_IN_MEMORY_CONTAINER_BYTES,
        "Encrypted file not found",
    )?;

    // 前置流式头部与 AAD 完整性自检：格式错误、非加密文件或 M-1 签名剥离在选钥/输口令之前直接报错
    let inspected = inspect_file(input)?;

    match inspected {
        InspectedFile::Sgpg(ref s) => {
            if s.blob_type.as_deref() != Some("file") {
                return Err(sgpg_non_file_guidance(
                    input,
                    s.format_version,
                    s.blob_type.as_deref(),
                )
                .into());
            }
            if require_signature || signer.is_some() {
                return Err(format!(
                    "❌ Signature verification FAILED — '{}' is a symmetric password-encrypted file (SGPGv{} type=file) which carries no Ed25519 signature, but --require-signature / --signer was specified. Decrypted content NOT written to disk.",
                    safe_path(input),
                    s.format_version
                )
                .into());
            }
            if private_key_arg.is_some() && !symmetric {
                let safe_in = safe_path(input);
                return Err(format!(
                    "'{}' is a symmetric password-encrypted file (SGPGv{} type=file); omit --private-key and run: yacrypt decrypt {}",
                    safe_in, s.format_version, safe_in
                )
                .into());
            }

            let prepared = PreparedSymmetricDecrypt::prepare(input, output, force)?;

            println!("🔓 Decrypting symmetric password-protected file...");
            let pass = Zeroizing::new(
                Password::new().with_prompt("Enter decryption password").interact()?,
            );
            let out_path = prepared.execute(&pass)?;
            println!("✅ Complete decryption workflow finished!");
            println!("   - Decrypted file: {}", safe_path(&out_path));
            return Ok(());
        }
        InspectedFile::Pubenc(ref p) if symmetric => {
            return Err(format!(
                "'{}' is a public-key encrypted file (SCFv{} / .pubenc), not a symmetric SGPGv2 file; omit --symmetric and provide --private-key",
                safe_path(input),
                p.format_version
            )
            .into());
        }
        InspectedFile::Pubenc(_) => {}
    }

    let priv_key = match private_key_arg.filter(|s| !s.trim().is_empty()) {
        Some(arg) => resolve_decrypt_key_arg(keystore_dir, arg)?,
        None if is_interactive_tty() => {
            let entry = select_keyring_entry_interactively(
                keystore_dir,
                "Select X25519 decryption private key",
                "Missing --private-key <x25519_private_*.asc.enc | label | fingerprint> (no decryption keys in keystore)",
                |e| e.x25519_enc_path.is_some(),
            )?;
            entry.x25519_enc_path.unwrap()
        }
        None => {
            return Err(
                "Missing --private-key <x25519_private_*.asc.enc | label | fingerprint> (required for .pubenc public-key encrypted files)"
                    .into(),
            );
        }
    };

    // SECURITY INVARIANT (YC-010): .pubenc decryption MUST verify Ed25519 signature by default unless --allow-unsigned is passed.
    let opts = DecryptOptions::default()
        .with_output(output.map(Path::to_path_buf))
        .with_signer(signer.map(str::to_string))
        .with_require_signature(!allow_unsigned)
        .with_force(force);

    let prepared = PreparedPubencDecrypt::prepare(keystore_dir, input, &priv_key, opts)?;

    println!("🔓 Step 1/2: Decrypting private key...");
    let pass =
        Zeroizing::new(Password::new().with_prompt("Enter private key password").interact()?);

    println!("🔓 Step 2/2: Decrypting and verifying file...");
    let outcome = prepared.execute(&pass)?;

    match outcome.verified_signer_fingerprint {
        Some(verified_fp) => {
            println!(
                "✅ File signature verified successfully (signer fingerprint: {})",
                verified_fp
            );
        }
        None => {
            println!("ℹ️  No signature embedded in encrypted file, skipping verification");
        }
    }

    println!("✅ Complete decryption workflow finished!");
    println!("   - Decrypted file: {}", safe_path(&outcome.decrypted_file));

    Ok(())
}
