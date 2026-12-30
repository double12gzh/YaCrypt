//! CLI 文件加解密工作流子命令实现（支持 TTY 进度条、SIGINT 协作取消与口令错误即刻重试）

use super::{
    helpers::{
        is_interactive_tty, preflight_validate_new_label, print_generated_keys_notice,
        prompt_and_load_signing_key, resolve_backup_password_choice, resolve_optional_signing_key,
        resolve_symmetric_encrypt_password, safe_path, select_keyring_entry_interactively,
        sgpg_non_file_guidance, unlock_private_key_with_source, unlock_symmetric_with_source,
    },
    progress::{run_with_cli_progress, run_with_cli_progress_symmetric},
};
use dialoguer::{Confirm, Select};
use std::path::{Path, PathBuf};
use yacrypt_core::{
    file_ops::{
        encrypt_file_with_key_in_dir_with_control, encrypt_file_with_pubkey_bytes_with_control,
        preflight_validate_recipient_pubkey, PreparedSymmetricDecrypt, PreparedSymmetricEncrypt,
    },
    keystore::{
        resolve_decrypt_key_arg, resolve_recipient_key_target, scan_keystore, ResolvedRecipientKey,
    },
    pubkey::encode_x25519_pubkey,
    utils::{
        companion_instructions_path, default_pubenc_output_path, detect_file_type_hint,
        preflight_check_input_file, preflight_check_output_path,
        preflight_check_output_path_against, sanitize_for_terminal,
    },
    workflow::{
        encrypt_workflow_with_existing_key_in_dir_with_control,
        encrypt_workflow_with_inline_pubkey_with_control,
        encrypt_workflow_with_new_keys_opts_with_control, inspect_file,
        preflight_expect_key_backup_type, DecryptOptions, InspectedFile, PreparedPubencDecrypt,
    },
};

/// `yacrypt encrypt` 加密模式（在类型层消除互斥开关的非法组合）
pub enum EncryptCliMode<'a> {
    Symmetric { auto_password: bool },
    ExistingKey { key: &'a str, sign_key: Option<&'a str> },
    AutoOrNewKey { new_key: bool, label: Option<&'a str> },
}

/// `yacrypt encrypt` 子命令参数包
pub struct EncryptCliArgs<'a> {
    pub input: &'a Path,
    pub output: Option<&'a Path>,
    pub mode: EncryptCliMode<'a>,
    pub passphrase_fd: Option<u32>,
    pub write_instructions: bool,
    pub force: bool,
}

/// `yacrypt decrypt` 子命令参数包
#[allow(clippy::struct_excessive_bools)]
pub struct DecryptCliArgs<'a> {
    pub input: &'a Path,
    pub private_key: Option<&'a str>,
    pub output: Option<&'a Path>,
    pub signer: Option<&'a str>,
    pub passphrase_fd: Option<u32>,
    pub require_signature: bool,
    pub allow_unsigned: bool,
    pub symmetric: bool,
    pub force: bool,
}

fn maybe_print_detected_file_type_hint(out_path: &Path) {
    if let Some(hint) = detect_file_type_hint(out_path) {
        println!(
            "💡 Detected file type: {} (.{}) — rename to add '.{}' or re-run with '-o <name>.{}'",
            hint.label, hint.suggested_ext, hint.suggested_ext, hint.suggested_ext
        );
    }
}

enum BareEncryptMode {
    ReuseExisting { recipient_path: PathBuf, sign_key_path: Option<PathBuf> },
    NewKeypair,
    Symmetric,
}

fn maybe_prompt_bare_encrypt_mode(
    keystore_dir: &Path,
    write_instructions: bool,
) -> Result<BareEncryptMode, Box<dyn std::error::Error>> {
    let entries = scan_keystore(keystore_dir)?;
    let has_recipient = entries.iter().any(|e| e.x25519_pub_path.is_some());
    if !has_recipient {
        return Ok(BareEncryptMode::NewKeypair);
    }

    let mut choices =
        vec!["Reuse an existing key from keystore", "Generate a new Ed25519 + X25519 keypair"];
    if !write_instructions {
        choices.push("Symmetric password-only encryption (.enc)");
    }

    let picked = Select::new()
        .with_prompt("Existing keypair(s) found in keystore. How would you like to encrypt?")
        .items(&choices)
        .default(0)
        .interact()?;

    match picked {
        0 => {
            let recipient = select_keyring_entry_interactively(
                keystore_dir,
                "Select recipient X25519 public key",
                "No recipient X25519 public keys found in keystore",
                |e| e.x25519_pub_path.is_some(),
            )?;
            let recipient_path = recipient.x25519_pub_path.clone().unwrap();
            let sign_key_path = if let Some(ref own_ed) = recipient.ed25519_enc_path {
                let sign = Confirm::new()
                    .with_prompt("Sign file with this keypair's Ed25519 key? (recommended)")
                    .default(true)
                    .interact()?;
                if sign {
                    Some(own_ed.clone())
                } else {
                    None
                }
            } else if entries.iter().any(|e| e.ed25519_enc_path.is_some()) {
                let sign = Confirm::new()
                    .with_prompt("Sign file with one of your own Ed25519 keys? (recommended)")
                    .default(true)
                    .interact()?;
                if sign {
                    let signer = select_keyring_entry_interactively(
                        keystore_dir,
                        "Select own Ed25519 signing key",
                        "No Ed25519 signing private keys found in keystore",
                        |e| e.ed25519_enc_path.is_some(),
                    )?;
                    signer.ed25519_enc_path
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(ref sk) = sign_key_path {
                preflight_expect_key_backup_type(sk, "ed25519", "Signing key")?;
            }
            Ok(BareEncryptMode::ReuseExisting { recipient_path, sign_key_path })
        }
        1 => Ok(BareEncryptMode::NewKeypair),
        _ => Ok(BareEncryptMode::Symmetric),
    }
}

fn run_symmetric_encrypt_cli(
    input: &Path,
    output: Option<&Path>,
    auto_password: bool,
    passphrase_fd: Option<u32>,
    force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let prepared = PreparedSymmetricEncrypt::prepare(input, output, force)?;

    println!("🔐 Encrypting file in symmetric password mode (SGPGv3 STREAM + CTX)...");
    let (pass, was_auto) = resolve_symmetric_encrypt_password(auto_password, passphrase_fd)?;

    let out_path =
        run_with_cli_progress_symmetric(|ctrl| prepared.execute_with_control(&pass, ctrl))?;
    if was_auto {
        println!("✅ Encryption password generated:");
        println!("   {}", pass.as_str());
        println!(
            "   ⚠️  IMPORTANT: Save this password securely! You will need it to decrypt this .enc file."
        );
    }
    println!("✅ File symmetrically encrypted: {}", safe_path(&out_path));
    println!("📋 To decrypt, run: yacrypt decrypt {}", safe_path(&out_path));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_existing_key_encrypt_cli(
    keystore_dir: &Path,
    input: &Path,
    planned_out: &Path,
    key_target: &ResolvedRecipientKey,
    resolved_sk_path: Option<&Path>,
    passphrase_fd: Option<u32>,
    write_instructions: bool,
    force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if let ResolvedRecipientKey::File(ref key_path) = key_target {
        preflight_validate_recipient_pubkey(key_path, Some(keystore_dir))?;
        preflight_check_output_path_against(&[input, key_path.as_path()], planned_out, force)?;
    }
    if let Some(sk_path) = resolved_sk_path {
        preflight_check_output_path(Some(sk_path), planned_out, force)?;
        if write_instructions && force {
            let instr_path = companion_instructions_path(planned_out);
            preflight_check_output_path(Some(sk_path), &instr_path, true)?;
        }
    }

    let loaded_sk = match resolved_sk_path {
        Some(sk_path) => Some(prompt_and_load_signing_key(sk_path, passphrase_fd)?),
        None => None,
    };

    let outcome = match key_target {
        ResolvedRecipientKey::File(ref key_path) => {
            println!("🔐 Encrypting file with existing key: {}", safe_path(key_path));
            run_with_cli_progress(|ctrl| {
                encrypt_workflow_with_existing_key_in_dir_with_control(
                    Some(keystore_dir),
                    input,
                    key_path,
                    Some(planned_out),
                    loaded_sk.as_ref(),
                    write_instructions,
                    force,
                    ctrl,
                )
            })?
        }
        ResolvedRecipientKey::Inline(ref pub_bytes) => {
            println!(
                "🔐 Encrypting file with inline Bech32m key: {}",
                encode_x25519_pubkey(pub_bytes)
            );
            run_with_cli_progress(|ctrl| {
                encrypt_workflow_with_inline_pubkey_with_control(
                    input,
                    pub_bytes,
                    Some(planned_out),
                    loaded_sk.as_ref(),
                    write_instructions,
                    force,
                    ctrl,
                )
            })?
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
        println!(
            "✅ File encrypted (no signature — use full workflow or --sign-key for signed encryption)"
        );
    }
    println!();
    println!("📋 To decrypt, you need the corresponding encrypted private key:");
    println!(
        "   yacrypt decrypt {} --private-key <x25519_private_*.asc.enc | label>",
        safe_path(&outcome.encrypted_file)
    );
    println!();
    if outcome.instructions_written {
        println!("📄 Decryption instructions saved to: {}", safe_path(&outcome.instructions_file));
    }
    Ok(())
}

fn run_new_key_encrypt_cli(
    keystore_dir: &Path,
    input: &Path,
    planned_out: &Path,
    label: Option<&str>,
    passphrase_fd: Option<u32>,
    write_instructions: bool,
    force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    preflight_validate_new_label(keystore_dir, label)?;

    println!("🔐 Step 1/2: Generating keypair and encrypting keys...");
    let user_pass = resolve_backup_password_choice(passphrase_fd)?;
    let outcome = run_with_cli_progress(|ctrl| {
        encrypt_workflow_with_new_keys_opts_with_control(
            keystore_dir,
            input,
            user_pass.as_deref().map(|s| s.as_str()),
            Some(planned_out),
            label,
            write_instructions,
            force,
            ctrl,
        )
    })?;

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
        println!("📄 Decryption instructions saved to: {}", safe_path(&outcome.instructions_file));
    }
    println!("⚠️  Keep your encryption password safe! It is required for decryption.");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_encrypt_file_with_key_cli(
    keystore_dir: &Path,
    input: &Path,
    public_key: Option<&str>,
    output: Option<&Path>,
    sign_key: Option<&str>,
    passphrase_fd: Option<u32>,
    force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    preflight_check_input_file(input, "Input file not found")?;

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
        Some(ref sk_path) => Some(prompt_and_load_signing_key(sk_path, passphrase_fd)?),
        None => None,
    };

    let out_path = match pub_key_target {
        ResolvedRecipientKey::File(ref pub_key_path) => run_with_cli_progress(|ctrl| {
            encrypt_file_with_key_in_dir_with_control(
                input,
                pub_key_path,
                Some(planned_out.as_path()),
                loaded_sk.as_ref(),
                force,
                Some(keystore_dir),
                ctrl,
            )
        })?,
        ResolvedRecipientKey::Inline(ref pub_bytes) => run_with_cli_progress(|ctrl| {
            encrypt_file_with_pubkey_bytes_with_control(
                input,
                pub_bytes,
                &[],
                Some(planned_out.as_path()),
                loaded_sk.as_ref(),
                force,
                ctrl,
            )
        })?,
    };
    println!("✅ File encrypted with public key: {}", safe_path(&out_path));
    Ok(())
}

pub fn cmd_encrypt_workflow(
    keystore_dir: &Path,
    args: &EncryptCliArgs<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    preflight_check_input_file(args.input, "Input file not found")?;

    match args.mode {
        EncryptCliMode::Symmetric { auto_password } => run_symmetric_encrypt_cli(
            args.input,
            args.output,
            auto_password,
            args.passphrase_fd,
            args.force,
        ),
        EncryptCliMode::ExistingKey { key: key_arg, sign_key } => {
            if args.passphrase_fd.is_some() && sign_key.is_none() {
                return Err(
                    "--passphrase-fd is not used when encrypting with a recipient public key without --sign-key; pass --sign-key or omit --passphrase-fd"
                        .into(),
                );
            }
            let planned_out = match args.output {
                Some(p) => p.to_path_buf(),
                None => default_pubenc_output_path(args.input),
            };
            preflight_check_output_path(Some(args.input), &planned_out, args.force)?;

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
            let resolved_sk_path = resolve_optional_signing_key(keystore_dir, sign_key)?;
            run_existing_key_encrypt_cli(
                keystore_dir,
                args.input,
                &planned_out,
                &key_target,
                resolved_sk_path.as_deref(),
                args.passphrase_fd,
                args.write_instructions,
                args.force,
            )
        }
        EncryptCliMode::AutoOrNewKey { new_key, label } => {
            let planned_out = match args.output {
                Some(p) => p.to_path_buf(),
                None => default_pubenc_output_path(args.input),
            };
            preflight_check_output_path(Some(args.input), &planned_out, args.force)?;

            // 裸 `yacrypt encrypt <file>` 在交互式 TTY 且本地已有密钥时，主动提醒避免重复建钥（--new-key / --label / --passphrase-fd / 非 TTY 保持确定性）
            if !new_key && label.is_none() && args.passphrase_fd.is_none() && is_interactive_tty() {
                match maybe_prompt_bare_encrypt_mode(keystore_dir, args.write_instructions)? {
                    BareEncryptMode::ReuseExisting { recipient_path, sign_key_path } => {
                        return run_existing_key_encrypt_cli(
                            keystore_dir,
                            args.input,
                            &planned_out,
                            &ResolvedRecipientKey::File(recipient_path),
                            sign_key_path.as_deref(),
                            None,
                            args.write_instructions,
                            args.force,
                        );
                    }
                    BareEncryptMode::Symmetric => {
                        return run_symmetric_encrypt_cli(
                            args.input,
                            args.output,
                            false,
                            None,
                            args.force,
                        );
                    }
                    BareEncryptMode::NewKeypair => {}
                }
            }

            run_new_key_encrypt_cli(
                keystore_dir,
                args.input,
                &planned_out,
                label,
                args.passphrase_fd,
                args.write_instructions,
                args.force,
            )
        }
    }
}

pub fn cmd_decrypt_workflow(
    keystore_dir: &Path,
    args: &DecryptCliArgs<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    let input = args.input;
    let private_key_arg = args.private_key;
    let output = args.output;
    let signer = args.signer;
    let passphrase_fd = args.passphrase_fd;
    let require_signature = args.require_signature;
    let allow_unsigned = args.allow_unsigned;
    let symmetric = args.symmetric;
    let force = args.force;

    preflight_check_input_file(input, "Encrypted file not found")?;

    // 前置流式头部与 AAD 完整性自检：格式错误、非加密文件或已退役旧格式在选钥/输口令之前直接报错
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

            let mut prepared = PreparedSymmetricDecrypt::prepare(input, output, force)?;

            println!("🔓 Decrypting symmetric password-protected file...");
            let out_path =
                unlock_symmetric_with_source("Enter decryption password", passphrase_fd, |pass| {
                    run_with_cli_progress_symmetric(|ctrl| {
                        prepared.execute_attempt_with_control(pass, ctrl)
                    })
                })?;
            println!("✅ Complete decryption workflow finished!");
            println!("   - Decrypted file: {}", safe_path(&out_path));
            maybe_print_detected_file_type_hint(&out_path);
            return Ok(());
        }
        InspectedFile::Pubenc(ref p) if symmetric => {
            return Err(format!(
                "'{}' is a public-key encrypted file (SCFv{} / .pubenc), not a symmetric SGPGv3 file; omit --symmetric and provide --private-key",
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

    let mut prepared = PreparedPubencDecrypt::prepare(keystore_dir, input, &priv_key, opts)?;

    println!("🔓 Unlocking private key and decrypting file...");
    let outcome =
        unlock_private_key_with_source("Enter private key password", passphrase_fd, |pass| {
            run_with_cli_progress(|ctrl| prepared.execute_attempt_with_control(pass, ctrl))
        })?;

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
    maybe_print_detected_file_type_hint(&outcome.decrypted_file);

    Ok(())
}
