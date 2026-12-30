//! YaCrypt — secure key generator, hybrid file encryption CLI & interactive TUI workbench
//! - Ed25519 keypair (PKCS#8 for private key storage)
//! - Argon2id KDF with stored params+salt
//! - XChaCha20-Poly1305 AEAD with random nonce (24 bytes)
//! - mlockall attempt
//! - strict file permissions
//! - zeroize secrets
//! - AAD stored in blob header and used during decrypt

use clap::{CommandFactory, Parser};
use cli::{Cli, Commands};
use std::{
    io::{self, IsTerminal},
    process::ExitCode,
};
use yacrypt::{cli, tui};
use yacrypt_core::{error::CryptError, keystore::resolve_keystore_dir};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if let Some(CryptError::Cancelled(msg)) = err.downcast_ref::<CryptError>() {
                eprintln!("⚠️  {}", yacrypt_core::utils::sanitize_for_terminal(msg));
                return ExitCode::from(130);
            }
            eprintln!("Error: {}", yacrypt_core::utils::sanitize_for_terminal(&err.to_string()));
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let _ = yacrypt_core::utils::disable_core_dumps();
    let mlock_res = yacrypt_core::utils::try_mlockall();

    let cli = Cli::parse();
    let is_tty = io::stdin().is_terminal() && io::stdout().is_terminal();
    let entering_tui =
        matches!(cli.command, Some(Commands::Tui)) || (cli.command.is_none() && is_tty);
    if !entering_tui {
        if let Err(err) = mlock_res {
            eprintln!(
                "⚠️  mlockall failed ({}). Secrets may be swapped to disk.",
                yacrypt_core::utils::sanitize_for_terminal(&err.to_string())
            );
        }
    }
    let keystore_dir = resolve_keystore_dir(cli.keystore_dir.as_deref());

    match &cli.command {
        None => {
            if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
                let mut cmd = Cli::command();
                cmd.print_help()?;
                println!();
                return Ok(());
            }
            tui::run(keystore_dir)
        }
        Some(Commands::Tui) => {
            if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
                return Err(
                    "Interactive TUI requires a terminal (TTY); run 'yacrypt --help' for CLI subcommands."
                        .into(),
                );
            }
            tui::run(keystore_dir)
        }
        Some(Commands::Inspect { file, json }) => cli::cmd_inspect_file(file, &keystore_dir, *json),
        Some(Commands::KeyList { json }) => cli::cmd_key_list(&keystore_dir, *json),
        Some(Commands::KeyShow { key, x25519_only, ed25519_only }) => {
            cli::cmd_key_show(&keystore_dir, key.as_deref(), *x25519_only, *ed25519_only)
        }
        Some(Commands::KeyVerify { key, passphrase_fd }) => {
            cli::cmd_key_verify(&keystore_dir, key.as_deref(), *passphrase_fd)
        }
        Some(Commands::GenPassword { length }) => cli::cmd_generate_strong_password(*length),
        Some(Commands::GenKeypair { label, passphrase_fd }) => {
            cli::cmd_generate_protected_key(&keystore_dir, label.as_deref(), *passphrase_fd)
        }
        Some(Commands::KeyLabel { key, label, clear }) => {
            cli::cmd_key_label(&keystore_dir, key, label.as_deref(), *clear)
        }
        Some(Commands::KeyExport { key, output, passphrase_fd, force }) => cli::cmd_key_export(
            &keystore_dir,
            key.as_deref(),
            output.as_deref(),
            *passphrase_fd,
            *force,
        ),
        Some(Commands::KeyImport { bundle, label, force }) => {
            cli::cmd_key_import(&keystore_dir, bundle, label.as_deref(), *force)
        }
        Some(Commands::ChangeKeyPassword { key, passphrase_fd, new_passphrase_fd }) => {
            cli::cmd_change_key_password(
                &keystore_dir,
                key.as_deref(),
                *passphrase_fd,
                *new_passphrase_fd,
            )
        }
        Some(Commands::DecryptPrivateKey { enc_path, out, passphrase_fd, force }) => {
            cli::cmd_decrypt_backup(
                &keystore_dir,
                enc_path.as_deref(),
                out.as_deref(),
                *passphrase_fd,
                *force,
            )
        }
        Some(Commands::EncryptFileWithKey {
            input,
            public_key,
            output,
            sign_key,
            passphrase_fd,
            force,
        }) => cli::cmd_encrypt_file_with_key_cli(
            &keystore_dir,
            input,
            public_key.as_deref(),
            output.as_deref(),
            sign_key.as_deref(),
            *passphrase_fd,
            *force,
        ),
        Some(Commands::Encrypt {
            input,
            output,
            key,
            sign_key,
            label,
            new_key,
            symmetric,
            auto_password,
            passphrase_fd,
            skip_special,
            instructions,
            no_instructions: _,
            force,
        }) => {
            let mode = if *symmetric {
                cli::EncryptCliMode::Symmetric { auto_password: *auto_password }
            } else if let Some(key_arg) = key.as_deref() {
                cli::EncryptCliMode::ExistingKey { key: key_arg, sign_key: sign_key.as_deref() }
            } else {
                cli::EncryptCliMode::AutoOrNewKey { new_key: *new_key, label: label.as_deref() }
            };
            cli::cmd_encrypt_workflow(
                &keystore_dir,
                &cli::EncryptCliArgs {
                    inputs: input,
                    output: output.as_deref(),
                    mode,
                    passphrase_fd: *passphrase_fd,
                    skip_special: *skip_special,
                    write_instructions: *instructions,
                    force: *force,
                },
            )
        }
        Some(Commands::Decrypt {
            input,
            private_key,
            output,
            extract,
            signer,
            require_signature,
            allow_unsigned,
            symmetric,
            passphrase_fd,
            force,
        }) => cli::cmd_decrypt_workflow(
            &keystore_dir,
            &cli::DecryptCliArgs {
                input,
                private_key: private_key.as_deref(),
                output: output.as_deref(),
                extract: extract.as_deref(),
                signer: signer.as_deref(),
                passphrase_fd: *passphrase_fd,
                require_signature: *require_signature,
                allow_unsigned: *allow_unsigned,
                symmetric: *symmetric,
                force: *force,
            },
        ),
        Some(Commands::Completions { shell }) => cli::cmd_completions(*shell),
    }
}
