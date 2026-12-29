//! CLI 参数校验、预检与 4 种 Shell 补全单元测试

use super::{
    cmd_decrypt_workflow,
    helpers::{
        resolve_optional_signing_key, resolve_optional_signing_key_with, sgpg_non_file_guidance,
    },
    render_completions_script, Cli, CompletionShell,
};
use clap::Parser;
use std::{path::PathBuf, process::Command};

#[test]
fn clap_conflicts_and_decrypt_private_key_require_value() {
    assert!(Cli::try_parse_from(["yacrypt", "decrypt", "secret.pubenc", "-p"]).is_err());
    assert!(Cli::try_parse_from(["yacrypt", "encrypt-file-with-key", "-i", "secret.txt", "-p"])
        .is_err());
    assert!(Cli::try_parse_from([
        "yacrypt",
        "encrypt-file-with-key",
        "-i",
        "secret.txt",
        "--public-key"
    ])
    .is_err());
    assert!(Cli::try_parse_from(["yacrypt", "encrypt-file-with-key", "-i", "secret.txt"]).is_ok());
    assert!(Cli::try_parse_from([
        "yacrypt",
        "encrypt-file-with-key",
        "-i",
        "secret.txt",
        "--public-key",
        "alice"
    ])
    .is_ok());
    assert!(
        Cli::try_parse_from(["yacrypt", "decrypt", "secret.pubenc", "-c", "-p", "alice"]).is_err()
    );
    assert!(Cli::try_parse_from([
        "yacrypt",
        "decrypt",
        "secret.pubenc",
        "--signer",
        "alice",
        "--allow-unsigned"
    ])
    .is_err());
    assert!(Cli::try_parse_from(["yacrypt", "key-label", "alice", "newlbl", "--clear"]).is_err());
    assert!(Cli::try_parse_from(["yacrypt", "encrypt", "doc.txt", "-c", "--instructions"]).is_err());
}

#[test]
fn preflight_rejects_swapped_key_backup_types_and_fish_marks_required_values() {
    let dir = std::env::temp_dir().join(format!("yacrypt_cli_unit_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let ks = dir.join("ks");
    let keys =
        yacrypt_core::keystore::generate_and_store_keys_in_dir(&ks, Some("cli-unit-pass-1234"))
            .unwrap();

    // Passing X25519 private key backup to --sign-key must fail preflight before password prompt
    let err_sk = resolve_optional_signing_key(&ks, Some(keys.x25519_enc_path.to_str().unwrap()))
        .unwrap_err();
    assert!(err_sk.to_string().contains("ed25519"), "unexpected error: {}", err_sk);

    // Passing Ed25519 private key backup to decrypt --private-key must fail preflight before password prompt
    let plain = dir.join("m.txt");
    std::fs::write(&plain, b"hi").unwrap();
    let pubenc = yacrypt_core::file_ops::encrypt_file_with_key(
        &plain,
        &keys.x25519_pub_path,
        None,
        Some(&keys.signing_key),
        false,
    )
    .unwrap();
    let err_dec = cmd_decrypt_workflow(
        &ks,
        &pubenc,
        Some(keys.enc_path.to_str().unwrap()),
        None,
        None,
        true,
        false,
        false,
        false,
    )
    .unwrap_err();
    assert!(err_dec.to_string().contains("x25519"), "unexpected error: {}", err_dec);

    // Fish completions mark value-taking options with -r, boolean flags without -r
    let fish = render_completions_script(CompletionShell::Fish);
    assert!(fish.contains("-l 'output' -r"));
    assert!(fish.contains("-l 'signer' -r"));
    assert!(!fish.contains("-l 'force' -r"));

    // PowerShell completions provide native directory completion for --keystore-dir and file path completion for non-flag subcommand args
    let pwsh = render_completions_script(CompletionShell::PowerShell);
    assert!(pwsh.contains("CompleteFilename($wordToComplete)"));
    assert!(pwsh.contains("ProviderContainer"));
    assert!(pwsh.contains("$subcmd -ne 'completions' -and -not $wordToComplete.StartsWith('-')"));
    assert!(pwsh.contains("$tokens = @("));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_sanitizes_bidi_and_ansi_in_guidance_and_preflights_interactive_signing_key() {
    let dir = std::env::temp_dir().join(format!("yacrypt_cli_step3_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 1. sgpg_non_file_guidance must strip raw ANSI escapes and Unicode BiDi RLO from paths & types
    let evil_path = PathBuf::from("/tmp/evil\x1b[31m\u{202e}gpj.exe");
    let msg = sgpg_non_file_guidance(&evil_path, 2, Some("weird\x1b]0;pwn\x07\u{202e}"));
    assert!(!msg.contains('\x1b'), "raw ESC leaked in guidance: {:?}", msg);
    assert!(!msg.contains('\u{202e}'), "raw RLO leaked in guidance: {:?}", msg);

    // 2. Interactive signing-key selection branch MUST also run preflight_expect_key_backup_type
    let ks = dir.join("ks");
    let keys = yacrypt_core::keystore::generate_and_store_keys_in_dir(
        &ks,
        Some("cli-interactive-pw-1234"),
    )
    .unwrap();
    // Corrupt the ed25519 private key file with an x25519 blob to simulate swapped key file in keystore
    std::fs::copy(&keys.x25519_enc_path, &keys.enc_path).unwrap();

    let err = resolve_optional_signing_key_with(&ks, Some(""), || {
        let entry = yacrypt_core::keystore::scan_keystore(&ks)?.into_iter().next().unwrap();
        Ok(entry)
    })
    .unwrap_err();
    assert!(
        err.to_string().contains("ed25519"),
        "interactive signing key branch must reject non-ed25519 backup before password prompt: {}",
        err
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn completions_support_help_subcommands_bash_equals_spaces_and_pwsh_cursor() {
    let dir = std::env::temp_dir().join(format!("yacrypt_comp_batch3_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("space dir")).unwrap();
    std::fs::write(dir.join("my secret file.txt"), b"x").unwrap();

    // 1. All 4 shells complete subcommands for `yacrypt help <TAB>`
    let bash = render_completions_script(CompletionShell::Bash);
    let zsh = render_completions_script(CompletionShell::Zsh);
    let fish = render_completions_script(CompletionShell::Fish);
    let pwsh = render_completions_script(CompletionShell::PowerShell);

    assert!(zsh.contains("help)\n") && zsh.contains("'1:subcommand:(tui "));
    assert!(fish.contains("__fish_seen_subcommand_from help' -f -a 'tui "));
    assert!(pwsh.contains("$subcmd -ne 'help' -and $subcmd -ne 'completions'"));
    assert!(pwsh.contains("'help' { $candidates = @('-h', '--help', 'tui'"));
    assert!(pwsh.contains("$wordToComplete -like '--keystore-dir=*'"));
    assert!(pwsh.contains("$_.Extent.StartOffset -lt $cursorPosition"));

    // 2. Real /bin/bash execution tests for `_yacrypt`:
    //    (a) `yacrypt help <TAB>` completes subcommands (encrypt/decrypt), not filenames
    //    (b) `yacrypt --keystore-dir = /tmp <TAB>` skips `= /tmp` and completes subcommands
    //    (c) `yacrypt encrypt "my "` preserves filenames containing spaces without word splitting
    let script_path = dir.join("yacrypt.bash");
    std::fs::write(&script_path, &bash).unwrap();
    let probe = r#"
set -euo pipefail
source "$1"
cd "$2"

COMP_WORDS=(yacrypt help en)
COMP_CWORD=2
_yacrypt
printf 'HELP=%s\n' "${COMPREPLY[*]}"

COMP_WORDS=(yacrypt --keystore-dir = "space dir" dec)
COMP_CWORD=4
_yacrypt
printf 'EQSUB=%s\n' "${COMPREPLY[*]}"

COMP_WORDS=(yacrypt --keystore-dir = sp)
COMP_CWORD=3
_yacrypt
printf 'EQDIR_COUNT=%d\n' "${#COMPREPLY[@]}"
printf 'EQDIR_ITEM=%s\n' "${COMPREPLY[0]}"

COMP_WORDS=(yacrypt encrypt my)
COMP_CWORD=2
_yacrypt
printf 'SPACE_COUNT=%d\n' "${#COMPREPLY[@]}"
printf 'SPACE_ITEM=%s\n' "${COMPREPLY[0]}"
"#;
    let out = Command::new("/bin/bash")
        .args(["-c", probe, "probe", script_path.to_str().unwrap(), dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success(), "bash probe failed: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("HELP=encrypt-file-with-key encrypt")
            || stdout.contains("HELP=encrypt encrypt-file-with-key"),
        "unexpected HELP:\n{}",
        stdout
    );
    assert!(
        stdout.contains("EQSUB=decrypt-private-key decrypt")
            || stdout.contains("EQSUB=decrypt decrypt-private-key"),
        "unexpected EQSUB:\n{}",
        stdout
    );
    assert!(stdout.contains("EQDIR_COUNT=1"), "dir with space split:\n{}", stdout);
    assert!(stdout.contains("EQDIR_ITEM=space dir"), "unexpected EQDIR_ITEM:\n{}", stdout);
    assert!(stdout.contains("SPACE_COUNT=1"), "filename with space split:\n{}", stdout);
    assert!(stdout.contains("SPACE_ITEM=my secret file.txt"), "unexpected SPACE_ITEM:\n{}", stdout);

    let _ = std::fs::remove_dir_all(&dir);
}
