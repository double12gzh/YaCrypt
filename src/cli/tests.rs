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
    std::fs::write(dir.join("glob[1]test.txt"), b"x").unwrap();
    std::fs::write(dir.join("glob1test.txt"), b"x").unwrap();

    // 1. All 4 shells complete subcommands for `yacrypt help <TAB>`, suppress files where appropriate,
    //    and properly guard Zsh eval/compdef & PowerShell quoting/cursor slicing
    let bash = render_completions_script(CompletionShell::Bash);
    let zsh = render_completions_script(CompletionShell::Zsh);
    let fish = render_completions_script(CompletionShell::Fish);
    let pwsh = render_completions_script(CompletionShell::PowerShell);

    assert!(zsh.contains("help)\n") && zsh.contains("'1:subcommand:(tui "));
    assert!(zsh.contains("compdef _yacrypt yacrypt") && zsh.contains("local -A opt_args"));
    assert!(fish.contains("-l keystore-dir -r -f -a '(__fish_complete_directories)'"));
    assert!(fish.contains("-n '__fish_use_subcommand' -f -a 'encrypt'"));
    assert!(fish.contains("__fish_seen_subcommand_from help' -f -a 'tui "));
    assert!(fish.contains("__fish_seen_subcommand_from help' -f -l 'help'"));
    assert!(pwsh.contains("$subcmd -ne 'help' -and $subcmd -ne 'completions'"));
    assert!(pwsh.contains("'help' { $candidates = @('-h', '--help', 'tui'"));
    assert!(pwsh.contains("$unquotedWord -like '--keystore-dir=*'"));
    assert!(pwsh.contains("$_.Extent.EndOffset -lt $cursorPosition"));
    assert!(pwsh.contains("$_.Extent.Text.Trim(\"'\", '\"')"));

    // 2. Real /bin/bash execution tests for `_yacrypt`:
    //    (a) `yacrypt help <TAB>` completes subcommands (encrypt/decrypt), not filenames
    //    (b) `yacrypt --keystore-dir = /tmp <TAB>` skips `= /tmp` and completes subcommands
    //    (c) `yacrypt --keystore-dir =` (Bash 5.x `cur="=" prev="--keystore-dir"`) completes directories
    //    (d) `yacrypt --keystore-dir=sp` with `=` in COMP_WORDBREAKS (Bash 3.2) does NOT double-prefix `--keystore-dir=`
    //    (e) `yacrypt --keystore-dir=sp` without `=` in COMP_WORDBREAKS keeps `--keystore-dir=` prefix
    //    (f) `yacrypt encrypt my` preserves spaces and `yacrypt encrypt glob` does NOT expand `[1]` globs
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

COMP_WORDS=(yacrypt --keystore-dir =)
COMP_CWORD=2
_yacrypt
printf 'B5EQ_COUNT=%d\n' "${#COMPREPLY[@]}"
printf 'B5EQ_ITEM=%s\n' "${COMPREPLY[0]}"

COMP_WORDBREAKS=$' \t\n"\'@><=;|&(:'
COMP_WORDS=(yacrypt --keystore-dir=sp)
COMP_CWORD=1
_yacrypt
printf 'B32EQ_ITEM=%s\n' "${COMPREPLY[0]}"

COMP_WORDBREAKS=$' \t\n"\'@><;|&(:'
COMP_WORDS=(yacrypt --keystore-dir=sp)
COMP_CWORD=1
_yacrypt
printf 'NOEQ_ITEM=%s\n' "${COMPREPLY[0]}"

COMP_WORDS=(yacrypt encrypt my)
COMP_CWORD=2
_yacrypt
printf 'SPACE_COUNT=%d\n' "${#COMPREPLY[@]}"
printf 'SPACE_ITEM=%s\n' "${COMPREPLY[0]}"

COMP_WORDS=(yacrypt encrypt glob)
COMP_CWORD=2
_yacrypt
printf 'GLOB_COUNT=%d\n' "${#COMPREPLY[@]}"
for g in "${COMPREPLY[@]}"; do printf 'GLOB_ITEM=%s\n' "$g"; done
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
    assert!(stdout.contains("B5EQ_COUNT=1"), "Bash 5.x --keystore-dir= failed:\n{}", stdout);
    assert!(stdout.contains("B5EQ_ITEM=space dir"), "unexpected B5EQ_ITEM:\n{}", stdout);
    assert!(
        stdout.contains("B32EQ_ITEM=space dir"),
        "Bash 3.2 --keystore-dir=sp must not double-prefix when = in COMP_WORDBREAKS:\n{}",
        stdout
    );
    assert!(
        stdout.contains("NOEQ_ITEM=--keystore-dir=space dir"),
        "when = not in COMP_WORDBREAKS, must keep --keystore-dir= prefix:\n{}",
        stdout
    );
    assert!(stdout.contains("SPACE_COUNT=1"), "filename with space split:\n{}", stdout);
    assert!(stdout.contains("SPACE_ITEM=my secret file.txt"), "unexpected SPACE_ITEM:\n{}", stdout);
    assert!(stdout.contains("GLOB_COUNT=2"), "unexpected glob count:\n{}", stdout);
    assert!(
        stdout.contains("GLOB_ITEM=glob[1]test.txt") && stdout.contains("GLOB_ITEM=glob1test.txt"),
        "glob characters in filenames must not be expanded:\n{}",
        stdout
    );

    // 3. Real Zsh eval/compdef check (when zsh is installed on host): sourcing/eval'ing the script
    //    must register `_yacrypt` via `compdef` with zero stderr instead of throwing comparguments errors
    if let Some(zsh_bin) =
        ["/bin/zsh", "/usr/bin/zsh"].iter().find(|p| std::path::Path::new(p).exists())
    {
        let zsh_path = dir.join("yacrypt.zsh");
        std::fs::write(&zsh_path, &zsh).unwrap();
        let zcomp = dir.join("zcompdump");
        let zsh_probe = format!(
            "autoload -Uz compinit && compinit -u -d '{}' && source '{}' && [[ \"$_comps[yacrypt]\" == \"_yacrypt\" ]]",
            zcomp.display(),
            zsh_path.display()
        );
        let z_out = Command::new(zsh_bin).args(["-f", "-c", &zsh_probe]).output().unwrap();
        assert!(
            z_out.status.success() && z_out.stderr.is_empty(),
            "zsh source/compdef probe failed (status={:?}, stderr={:?})",
            z_out.status,
            String::from_utf8_lossy(&z_out.stderr)
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_p0_clap_flags_progress_formatting_and_completions() {
    use super::progress::{format_progress_line, format_progress_line_with_sig};
    use std::time::Duration;
    use yacrypt_core::progress::{ProgressStage, ProgressUpdate};

    // 1. New subcommands & flags parse cleanly and enforce conflicts
    assert!(Cli::try_parse_from(["yacrypt", "key-show"]).is_ok());
    assert!(Cli::try_parse_from(["yacrypt", "key-show", "alice", "--x25519-only"]).is_ok());
    assert!(Cli::try_parse_from(["yacrypt", "show-key", "alice", "--ed25519-only"]).is_ok());
    assert!(Cli::try_parse_from([
        "yacrypt",
        "key-show",
        "alice",
        "--x25519-only",
        "--ed25519-only"
    ])
    .is_err());

    assert!(Cli::try_parse_from(["yacrypt", "key-verify"]).is_ok());
    assert!(Cli::try_parse_from(["yacrypt", "verify-key", "alice"]).is_ok());
    assert!(Cli::try_parse_from(["yacrypt", "key-export", "alice", "-o", "-"]).is_ok());

    assert!(Cli::try_parse_from(["yacrypt", "encrypt", "doc.txt", "--new-key"]).is_ok());
    assert!(Cli::try_parse_from(["yacrypt", "encrypt", "doc.txt", "--new-key", "--key", "alice"])
        .is_err());
    assert!(Cli::try_parse_from(["yacrypt", "encrypt", "doc.txt", "--new-key", "-c"]).is_err());
    assert!(Cli::try_parse_from(["yacrypt", "encrypt", "doc.txt", "-c", "--auto-password"]).is_ok());
    assert!(Cli::try_parse_from(["yacrypt", "encrypt", "doc.txt", "--auto-password"]).is_err());

    // 2. Progress formatting handles all stages, zero-byte files, clamping, and throughput
    let zero_line = format_progress_line(
        ProgressUpdate { stage: ProgressStage::Encrypting, processed_bytes: 0, total_bytes: 0 },
        Duration::from_millis(10),
    );
    assert!(zero_line.contains("Encrypting") && !zero_line.contains("NaN"));

    let half_line = format_progress_line(
        ProgressUpdate {
            stage: ProgressStage::Decrypting,
            processed_bytes: 64 * 1024 * 1024,
            total_bytes: 128 * 1024 * 1024,
        },
        Duration::from_secs(1),
    );
    assert!(half_line.contains("50%"), "half_line: {}", half_line);
    assert!(half_line.contains("64.0 MiB / 128.0 MiB"), "half_line: {}", half_line);
    assert!(half_line.contains("64.0 MiB/s"), "half_line: {}", half_line);

    // Worst-case MiB counters + rate must stay <= 80 columns so `\r\x1b[K` never leaves wrapped ghost lines
    let wide_line = format_progress_line(
        ProgressUpdate {
            stage: ProgressStage::Decrypting,
            processed_bytes: 1023 * 1024 * 1024 + 921 * 1024,
            total_bytes: 1023 * 1024 * 1024 + 921 * 1024,
        },
        Duration::from_secs(1),
    );
    let wide_cols = ratatui::text::Line::from(wide_line.as_str()).width();
    assert!(
        wide_cols <= 80,
        "CLI progress bar must fit in 80 cols (got {wide_cols}): {wide_line:?}"
    );

    assert!(format_progress_line(
        ProgressUpdate { stage: ProgressStage::DerivingKey, processed_bytes: 0, total_bytes: 100 },
        Duration::from_millis(5),
    )
    .contains("Argon2id"));
    let verify_pub = format_progress_line_with_sig(
        ProgressUpdate { stage: ProgressStage::Verifying, processed_bytes: 100, total_bytes: 100 },
        Duration::from_millis(5),
        true,
    );
    assert!(verify_pub.contains("CTX") && verify_pub.contains("Ed25519"));
    let verify_sym = format_progress_line_with_sig(
        ProgressUpdate { stage: ProgressStage::Verifying, processed_bytes: 100, total_bytes: 100 },
        Duration::from_millis(5),
        false,
    );
    assert!(verify_sym.contains("CTX") && !verify_sym.contains("Ed25519"));

    // 3. All 4 shell completions include the new P0 commands & flags
    for sh in [
        CompletionShell::Bash,
        CompletionShell::Zsh,
        CompletionShell::Fish,
        CompletionShell::PowerShell,
    ] {
        let script = render_completions_script(sh);
        for token in ["key-show", "key-verify", "new-key", "auto-password"] {
            assert!(script.contains(token), "shell {:?} missing '{}'", sh, token);
        }
    }
}
