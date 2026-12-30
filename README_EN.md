# YaCrypt

[ZH](README.md)|[EN](README_EN.md)

## Introduction

`YaCrypt` is a secure file encryption/decryption CLI tool and interactive terminal workbench (TUI) built with modern cryptographic primitives, structured as a `yacrypt-core` (pure data-driven cryptographic library) + `yacrypt` (CLI & Ratatui TUI dual frontend) Cargo workspace.

**Tech Stack:**
- **Key Derivation**: Argon2id (RFC 9106 uniform default `m=64 MiB, t=3, p=4`, GPU/ASIC resistant)
- **Symmetric Encryption**: XChaCha20-Poly1305 STREAM (64 KiB chunked AEAD + 32B CTX CMT-4 key commitment)
- **Key Exchange**: X25519 ECDH + HKDF-SHA256
- **Digital Signature**: Ed25519
- **Public Key Encoding**: BIP-350 Bech32m self-describing keys (`ycxpub1...` / `ycedpub1...`, read-compatible with legacy Base64 `.asc`)
- **Interactive Frontends**: Clap CLI + Ratatui / Crossterm TUI
- **Memory Protection**: Page-isolated `mlock` (`LockedBytes` / `LockedArray<N>`) + `zeroize` + `RLIMIT_CORE=0`

## Requirements

- Rust 1.88+ (Edition 2021)
- Linux / macOS
- **Streaming large-file & directory archive support**: `SCFv3` / `SGPGv3` stream encryption in 64 KiB chunks with O(1) RAM (no 512 MiB cap); directory and multi-path inputs automatically stream uncompressed POSIX PAX/USTAR archives directly into unmodified `SCFv3` / `SGPGv3` containers with zero plaintext temp `.tar` (Fail-Closed on symlinks/FIFOs/sockets/devices by default, opt-in `--skip-special`, all tar metadata sanitized); decryption automatically switches at `128 MiB` between pure-RAM buffering (`<= 128 MiB`, zero unverified bytes touch disk) and same-directory hidden `0600` temp-file atomic publish (`> 128 MiB`, visible only after full CTX & signature verification, with explicit `--extract <DIR>` / `-x` two-pass safe extraction)

## Installation

### Build from Source

```bash
git clone https://github.com/double12gzh/YaCrypt.git
cd YaCrypt
cargo build --release

# Binary located at
target/release/yacrypt
```

### Install to System Path (Optional)

```bash
cargo install --path .
```

---

## Interactive TUI Workbench (4-in-1)

Run `yacrypt` without arguments (or `yacrypt tui`) to launch the full-screen interactive terminal workbench:

```bash
yacrypt
# or
yacrypt tui
```

Includes 4 integrated views and global shortcuts (switch views with `1`-`4` or `Tab` / `Shift+Tab`, press `?` / `F1` to open the built-in File Guide explaining every file's role, audience, secrecy level, and cross-machine usage, press `Shift+L` / `F2` to toggle **English / 中文** live with preference persisted, quit safely and zeroize password buffers with `q` / `Ctrl+C`, close modals, exit edit mode, or safely cancel an active background job with `Esc`):
- **`[1] Keyring`**: Automatically scans `keystore/`, displaying keypair fingerprints, local labels, canonical Bech32m public keys (`ycxpub1...` / `ycedpub1...`), and 5 associated key file roles & secrecy tags (right detail pane scrolls via `PgUp`/`PgDn`/`J`/`K`/`[`/`]` on narrow/tmux splits); press `Enter` to use as encryption recipient in `[2] Encrypt`, `d` to select own key as decryption private key in `[3] Decrypt`, `s` to pin peer/own key as Expected Signer in `[3] Decrypt`, `n` to create a keypair, `y` for borderless copy view, `v` for read-only backup integrity self-check, `e`/`i` to export/import bundles, `l` to label, `p` to rotate password, `r` to refresh.
- **`[2] Encrypt`**: Dual-column layout (form + live preflight panel displaying file size or directory file/dir/hidden counts & `PAX/USTAR` streaming archive status, `SCFv3`/`SGPGv3` protocol, output conflict / output-inside-input alerts, and instant Bech32m checksum & algorithm validation for pasted `ycxpub1...`); supports both single files and directories (press `[Space]` in the File Browser to pick a directory; `Skip special files` activates for directories and dims/skips for regular files); symmetric mode automatically skips and dims N/A fields 4/5/6; password creation/rotation modals show live char-count badges and default-hidden `Ctrl+R` show/hide; all path/label inputs support `←`/`→`/`Home`/`End`/`Delete`/`Ctrl+W` cursor editing; completion summary supports `[d]` to pre-fill generated `.pubenc`/`.enc` into `[3] Decrypt` (never pre-filling passwords or altering trust anchors); File Browser supports `PgUp`/`PgDn`/`Home`/`End`, `/` live filtering, `~` home jump, contextual extension highlighting, and session directory memory.
- **`[3] Decrypt & Verify`**: Suppresses red not-found noise while actively editing path 1, displaying live header inspection once a regular file matches or editing finishes; symmetric `.enc` automatically skips and dims N/A fields 3/4/5; enforces CTX & Ed25519 signature verification before publishing `.pubenc` outputs; includes an `Extract archive (-x)` toggle to safely extract archived directories/files straight into a target directory (zero plaintext temp `.tar`, two-pass Verify-Before-Visible with `0700`/`0600` permissions, live progress, and `Esc` cancel + rollback), and shows a lightweight detected file-type hint in the summary for extensionless decrypted outputs.
- **`[4] Password Gen`**: Adjust password length in real time (`12..=1024`, `←` / `→` ±1, `[` / `]` or `PgDn` / `PgUp` ±16), press `Enter` / `g` to generate rejection-sampled high-entropy passwords without modulo bias (`v` to toggle mask, `p` for borderless plain-text copy view, `c` to wipe memory).
- **Live Background Progress & Safe Cancel**: Heavy cryptographic, large-file streaming, and safe archive extraction operations run in a background worker with a live stage pipeline (`Argon2id` → `Stream Encrypt/Decrypt` → `Verify CTX/Signature` → `Safe Extract / Atomic Publish`), progress bar, and throughput rate; press `Esc` at any time to cooperatively cancel (unwinding cleanly, rolling back partial extractions, deleting temporary files, and zeroizing secrets).

---

## Quick Start: Encrypt → Decrypt Complete Workflow

Below is the most common end-to-end usage flow.

### Step 1: Encrypt a File

```bash
yacrypt encrypt secret.txt --label alice
```

Example output (anonymous output name to hide original filename, skips `.decrypt.txt` by default, and defaults to auto-generating a high-entropy backup password):
```
🔐 Step 1/2: Generating keypair and encrypting keys...
? Auto-generate backup encryption password? (Y/n) › yes
✅ Backup password generated:
   ...
🏷️  Local key label: [alice] (stored only in local 0600 keystore index)
✅ Keys generated and encrypted. Fingerprint: A1B2C3D4...
🔐 Step 2/2: Signing and encrypting file...
✅ File encrypted with public key: 8f3a1c90e4b27d15.pubenc
✅ Complete encryption workflow finished!

📦 Generated files:
   - Encrypted file:        8f3a1c90e4b27d15.pubenc
   - Public key:            ~/.yacrypt/keystore/x25519_public_A1B2C3D4....asc
   - Encrypted private key: ~/.yacrypt/keystore/x25519_private_A1B2C3D4....asc.enc
   - Fingerprint:           A1B2C3D4...

📋 To decrypt this file, run:
   yacrypt decrypt 8f3a1c90e4b27d15.pubenc \
       --private-key ~/.yacrypt/keystore/x25519_private_A1B2C3D4....asc.enc

⚠️  Keep your encryption password safe! It is required for decryption.
```

### Step 2: Decrypt the File

Decrypt using the local label (or private key path / `>=16`-char fingerprint prefix) and specify `-o` to restore `secret.txt`:

```bash
yacrypt decrypt 8f3a1c90e4b27d15.pubenc --private-key alice -o secret.txt
```

Enter the backup password set during encryption to decrypt and automatically enforce & verify the Ed25519 signature and signer fingerprint prior to writing `secret.txt` to disk.

---

## All Commands

> Supports global `--keystore-dir <DIR>` and `YACRYPT_KEYSTORE` (defaults to `0700` `~/.yacrypt/keystore` and never implicitly loads an untrusted `./keystore` from the current working directory).
> For non-interactive scripts, supply passphrases safely via `--passphrase-fd <FD>` (plaintext `--password` flags are strictly prohibited; `change-key-password` also accepts `--new-passphrase-fd <FD>`), and use `inspect --json` / `key-list --json` for machine-readable metadata. `encrypt` natively supports single files, directories, and multi-path streaming archives (zero plaintext temp `.tar`, safely extracted via `decrypt --extract <DIR>` / `-x`), and extensionless decrypted files display a lightweight post-decrypt magic file-type hint without altering protocols or filenames.
> On an interactive TTY, streaming large-file operations, safe archive extraction, and Argon2id KDF steps render a single-line progress bar on `stderr` and support safe `SIGINT` (`Ctrl+C`) cooperative cancellation (cleaning temp files, rolling back partial extractions, zeroizing secrets, and exiting with code `130`); interactive password prompts allow up to **3 immediate retries** on password mismatch (non-TTY / `--passphrase-fd` or wrong decryption key / tampered ciphertext fail immediately without misleading retries).

### 1. `tui` (or run with no arguments) — Launch Interactive Terminal Workbench

```bash
yacrypt
# or
yacrypt tui
```

### 2. `encrypt` — Encrypt Files, Directories, or Multi-Path Archives (Recommended)

One-click encryption (accepts a single file, a directory, or multiple paths; single files use the raw stream directly, while directory or multi-path inputs stream an uncompressed POSIX PAX/USTAR archive straight into unmodified `SCFv3` / `SGPGv3` containers with zero plaintext temp `.tar`, sanitized tar metadata, and default Fail-Closed rejection of symlinks/FIFOs/sockets/devices — pass `--skip-special` to skip and report special entries; outputs anonymous `<16hex>.pubenc` and skips `.decrypt.txt` by default); on an interactive TTY when keys already exist in `keystore/` and neither `--new-key` nor `--label` is given, prompts to choose between reusing an existing key, generating a fresh keypair, or symmetric encryption (passing `--new-key` or running non-interactively stays deterministic and generates a fresh keypair):

```bash
yacrypt encrypt <file|dir>... [--skip-special] [--new-key] [--label <alias>] [--output <out>] [--instructions] [--force]
```

Encrypt with an existing recipient key, inline `ycxpub1...`, or local label (on an interactive TTY, omitting the value after `--key` or `--sign-key` opens a keyring selector; optionally sign with your own `--sign-key`):

```bash
yacrypt encrypt <file|dir>... --key [ycxpub1... | x25519_public.asc | label | fp_prefix] [--sign-key [private.asc.enc | label | fp_prefix]] [--skip-special] [--output <out>] [--instructions] [--force]
```

Encrypt directly with a password in symmetric mode (`-c` / `--symmetric`, `SGPGv3` STREAM + CTX format, no public/private keys needed, outputs anonymous `<16hex>.enc` by default; pass `--auto-password` or press empty Enter interactively to auto-generate a 64-char high-entropy password printed once to stdout):

```bash
yacrypt encrypt <file|dir>... -c [--skip-special] [--auto-password] [--output <out.enc>] [--force]
```

### 3. `decrypt` — Decrypt Files or Safely Extract Archives (Recommended)

Decrypt hybrid public-key encrypted file (`.pubenc`: `SCFv3` STREAM + CTX format; requires valid Ed25519 signature by default unless `--allow-unsigned` is passed; `--private-key` may be omitted on an interactive TTY to select from your keyring; `--require-signature` is the default for `.pubenc` and explicitly rejects unsigned `.enc` symmetric files; pass `--extract <DIR>` / `-x <DIR>` — mutually exclusive with `-o` — to safely extract an archived directory/multi-file payload directly into `<DIR>` without writing any intermediate plaintext `.tar`):

```bash
yacrypt decrypt <file.pubenc> \
    [--private-key <x25519_private_*.asc.enc | label | fp_prefix>] \
    [--signer <ycedpub1... | 64-hex-fingerprint | label | public_<fp>.asc>] \
    [--require-signature] \
    [--allow-unsigned] \
    [--output <out> | --extract <dir>] \
    [--force]
```

Decrypt symmetric password-encrypted file (`.enc`: auto-detects `SGPGv3` headers without `--private-key`; also supports `--extract <DIR>` / `-x <DIR>` for direct safe archive extraction; passing `--require-signature` rejects unsigned `.enc` files):

```bash
yacrypt decrypt <file.enc> [-c] [-o <out> | -x <dir>] [--force]
```

### 4. `inspect` — Inspect Encrypted File or Key Backup Without a Password

Inspect `.pubenc` (`SCFv3`), `.enc` (`SGPGv3`), or `.asc.enc` (`SGPGv1` key backup) header metadata, algorithm suite, padding status, and Argon2id parameters (`SCFv3` signatures are concealed inside the encrypted final trailer) without a password, cross-referencing local `keystore/` (pass `--json` for structured JSON output):

```bash
yacrypt inspect <file.pubenc | file.enc | keystore/private_*.asc.enc> [--json]
```

### 5. `key-list` (alias `keys`) — List Local Keyring

Scan and display all keypair fingerprints, local labels, and Ed25519 / X25519 key file statuses in `keystore/` (pass `--json` for structured JSON metadata with public keys/paths only, never private key material):

```bash
yacrypt key-list [--json]
# or
yacrypt keys --json
```

### 6. `key-show` (alias `show-key`) — Display or Pipe Bech32m Public Keys

Display a keypair's canonical Bech32m public keys (`ycxpub1...` / `ycedpub1...`) and SHA-256 fingerprint (auto-selects when only one key exists, or prompts interactively on TTY); pass `--x25519-only` or `--ed25519-only` to print only the raw single-line Bech32m key to `stdout` for clipboard piping (e.g. `| pbcopy`):

```bash
yacrypt key-show [key] [--x25519-only | --ed25519-only]
# or
yacrypt show-key [key] --x25519-only
```

### 7. `key-verify` (alias `verify-key`) — Read-Only Backup Integrity & Password Self-Check

Audit `keystore/` directory and private key backup permissions against the `0700`/`0600` baseline and test-unlock both Ed25519 and X25519 encrypted private keys in memory, verifying public-key and fingerprint consistency with zero plaintext written to disk and immediate `zeroize` cleanup (auto-selects when only one local keypair exists; supports up to 3 password retries on TTY):

```bash
yacrypt key-verify [key]
# or
yacrypt verify-key [key]
```

### 8. `gen-keypair` — Generate Keypair

```bash
yacrypt gen-keypair [--label <alias>]
```

Generated files:

| File | Description |
|------|-------------|
| `keystore/public_<fp>.asc` | Ed25519 public key (for signature verification) |
| `keystore/x25519_public_<fp>.asc` | X25519 public key (for encryption) |
| `keystore/private_<fp>.asc.enc` | Encrypted Ed25519 private key |
| `keystore/x25519_private_<fp>.asc.enc` | Encrypted X25519 private key |
| `keystore/recovery_instructions_<fp>.txt` | Recovery instructions (with decryption commands) |
| `keystore/labels.tsv` | Local key label index (written when `--label` is set, `0600` permissions, never in ciphertexts) |

### 9. `key-label` — Set or Clear Local Key Label

Set or clear a local key alias stored only in `keystore/labels.tsv` (`0600` permissions, never written into ciphertexts or exported key bundles; `<key>` accepts an existing label, `>=16`-char fingerprint prefix, or key file path):

```bash
yacrypt key-label <key> [label] [--clear]
```

### 10. `key-export` (alias `export-key`) — Export Self-Signed Public Key Bundle

Sign and export a combined Ed25519 + X25519 public key bundle using your local Ed25519 private key (outputs `yacrypt_pubkey_<FP16>.asc` by default; pass `-o -` to stream the signed bundle directly to `stdout` for piping with zero files written; `[key]` accepts a local label, `>=16`-char fingerprint prefix, or key file path, and may be omitted on an interactive TTY to select from your keyring):

```bash
yacrypt key-export [key] [-o <bundle.asc | ->] [--force]
# or
yacrypt export-key [key] -o -
```

### 11. `key-import` (alias `import-key`) — Verify and Import Peer Public Key Bundle

Verify the Ed25519 self-signature binding and X25519 low-order point check, then import a peer's public keys into `keystore/` (optionally assigning a local `--label`):

```bash
yacrypt key-import <bundle.asc> [--label <alias>] [--force]
# or
yacrypt import-key <bundle.asc> [--label <alias>] [--force]
```

### 12. `change-key-password` — Rotate Local Private Keypair Password

Verify the current password first (up to 3 retries on interactive TTY) before prompting twice for the new password, then synchronously rotate the backup encryption password for both local Ed25519 and X25519 encrypted private keys with fresh random salts and nonces (`[key]` accepts a local label, `>=16`-char fingerprint prefix, or key file path, and may be omitted on an interactive TTY to select from your keyring):

```bash
yacrypt change-key-password [key]
```

### 13. `gen-password` — Generate Strong Password

```bash
yacrypt gen-password [--length 32]
```

Generate a random password of specified length (`12..=1024`, default 32 characters) using rejection sampling to eliminate modulo bias.

### 14. `encrypt-file-with-key` — Encrypt with Existing Public Key

`--public-key` accepts inline Bech32m keys (`ycxpub1...`), key file paths, local labels, or `>=16`-char fingerprint prefixes; `--sign-key` accepts private key paths, labels, or fingerprint prefixes; on an interactive TTY, `--public-key` (and the value after `--sign-key`) can be omitted to select from your local keyring (outputs an anonymous random `<16hex>.pubenc` in the input file's directory by default using the `SCFv3` STREAM + CTX container):

```bash
yacrypt encrypt-file-with-key \
    --input document.txt \
    [--public-key <ycxpub1... | x25519_public_*.asc | label | fp_prefix>] \
    [--sign-key [private_*.asc.enc | label | fp_prefix]] \
    [--output <out.pubenc>] \
    [--force]
```

### 15. `decrypt-private-key` — Export Raw Ed25519 Private Key

Decrypt a local Ed25519 private key backup and export its PKCS#8 DER file (accepts `.asc.enc` path, local label, or `>=16`-char fingerprint prefix; omit on an interactive TTY to select from your keyring; omitting `-o` writes `<stem>.der` into the input key's directory — typically the `0700` keystore — rather than the current working directory):

```bash
yacrypt decrypt-private-key [keystore/private_<fp>.asc.enc | label | fp_prefix] [-o output.der] [--force]
```

### 16. `completions` — Generate Shell Auto-Completion Script

Print the auto-completion script for your target shell to stdout (`powershell` also accepts alias `pwsh`):

```bash
yacrypt completions <bash|zsh|fish|powershell>
```

---

## Security Design

- Encrypted data files (`.pubenc`: `SCFv3`; `.enc`: `SGPGv3`) and private key backup containers (`.asc.enc`: `SGPGv1`) contain distinct magic headers + version numbers and enforce cryptographic domain separation via the AAD `type` field (`type=file`, `type=ed25519`, `type=x25519`) to prevent format or key-role confusion; legacy `SCFv1` / `SCFv2` / `SGPGv1 type=file` / `SGPGv2` data containers are retired fail-closed to eliminate downgrade attack surface
- **STREAM chunking + 32B CTX key & header commitment (CMT-4)**: Both `SCFv3` and `SGPGv3` encrypt in 64 KiB STREAM chunks (each using a unique 24B XNonce `nonce_prefix || chunk_index || is_final` and binding `header_hash = SHA256(outer_header)` as chunk AAD), ending with a `0x03` trailer carrying a 32B CTX commitment tag, `total_plaintext_len` / `total_data_chunks` checks, and EOF verification to block multi-key collisions (Invisible Salamanders), reordering, truncation, and trailing injection
- **Offline known-plaintext comparison resistance (`SCFv3`)**: Fresh `.pubenc` files keep Ed25519 signatures enabled by default, moving both signature and verifying key inside the encrypted final trailer (Sign-then-Encrypt over `ephemeral_pub || recipient_pub || header_hash || total_plaintext_len || SHA256(plaintext)`), keeping outer `flags = 0x00` with no plaintext signature or signer fingerprint exposed
- **Length-hiding padding & uniform KDF cost by default**: Both `SCFv3` and `SGPGv3` apply a minimum floor + `OsRng` random jitter + Padmé alignment via `0x02` padding chunks and trailer tail padding; Argon2id uses a single uniform RFC 9106 default (`m=64 MiB, t=3, p=4`) with no sensitivity-tier profile flag so outer headers never leak file sensitivity
- **Self-describing Bech32m public keys**: Newly generated and imported public keys use BIP-350 Bech32m (`ycxpub1...` for X25519, `ycedpub1...` for Ed25519) for cross-machine algorithm separation and checksummed typo protection (with read-only backward compatibility for legacy Base64 `.asc` files)
- **Verify-Before-Visible dual-mode decryption**: Files `<= 128 MiB` decrypt purely in RAM (`Zeroizing<Vec<u8>>`, zero unverified bytes touch disk); files `> 128 MiB` stream into a same-directory hidden `0600` `.yacrypt_dec_<16hex>` file with RAII cleanup and publish atomically only after CTX, EOF, Ed25519 `verify_strict()`, and trust anchor all pass
- Sensitive key material is stored in page-isolated locked memory (`LockedBytes` / `LockedArray<N>`) and zeroized immediately after use (including preallocated TUI password buffers)
- **Zero-plaintext-intermediate streaming directory/multi-file archives & two-pass safe extraction**: Directory or multi-path inputs stream deterministically as an uncompressed POSIX PAX/USTAR byte stream straight into `SCFv3` / `SGPGv3` (no compression to eliminate compression side-channels and zip bombs; sanitized tar headers with `uid=0`, `gid=0`, `mtime=0`, `0700`/`0600`; default Fail-Closed on symlinks/FIFOs/devices; `O_NONBLOCK | O_NOFOLLOW` + open-time byte length/EOF verification against concurrent TOCTOU); `--extract <DIR>` / `-x` never auto-extracts ordinary `.tar` files and executes only after all STREAM chunks, 32B CTX commitment, and Ed25519 signature + trust anchor verify: Pass 1 validates headers/checksums, strict type whitelist (regular files & dirs only), strict relative paths (rejecting `..`, control/BiDi/zero-width), depth/entry/PAX caps, duplicates, and target conflicts with zero disk writes; Pass 2 traverses step-by-step via Unix `openat(..., O_NOFOLLOW | O_DIRECTORY)` creating `0700`/`0600` entries with reverse rollback on failure or cancel
- Output and private key files are written using `create_new` + `O_NOFOLLOW` + `0o600` permissions by default, refusing symlinks, non-regular files, and silent overwrites; `--force` over loose-permission targets atomically replaces with a fresh `0600` inode
- `.pubenc` decryption enforces Ed25519 signature verification by default (do not pass `--allow-unsigned` for untrusted inputs); when receiving files over untrusted channels, pin the expected signer trust anchor with `--signer <ycedpub1... | 64-hex-fingerprint | label | public_<fp>.asc>`, and additionally pass `--require-signature` when the container type itself is untrusted to reject unsigned symmetric `.enc` files
