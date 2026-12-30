//! Clap CLI 参数与子命令定义

use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletionShell {
    Bash,
    Zsh,
    Fish,
    #[value(name = "powershell", alias = "pwsh")]
    PowerShell,
}

#[derive(Parser)]
#[command(
    author,
    version,
    about,
    after_help = "Examples:\n  \
  yacrypt                                                  Launch interactive 4-in-1 TUI workbench\n  \
  yacrypt encrypt report.pdf --key alice --sign-key mykey  Hybrid encrypt & sign (.pubenc)\n  \
  yacrypt encrypt ./project_dir -c --auto-password         Stream-encrypt directory as PAX tar (.enc)\n  \
  yacrypt decrypt <file>.pubenc -p mykey --signer alice    Decrypt & verify signature\n  \
  yacrypt decrypt <file>.enc --extract ./restored_dir      Verify & safely extract archive (-x)\n  \
  yacrypt decrypt <file>.enc --passphrase-fd 3             Non-interactive decrypt via FD\n  \
  yacrypt inspect <file>.pubenc --json                     Inspect header metadata as JSON\n  \
  yacrypt key-list --json                                  List local keyring metadata as JSON"
)]
pub struct Cli {
    /// Custom keystore directory (overrides YACRYPT_KEYSTORE and ~/.yacrypt/keystore)
    #[arg(long, global = true, value_name = "DIR")]
    pub keystore_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Launch interactive 4-in-1 TUI workbench (default when run on a TTY with no subcommand)
    Tui,
    /// Inspect an encrypted file (.pubenc, .enc, or .asc.enc) without a password
    Inspect {
        /// Path to the encrypted file or key backup to inspect
        file: PathBuf,
        /// Output machine-readable JSON metadata (public header / local index only, never secret keys)
        #[arg(long)]
        json: bool,
    },
    /// List all Ed25519 + X25519 keypairs stored in the local keystore directory
    #[command(visible_alias = "keys")]
    KeyList {
        /// Output machine-readable JSON metadata (public fingerprints/keys and index paths only, never private key material)
        #[arg(long)]
        json: bool,
    },
    /// Show Bech32m public keys (ycxpub1... / ycedpub1...) and SHA-256 fingerprint for a keypair
    #[command(visible_alias = "show-key")]
    KeyShow {
        /// Key selector: local label, >=16-char fingerprint prefix, or key file path (auto-selects single key or interactive on TTY)
        key: Option<String>,
        /// Output only the raw X25519 encryption public key (ycxpub1...) to stdout for piping
        #[arg(long, conflicts_with = "ed25519_only")]
        x25519_only: bool,
        /// Output only the raw Ed25519 verifying public key (ycedpub1...) to stdout for piping
        #[arg(long, conflicts_with = "x25519_only")]
        ed25519_only: bool,
    },
    /// Read-only self-check: verify keystore permissions (0700/0600) and test-unlock Ed25519 + X25519 private keys in memory
    #[command(visible_alias = "verify-key")]
    KeyVerify {
        /// Key selector: local label, >=16-char fingerprint prefix, or key file path (auto-selects single key or interactive on TTY)
        key: Option<String>,
        /// Read backup passphrase non-interactively from the given open file descriptor (e.g. 0 or 3)
        #[arg(long, value_name = "FD")]
        passphrase_fd: Option<u32>,
    },
    /// Generate a new Ed25519 and X25519 keypair with encrypted private key backup
    GenKeypair {
        /// Optional local petname/alias stored only in local 0600 keystore index (never in ciphertexts)
        #[arg(long)]
        label: Option<String>,
        /// Read backup passphrase non-interactively from the given open file descriptor (must be >=12 chars)
        #[arg(long, value_name = "FD")]
        passphrase_fd: Option<u32>,
    },
    /// Set or clear a local 0600 petname/alias for a keypair in the keystore
    KeyLabel {
        /// Key selector: existing label, >=16-char hex fingerprint prefix, or key file path
        key: String,
        /// New local label to assign (omit with --clear to remove label)
        label: Option<String>,
        /// Remove the local label from this keypair
        #[arg(long, conflicts_with = "label")]
        clear: bool,
    },
    /// Export a self-signed Ed25519 + X25519 public key bundle (.asc) for sharing (pass -o - to write to stdout)
    #[command(visible_alias = "export-key")]
    KeyExport {
        /// Key selector: local label, >=16-char fingerprint prefix, or key file path (interactive on TTY if omitted)
        key: Option<String>,
        /// Output bundle file path, or '-' for stdout (default: yacrypt_pubkey_<FP16>.asc)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Read Ed25519 signing key passphrase non-interactively from the given open file descriptor
        #[arg(long, value_name = "FD")]
        passphrase_fd: Option<u32>,
        /// Overwrite output file if it already exists
        #[arg(short, long)]
        force: bool,
    },
    /// Verify self-signature and import a peer's Ed25519 + X25519 public key bundle into keystore
    #[command(visible_alias = "import-key")]
    KeyImport {
        /// Path to the peer's exported public key bundle (.asc)
        bundle: PathBuf,
        /// Optional local petname/alias to assign in local 0600 keystore index
        #[arg(long)]
        label: Option<String>,
        /// Overwrite existing public key files if already imported
        #[arg(short, long)]
        force: bool,
    },
    /// Rotate the backup encryption password for both Ed25519 and X25519 private keys
    ChangeKeyPassword {
        /// Key selector: local label, >=16-char fingerprint prefix, or key file path (interactive on TTY if omitted)
        key: Option<String>,
        /// Read current backup passphrase non-interactively from the given open file descriptor
        #[arg(long, value_name = "FD")]
        passphrase_fd: Option<u32>,
        /// Read new backup passphrase non-interactively from the given open file descriptor (may match --passphrase-fd to read line 2)
        #[arg(long, value_name = "FD")]
        new_passphrase_fd: Option<u32>,
    },
    /// Generate a strong password (print to stdout)
    GenPassword {
        /// Number of characters in the output password (12..=1024, default: 32)
        #[arg(short, long, default_value_t = 32)]
        length: usize,
    },
    /// Decrypt an encrypted Ed25519 private key backup file to produce plaintext private key (PKCS#8 DER format)
    DecryptPrivateKey {
        /// Encrypted Ed25519 backup path, local label, or >=16-char fingerprint prefix (interactive on TTY if omitted)
        enc_path: Option<String>,
        /// Output DER file path (default: <stem>.der in the input key's directory, stripping .asc.enc)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Read backup passphrase non-interactively from the given open file descriptor
        #[arg(long, value_name = "FD")]
        passphrase_fd: Option<u32>,
        /// Overwrite output file if it already exists
        #[arg(short, long)]
        force: bool,
    },
    /// [compat/advanced] Legacy alias for 'encrypt --key': encrypt a file using an existing X25519 public key
    #[command(display_order = 90)]
    EncryptFileWithKey {
        /// Input file to encrypt
        #[arg(short, long)]
        input: PathBuf,
        /// Recipient X25519 public key: inline Bech32m (`ycxpub1...`), .asc path, local label, or >=16-char fingerprint prefix (interactive on TTY if omitted)
        #[arg(short, long)]
        public_key: Option<String>,
        /// Output encrypted file (default: anonymous <random>.pubenc in input directory)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Optional Ed25519 signing private key: .asc.enc path, local label, or >=16-char fingerprint prefix (interactive on TTY if flag value omitted)
        #[arg(long, num_args = 0..=1, default_missing_value = "")]
        sign_key: Option<String>,
        /// Read Ed25519 signing key passphrase non-interactively from the given open file descriptor
        #[arg(long, value_name = "FD", requires = "sign_key")]
        passphrase_fd: Option<u32>,
        /// Overwrite output file if it already exists
        #[arg(short, long)]
        force: bool,
    },
    /// Encrypt file(s) or directory(ies): generate keypair, reuse --key, or password-only --symmetric
    Encrypt {
        /// Input file(s) or directory(ies) to encrypt (directories or multiple paths stream as uncompressed PAX/USTAR tar with zero temp .tar)
        #[arg(required = true, num_args = 1..)]
        input: Vec<PathBuf>,
        /// Output encrypted file (default: anonymous <random>.pubenc, or <random>.enc with --symmetric)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Reuse existing recipient X25519 public key (inline Bech32m `ycxpub1...`, .asc path, local label, or >=16-char fingerprint prefix; interactive on TTY if flag value omitted)
        #[arg(short, long, num_args = 0..=1, default_missing_value = "")]
        key: Option<String>,
        /// Optional Ed25519 signing private key (.asc.enc path, local label, or >=16-char fingerprint prefix; interactive on TTY if flag value omitted) when using --key
        #[arg(long, requires = "key", num_args = 0..=1, default_missing_value = "")]
        sign_key: Option<String>,
        /// Optional local petname/alias for newly generated keypair (stored only in local 0600 keystore index)
        #[arg(long, conflicts_with_all = ["key", "symmetric"])]
        label: Option<String>,
        /// Always generate a fresh Ed25519 + X25519 keypair without prompting to reuse existing keys
        #[arg(long, conflicts_with_all = ["key", "symmetric"])]
        new_key: bool,
        /// Encrypt directly with a password (Argon2id + XChaCha20-Poly1305 STREAM + CTX, SGPGv3 format) without public/private keys
        #[arg(short = 'c', long, conflicts_with_all = ["key", "sign_key"])]
        symmetric: bool,
        /// Auto-generate a 64-char high-entropy password for symmetric (-c) encryption (printed once to stdout)
        #[arg(long, requires = "symmetric", conflicts_with = "passphrase_fd")]
        auto_password: bool,
        /// Read passphrase non-interactively from the given open file descriptor (for -c, --sign-key, or new-key backup)
        #[arg(long, value_name = "FD")]
        passphrase_fd: Option<u32>,
        /// Skip special files (symlinks, FIFOs, sockets, device nodes) instead of failing when archiving directories/multiple paths
        #[arg(long)]
        skip_special: bool,
        /// Write the companion <output>.decrypt.txt instructions file (disabled by default for privacy)
        #[arg(long, conflicts_with = "symmetric")]
        instructions: bool,
        /// Skip writing the companion <output>.decrypt.txt instructions file (default behavior; kept for compatibility)
        #[arg(long, conflicts_with = "instructions")]
        no_instructions: bool,
        /// Overwrite output file if it already exists
        #[arg(short, long)]
        force: bool,
    },
    /// Decrypt file: supports both .pubenc (hybrid public-key) and .enc (symmetric password-encrypted) files
    Decrypt {
        /// Input encrypted file to decrypt (.pubenc or .enc)
        input: PathBuf,
        /// Encrypted X25519 private key (.asc.enc path, local label, or >=16-char fingerprint prefix; interactive on TTY if omitted)
        #[arg(short, long, conflicts_with = "symmetric")]
        private_key: Option<String>,
        /// Output decrypted file (default: input without .pubenc / .enc extension)
        #[arg(short, long, conflicts_with = "extract")]
        output: Option<PathBuf>,
        /// Verify and safely extract decrypted PAX/USTAR tar archive directly into DIR (zero intermediate .tar; conflicts with -o/--output)
        #[arg(short = 'x', long, value_name = "DIR", conflicts_with = "output")]
        extract: Option<PathBuf>,
        /// Expected signer Ed25519 inline Bech32m (`ycedpub1...`), full 64-char hex fingerprint, local label, or public_<FP>.asc path
        #[arg(short, long, conflicts_with = "allow_unsigned")]
        signer: Option<String>,
        /// Explicitly require a valid Ed25519 signature (default for .pubenc; rejects unsigned .enc files)
        #[arg(long)]
        require_signature: bool,
        /// Allow decrypting an unsigned .pubenc file (not recommended)
        #[arg(long, conflicts_with = "require_signature")]
        allow_unsigned: bool,
        /// Force symmetric password decryption mode (auto-detected for SGPGv3 type=file .enc files)
        #[arg(short = 'c', long)]
        symmetric: bool,
        /// Read decryption passphrase non-interactively from the given open file descriptor
        #[arg(long, value_name = "FD")]
        passphrase_fd: Option<u32>,
        /// Overwrite output file if it already exists
        #[arg(short, long)]
        force: bool,
    },
    /// Generate shell auto-completion script to stdout (bash, zsh, fish, powershell)
    Completions {
        /// Target shell
        shell: CompletionShell,
    },
}
