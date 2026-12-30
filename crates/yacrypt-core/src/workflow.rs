/// 工作流模块
use crate::constants::{
    LEGACY_SCFV1_MAGIC, MAGIC, MAGIC_V2, MAX_IN_MEMORY_CONTAINER_BYTES, MAX_IN_MEMORY_FILE_BYTES,
    MAX_KEY_BACKUP_BYTES, MAX_KEY_TEXT_BYTES, PUBENC_V2_MAGIC,
};
use crate::crypto::{
    build_pubenc_v2_sig_transcript, decrypt_in_place_with_aad, derive_key_locked,
    derive_pubenc_v2_symmetric_key_locked, read_exact_ciphertext_and_check_eof,
    read_exact_or_format, read_pubenc_v2_header_after_magic, read_sgpg_header_after_magic,
    unpack_encrypted_blob_ref, unpack_pubenc_v2_inner_payload, validate_argon2_params,
    PubencSignature, PubencV2Header,
};
use crate::error::CryptError;
use crate::file_ops::{encrypt_file_with_pubkey_bytes, preflight_validate_recipient_pubkey};
use crate::keystore::{
    generate_and_store_keys_with_label, is_explicit_key_path_syntax, resolve_keystore_dir,
    scan_keystore, set_key_label, validate_key_backup_aad, GeneratedKeys,
};
use crate::pubkey::{
    decode_ed25519_pubkey_str, decode_x25519_pubkey_str, encode_x25519_pubkey,
    is_inline_bech32_pubkey,
};
use crate::secret::LockedArray;
use crate::utils::{
    companion_instructions_path, compute_fingerprint, default_decrypt_output_path,
    default_pubenc_output_path, open_regular_file_nonblocking, parse_aad_map,
    preflight_check_input_file_bounded, preflight_check_output_path,
    preflight_check_output_path_against, read_regular_bytes_bounded, read_regular_string_bounded,
    sanitize_for_terminal, write_file_strict_with_options,
};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use std::{
    fs::File,
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

/// 加密工作流配置选项（安全默认值：不输出伴生 `.decrypt.txt`、不覆盖既有输出、使用随机匿名文件名）
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct EncryptOptions {
    pub output: Option<PathBuf>,
    pub label: Option<String>,
    pub write_instructions: bool,
    pub force: bool,
}

impl EncryptOptions {
    pub fn with_output(mut self, output: Option<PathBuf>) -> Self {
        self.output = output;
        self
    }

    pub fn with_label(mut self, label: Option<String>) -> Self {
        self.label = label;
        self
    }

    pub fn with_instructions(mut self, write_instructions: bool) -> Self {
        self.write_instructions = write_instructions;
        self
    }

    pub fn with_force(mut self, force: bool) -> Self {
        self.force = force;
        self
    }
}

/// 解密工作流配置选项（安全默认值：强制校验 Ed25519 签名、不覆盖既有输出）
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct DecryptOptions {
    pub output: Option<PathBuf>,
    pub signer: Option<String>,
    pub require_signature: bool,
    pub force: bool,
}

impl Default for DecryptOptions {
    fn default() -> Self {
        Self { output: None, signer: None, require_signature: true, force: false }
    }
}

impl DecryptOptions {
    pub fn with_output(mut self, output: Option<PathBuf>) -> Self {
        self.output = output;
        self
    }

    pub fn with_signer(mut self, signer: Option<String>) -> Self {
        self.signer = signer;
        self
    }

    pub fn with_require_signature(mut self, require_signature: bool) -> Self {
        self.require_signature = require_signature;
        self
    }

    pub fn with_force(mut self, force: bool) -> Self {
        self.force = force;
        self
    }
}

/// 免密解析 `.pubenc` (`SCFv2`) 文件头部所得的元信息（签名与签名者公钥均加密隐藏于 AEAD 内层）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PubencInfo {
    pub format_version: u8,
    pub ephemeral_pub_hex: String,
    pub ciphertext_len: usize,
    pub padding_enabled: bool,
}

/// 免密解析 `SGPGv1` / `SGPGv2`（对称加密文件 `.enc` 或加密私钥备份 `.asc.enc`）头部所得的元信息
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SgpgInfo {
    pub format_version: u8,
    pub blob_type: Option<String>,
    pub fingerprint: Option<String>,
    pub mem_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub ciphertext_len: usize,
    pub padding_enabled: bool,
}

/// 通用文件免密自检结果（支持 `SCFv2` 混合公钥文件与 `SGPGv1` 私钥备份 / `SGPGv2` 对称文件）
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectedFile {
    Pubenc(PubencInfo),
    Sgpg(SgpgInfo),
}

/// 复用已有公钥加密的工作流返回结果
pub struct ExistingKeyEncryptOutcome {
    pub encrypted_file: PathBuf,
    pub instructions_file: PathBuf,
    pub instructions_written: bool,
    pub instructions_skipped: bool,
    pub instructions_error: Option<String>,
    pub signed_fingerprint: Option<String>,
}

/// 生成新密钥对并加密的工作流返回结果
pub struct NewKeyEncryptOutcome {
    pub encrypted_file: PathBuf,
    pub instructions_file: PathBuf,
    pub instructions_written: bool,
    pub instructions_skipped: bool,
    pub instructions_error: Option<String>,
    pub keys: GeneratedKeys,
}

/// 解密与验签工作流返回结果
#[derive(Debug)]
pub struct DecryptOutcome {
    pub decrypted_file: PathBuf,
    pub verified_signer_fingerprint: Option<String>,
}

/// 流式解析并校验 `SCFv2` 头部与封闭 AAD（返回完整头部信息且将文件指针停在密文体首字节）
fn read_and_validate_pubenc_v2_header(
    f: &mut File,
    file_len: u64,
) -> Result<(PubencV2Header, String), CryptError> {
    let hdr = read_pubenc_v2_header_after_magic(f, file_len)?;

    let aad_map = parse_aad_map(&hdr.aad)
        .map_err(|e| CryptError::Format(format!("Invalid SCFv2 AAD format: {}", e)))?;
    if aad_map.get("v").map(String::as_str) != Some("2") {
        return Err(CryptError::Format(
            "❌ Header integrity check FAILED — missing or invalid SCFv2 AAD version".into(),
        ));
    }
    let expected_eph_hex = hex::encode(hdr.ephemeral_pub);
    match aad_map.get("ephemeral_pub") {
        Some(eph) if eph.eq_ignore_ascii_case(&expected_eph_hex) => {}
        _ => {
            return Err(CryptError::Format(
                "❌ Header integrity check FAILED — AAD ephemeral_pub mismatch".into(),
            ));
        }
    }
    if aad_map.contains_key("sig_vk") || aad_map.contains_key("flags") {
        return Err(CryptError::Format(
            "❌ Header integrity check FAILED — unexpected plaintext signature field in SCFv2 AAD"
                .into(),
        ));
    }
    if aad_map.len() != 2 {
        return Err(CryptError::Format(
            "❌ Header integrity check FAILED — unexpected extra fields in SCFv2 AAD".into(),
        ));
    }

    Ok((hdr, expected_eph_hex))
}

/// 流式解析 `SCFv2` 头部（复用 `crypto::read_pubenc_v2_header_after_magic` 单一二进制解析器），不读取密文载荷
fn inspect_pubenc_v2_stream_after_magic(
    f: &mut File,
    file_len: u64,
) -> Result<PubencInfo, CryptError> {
    let (hdr, expected_eph_hex) = read_and_validate_pubenc_v2_header(f, file_len)?;
    Ok(PubencInfo {
        format_version: 2,
        ephemeral_pub_hex: expected_eph_hex,
        ciphertext_len: hdr.ciphertext_len,
        padding_enabled: true,
    })
}

/// 流式解析 `SGPGv1` / `SGPGv2` 头部（复用 `crypto::read_sgpg_header_after_magic` 单一二进制解析器），不读取密文载荷
fn inspect_sgpg_stream_after_magic(
    f: &mut File,
    file_len: u64,
    format_version: u8,
) -> Result<SgpgInfo, CryptError> {
    let hdr = read_sgpg_header_after_magic(f, file_len, format_version)?;
    validate_argon2_params(hdr.mem_kib, hdr.t_cost, hdr.p_cost).map_err(CryptError::Format)?;

    let aad_map = parse_aad_map(&hdr.aad)
        .map_err(|e| CryptError::Format(format!("Invalid SGPGv{} AAD: {}", format_version, e)))?;
    if format_version == 1 {
        if aad_map.get("type").map(String::as_str) == Some("file") {
            return Err(CryptError::Format(
                "Legacy unpadded SGPGv1 symmetric file (.enc) format has been retired; re-encrypt with SGPGv2"
                    .into(),
            ));
        }
        let valid_v1_key =
            matches!(aad_map.get("type").map(String::as_str), Some("ed25519" | "x25519"))
                && aad_map
                    .get("fp")
                    .is_some_and(|fp| fp.len() == 64 && fp.chars().all(|c| c.is_ascii_hexdigit()))
                && aad_map.len() == 2;
        if !valid_v1_key {
            return Err(CryptError::Format(
                "Invalid SGPGv1 key backup AAD: expected exact closed keyset 'fp=<64hex>|type=ed25519|x25519'"
                    .into(),
            ));
        }
    }
    if format_version == 2
        && (aad_map.get("type").map(String::as_str) != Some("file")
            || aad_map.get("v").map(String::as_str) != Some("2")
            || aad_map.len() != 2)
    {
        return Err(CryptError::Format(
            "Invalid SGPGv2 AAD: expected exact closed keyset 'type=file|v=2'".into(),
        ));
    }

    Ok(SgpgInfo {
        format_version,
        blob_type: aad_map.get("type").cloned(),
        fingerprint: aad_map.get("fp").cloned(),
        mem_kib: hdr.mem_kib,
        t_cost: hdr.t_cost,
        p_cost: hdr.p_cost,
        ciphertext_len: hdr.ciphertext_len,
        padding_enabled: format_version >= 2,
    })
}

/// 免密流式读取并校验 `.pubenc` (`SCFv2`) 头部结构（不读取密文体；明确拒绝已下线的 `SCFv1`）
pub fn inspect_pubenc_file(path: &Path) -> Result<PubencInfo, CryptError> {
    let (mut f, file_len) = open_regular_file_nonblocking(path, "Encrypted file not found")?;
    let mut magic_buf = [0u8; 5];
    read_exact_or_format(&mut f, &mut magic_buf, "pubenc blob too small")?;
    if &magic_buf == LEGACY_SCFV1_MAGIC {
        Err(CryptError::Format(
            "Legacy SCFv1 (.pubenc) container format has been retired; re-encrypt with SCFv2"
                .into(),
        ))
    } else if &magic_buf == PUBENC_V2_MAGIC {
        inspect_pubenc_v2_stream_after_magic(&mut f, file_len)
    } else {
        Err(CryptError::Format("bad magic — not a valid SCFv2 pubenc file".into()))
    }
}

/// 通用流式免密自检：仅读取容器头部与 AAD，结合文件元数据校验截断/尾随字节，避免全量读盘
pub fn inspect_file(path: &Path) -> Result<InspectedFile, CryptError> {
    let (mut f, file_len) = open_regular_file_nonblocking(path, "File not found")?;

    let mut prefix5 = [0u8; 5];
    match f.read_exact(&mut prefix5) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
            return Err(CryptError::Format(
                "Unrecognized file magic: expected SCFv2 (.pubenc), SGPGv2 (.enc), or SGPGv1 key backup (.asc.enc)"
                    .into(),
            ));
        }
        Err(e) => return Err(CryptError::Io(e)),
    }

    if &prefix5 == LEGACY_SCFV1_MAGIC {
        Err(CryptError::Format(
            "Legacy SCFv1 (.pubenc) container format has been retired; re-encrypt with SCFv2"
                .into(),
        ))
    } else if &prefix5 == PUBENC_V2_MAGIC {
        Ok(InspectedFile::Pubenc(inspect_pubenc_v2_stream_after_magic(&mut f, file_len)?))
    } else if prefix5 == MAGIC[..5] {
        let mut sixth = [0u8; 1];
        match f.read_exact(&mut sixth) {
            Ok(()) if sixth[0] == MAGIC[5] => {
                Ok(InspectedFile::Sgpg(inspect_sgpg_stream_after_magic(&mut f, file_len, 1)?))
            }
            Ok(()) if sixth[0] == MAGIC_V2[5] => {
                Ok(InspectedFile::Sgpg(inspect_sgpg_stream_after_magic(&mut f, file_len, 2)?))
            }
            Ok(()) => Err(CryptError::Format(
                "Unrecognized file magic: expected SCFv2 (.pubenc), SGPGv2 (.enc), or SGPGv1 key backup (.asc.enc)"
                    .into(),
            )),
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => Err(CryptError::Format(
                "Unrecognized file magic: expected SCFv2 (.pubenc), SGPGv2 (.enc), or SGPGv1 key backup (.asc.enc)"
                    .into(),
            )),
            Err(e) => Err(CryptError::Io(e)),
        }
    } else {
        Err(CryptError::Format(
            "Unrecognized file magic: expected SCFv2 (.pubenc), SGPGv2 (.enc), or SGPGv1 key backup (.asc.enc)"
                .into(),
        ))
    }
}

/// 免密前置校验私钥备份文件头，确保其为指定密钥角色（`ed25519` 或 `x25519`）的 `SGPGv1` 私钥备份，
/// 供 CLI 与 TUI 在弹出口令提示和 Argon2id 派生之前共享同一防呆与域分离校验。
pub fn preflight_expect_key_backup_type(
    path: &Path,
    expected_type: &str,
    role_desc: &str,
) -> Result<(), CryptError> {
    preflight_check_input_file_bounded(
        path,
        MAX_KEY_BACKUP_BYTES,
        &format!("{} file not found", role_desc),
    )?;
    let safe_p = sanitize_for_terminal(&path.display().to_string());
    match inspect_file(path)? {
        InspectedFile::Sgpg(s) if s.format_version == 1 => match s.blob_type.as_deref() {
            Some(actual) if actual == expected_type => Ok(()),
            Some(other) => Err(CryptError::Key(format!(
                "Invalid {} '{}': expected SGPGv1 key backup with type={}, got type={}",
                role_desc,
                safe_p,
                expected_type,
                sanitize_for_terminal(other)
            ))),
            None => Err(CryptError::Key(format!(
                "Invalid {} '{}': missing key type={} in SGPGv1 AAD",
                role_desc, safe_p, expected_type
            ))),
        },
        InspectedFile::Sgpg(s) => Err(CryptError::Key(format!(
            "'{}' is an SGPGv{} symmetric data container, not an encrypted {} backup (expected SGPGv1 type={})",
            safe_p, s.format_version, role_desc, expected_type
        ))),
        InspectedFile::Pubenc(p) => Err(CryptError::Key(format!(
            "'{}' is a public-key encrypted data file (SCFv{} / .pubenc), not an encrypted {} backup (expected SGPGv1 type={})",
            safe_p, p.format_version, role_desc, expected_type
        ))),
    }
}

fn display_file_name_only(path: &Path, fallback: &str) -> String {
    path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| fallback.into())
}

// SECURITY INVARIANT (YC-010): Never emit companion .decrypt.txt plaintext hints by default.
/// 使用已有公钥（及可选的已解密签名私钥）执行文件加密（默认不写入伴生 `.decrypt.txt`）
pub fn encrypt_workflow_with_existing_key(
    input: &Path,
    key_path: &Path,
    output: Option<&Path>,
    signing_key: Option<&SigningKey>,
    force: bool,
) -> Result<ExistingKeyEncryptOutcome, CryptError> {
    encrypt_workflow_with_existing_key_opts(input, key_path, output, signing_key, false, force)
}

/// 使用已有公钥执行文件加密（可控制是否写入伴生 `.decrypt.txt` 说明文件）
pub fn encrypt_workflow_with_existing_key_opts(
    input: &Path,
    key_path: &Path,
    output: Option<&Path>,
    signing_key: Option<&SigningKey>,
    write_instructions: bool,
    force: bool,
) -> Result<ExistingKeyEncryptOutcome, CryptError> {
    encrypt_workflow_with_existing_key_in_dir(
        None,
        input,
        key_path,
        output,
        signing_key,
        write_instructions,
        force,
    )
}

/// 使用已校验的 32 字节接收方 X25519 公钥执行文件加密工作流（支持内联 Bech32m `ycxpub1...` 与文件公钥统一通道）
#[allow(clippy::too_many_arguments)]
pub fn encrypt_workflow_with_pubkey_bytes(
    input: &Path,
    recipient_pub: &[u8; 32],
    key_display_name: &str,
    extra_protected_paths: &[&Path],
    output: Option<&Path>,
    signing_key: Option<&SigningKey>,
    write_instructions: bool,
    force: bool,
) -> Result<ExistingKeyEncryptOutcome, CryptError> {
    preflight_check_input_file_bounded(input, MAX_IN_MEMORY_FILE_BYTES, "Input file not found")?;

    let out_path = encrypt_file_with_pubkey_bytes(
        input,
        recipient_pub,
        extra_protected_paths,
        output,
        signing_key,
        force,
    )?;

    let signed_fingerprint =
        signing_key.map(|sk| compute_fingerprint(&sk.verifying_key().to_bytes()));
    let sig_note = match signed_fingerprint {
        Some(ref fp) => format!("Signed with key fingerprint: {}\n", fp),
        None => "Note: This file was encrypted without a signature.\n".to_string(),
    };

    let enc_name = display_file_name_only(&out_path, "encrypted.pubenc");
    let decrypt_instructions = format!(
        "Decryption Instructions\n\
        =======================\n\n\
        Encrypted file: {enc}\n\
        Encrypted with key: {key}\n\n\
        To decrypt this file, run:\n\n\
          yacrypt decrypt {enc} \\\n\
              --private-key <corresponding x25519_private_*.asc.enc>\n\n\
        You will be prompted for the encryption password.\n\n\
        {sig_note}",
        enc = enc_name,
        key = key_display_name,
        sig_note = sig_note,
    );
    let instr_path = companion_instructions_path(&out_path);
    let (instructions_written, instructions_skipped, instructions_error) = if write_instructions {
        let mut protected: Vec<&Path> = Vec::with_capacity(2 + extra_protected_paths.len());
        protected.push(input);
        protected.extend_from_slice(extra_protected_paths);
        protected.push(&out_path);
        match preflight_check_output_path_against(&protected, &instr_path, force).and_then(|()| {
            write_file_strict_with_options(&instr_path, decrypt_instructions.as_bytes(), force)
                .map_err(CryptError::Io)
        }) {
            Ok(()) => (true, false, None),
            Err(e) => (false, false, Some(e.to_string())),
        }
    } else {
        (false, true, None)
    };

    Ok(ExistingKeyEncryptOutcome {
        encrypted_file: out_path,
        instructions_file: instr_path,
        instructions_written,
        instructions_skipped,
        instructions_error,
        signed_fingerprint,
    })
}

/// 在指定密钥环目录上下文中使用已有公钥执行文件加密
pub fn encrypt_workflow_with_existing_key_in_dir(
    keystore_dir: Option<&Path>,
    input: &Path,
    key_path: &Path,
    output: Option<&Path>,
    signing_key: Option<&SigningKey>,
    write_instructions: bool,
    force: bool,
) -> Result<ExistingKeyEncryptOutcome, CryptError> {
    preflight_check_input_file_bounded(input, MAX_IN_MEMORY_FILE_BYTES, "Input file not found")?;
    let pub_bytes = preflight_validate_recipient_pubkey(key_path, keystore_dir)?;
    let key_name = display_file_name_only(key_path, "x25519_public.asc");
    encrypt_workflow_with_pubkey_bytes(
        input,
        &pub_bytes,
        &key_name,
        &[key_path],
        output,
        signing_key,
        write_instructions,
        force,
    )
}

/// 使用内联 Bech32m X25519 公钥 (`ycxpub1...`) 执行文件加密工作流
pub fn encrypt_workflow_with_inline_pubkey(
    input: &Path,
    recipient_pub: &[u8; 32],
    output: Option<&Path>,
    signing_key: Option<&SigningKey>,
    write_instructions: bool,
    force: bool,
) -> Result<ExistingKeyEncryptOutcome, CryptError> {
    let encoded = encode_x25519_pubkey(recipient_pub);
    encrypt_workflow_with_pubkey_bytes(
        input,
        recipient_pub,
        &encoded,
        &[],
        output,
        signing_key,
        write_instructions,
        force,
    )
}

/// 使用结构化 `EncryptOptions` 执行已有公钥加密工作流（安全默认值：跳过 `.decrypt.txt`、禁止静默覆盖）
pub fn encrypt_workflow_with_existing_key_with_options(
    keystore_dir: Option<&Path>,
    input: &Path,
    key_path: &Path,
    signing_key: Option<&SigningKey>,
    opts: &EncryptOptions,
) -> Result<ExistingKeyEncryptOutcome, CryptError> {
    encrypt_workflow_with_existing_key_in_dir(
        keystore_dir,
        input,
        key_path,
        opts.output.as_deref(),
        signing_key,
        opts.write_instructions,
        opts.force,
    )
}

/// 使用结构化 `EncryptOptions` 生成新密钥对并执行签名加密工作流
pub fn encrypt_workflow_with_new_keys_with_options(
    keystore_dir: &Path,
    input: &Path,
    password: Option<&str>,
    opts: &EncryptOptions,
) -> Result<NewKeyEncryptOutcome, CryptError> {
    encrypt_workflow_with_new_keys_opts(
        keystore_dir,
        input,
        password,
        opts.output.as_deref(),
        opts.label.as_deref(),
        opts.write_instructions,
        opts.force,
    )
}

/// 生成全新密钥对、签名并加密文件（默认不写入伴生 `.decrypt.txt`）；若步骤 2 文件加密失败则自动回滚新生成的密钥对
pub fn encrypt_workflow_with_new_keys(
    keystore_dir: &Path,
    input: &Path,
    password: Option<&str>,
    output: Option<&Path>,
    force: bool,
) -> Result<NewKeyEncryptOutcome, CryptError> {
    encrypt_workflow_with_new_keys_opts(keystore_dir, input, password, output, None, false, force)
}

/// 生成全新密钥对（含可选本地别名）、签名并加密文件；前置预检输出路径，若步骤 2 失败则回滚密钥与别名
pub fn encrypt_workflow_with_new_keys_opts(
    keystore_dir: &Path,
    input: &Path,
    password: Option<&str>,
    output: Option<&Path>,
    label: Option<&str>,
    write_instructions: bool,
    force: bool,
) -> Result<NewKeyEncryptOutcome, CryptError> {
    preflight_check_input_file_bounded(input, MAX_IN_MEMORY_FILE_BYTES, "Input file not found")?;

    let planned_out = match output {
        Some(p) => p.to_path_buf(),
        None => default_pubenc_output_path(input),
    };
    preflight_check_output_path(Some(input), &planned_out, force)?;

    let keys = generate_and_store_keys_with_label(keystore_dir, password, label)?;

    let out_path = match crate::file_ops::encrypt_file_with_key_in_dir(
        input,
        &keys.x25519_pub_path,
        Some(planned_out.as_path()),
        Some(&keys.signing_key),
        force,
        Some(keystore_dir),
    ) {
        Ok(p) => p,
        Err(e) => {
            for p in [
                &keys.pub_path,
                &keys.x25519_pub_path,
                &keys.enc_path,
                &keys.x25519_enc_path,
                &keys.instr_path,
            ] {
                let _ = std::fs::remove_file(p);
            }
            if label.is_some() {
                let _ = set_key_label(keystore_dir, &keys.fingerprint, None);
            }
            return Err(CryptError::Crypto(format!(
                "{} (the keypair generated by this run was rolled back)",
                e
            )));
        }
    };

    let enc_name = display_file_name_only(&out_path, "encrypted.pubenc");
    let priv_name = display_file_name_only(&keys.x25519_enc_path, "x25519_private.asc.enc");
    let decrypt_instructions = format!(
        "Decryption Instructions\n\
        =======================\n\n\
        Encrypted file: {enc}\n\
        Fingerprint:    {fp}\n\
        Private key:    {priv_key}\n\n\
        To decrypt this file, run:\n\n\
          yacrypt decrypt {enc} \\\n\
              --private-key {priv_key}\n\n\
        You will be prompted for the backup password\n\
        from key generation (auto-generated or user-set).\n\n\
        ⚠️  IMPORTANT:\n\
        - Keep your encryption password safe\n\
        - Do NOT store the password with this file\n\
        - The encrypted private key file is also required\n",
        enc = enc_name,
        fp = keys.fingerprint,
        priv_key = priv_name,
    );
    let instr_path = companion_instructions_path(&out_path);
    let (instructions_written, instructions_skipped, instructions_error) = if write_instructions {
        let protected = [
            input,
            out_path.as_path(),
            keys.pub_path.as_path(),
            keys.x25519_pub_path.as_path(),
            keys.enc_path.as_path(),
            keys.x25519_enc_path.as_path(),
            keys.instr_path.as_path(),
        ];
        match preflight_check_output_path_against(&protected, &instr_path, force).and_then(|()| {
            write_file_strict_with_options(&instr_path, decrypt_instructions.as_bytes(), force)
                .map_err(CryptError::Io)
        }) {
            Ok(()) => (true, false, None),
            Err(e) => (false, false, Some(e.to_string())),
        }
    } else {
        (false, true, None)
    };

    Ok(NewKeyEncryptOutcome {
        encrypted_file: out_path,
        instructions_file: instr_path,
        instructions_written,
        instructions_skipped,
        instructions_error,
        keys,
    })
}

fn reject_x25519_pubkey_passed_as_signer(
    as_path: &Path,
    key_bytes: Option<&[u8; 32]>,
    keystore_dir: &Path,
) -> Result<(), CryptError> {
    let fname_opt = as_path.file_name().and_then(|s| s.to_str());
    let parent_dir = as_path.parent().unwrap_or_else(|| Path::new("."));

    if let Some(fname) = fname_opt {
        if let Some(rest) = fname.strip_prefix("x25519_public_") {
            let fp_part = rest.strip_suffix(".asc").unwrap_or(rest);
            let suggested = parent_dir.join(format!("public_{}.asc", fp_part));
            return Err(CryptError::Key(format!(
                "Refusing to use X25519 encryption public key '{}' as --signer; provide Ed25519 signing public key '{}' instead",
                as_path.display(),
                suggested.display()
            )));
        }
        if fname.starts_with("x25519_") {
            return Err(CryptError::Key(format!(
                "Refusing to use X25519 key file '{}' as --signer; provide Ed25519 signing public key (public_<FP>.asc) instead",
                as_path.display()
            )));
        }
    }

    if let Some(bytes) = key_bytes {
        // 若文件名为 public_<64位FP>.asc，核对内容 SHA-256 必须与文件名一致（防内容被替换为 X25519 公钥）
        if let Some(fname) = fname_opt {
            if let Some(fp_part) =
                fname.strip_prefix("public_").and_then(|s| s.strip_suffix(".asc"))
            {
                if fp_part.len() == 64 && fp_part.chars().all(|c| c.is_ascii_hexdigit()) {
                    let computed = compute_fingerprint(bytes);
                    if !computed.eq_ignore_ascii_case(fp_part) {
                        return Err(CryptError::Key(format!(
                            "Public key file '{}' content fingerprint ({}) does not match filename fingerprint ({})",
                            as_path.display(),
                            computed,
                            fp_part.to_uppercase()
                        )));
                    }
                }
            }
        }

        // 比对同目录与本地 keystore 中的 x25519_public_*.asc（同目录去重），拦截重命名后的 X25519 公钥
        let mut dirs_to_check: Vec<&Path> = vec![parent_dir];
        let same_dir = parent_dir == keystore_dir
            || parent_dir
                .canonicalize()
                .ok()
                .is_some_and(|p| keystore_dir.canonicalize().ok().is_some_and(|k| p == k));
        if !same_dir {
            dirs_to_check.push(keystore_dir);
        }
        for dir_to_check in dirs_to_check {
            if let Ok(entries) = scan_keystore(dir_to_check) {
                for entry in entries {
                    if let Some(ref x_path) = entry.x25519_pub_path {
                        if let Ok(x_text) = read_regular_string_bounded(
                            x_path,
                            MAX_KEY_TEXT_BYTES,
                            "X25519 public key missing",
                        ) {
                            if let Ok(x_raw) = decode_x25519_pubkey_str(&x_text) {
                                if x_raw.as_slice() == bytes.as_slice() {
                                    let suggested = entry.ed25519_pub_path.unwrap_or_else(|| {
                                        dir_to_check
                                            .join(format!("public_{}.asc", entry.fingerprint))
                                    });
                                    return Err(CryptError::Key(format!(
                                        "Refusing to use X25519 encryption public key '{}' as --signer; provide Ed25519 signing public key '{}' instead",
                                        as_path.display(),
                                        suggested.display()
                                    )));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

fn load_and_verify_signer_ed25519_pubkey(
    as_path: &Path,
    expected_fp: Option<&str>,
    keystore_dir: &Path,
) -> Result<String, CryptError> {
    let content =
        match read_regular_string_bounded(as_path, MAX_KEY_TEXT_BYTES, "Signer key file not found")
        {
            Ok(s) => s,
            Err(CryptError::Format(msg)) => return Err(CryptError::Key(msg)),
            Err(e) => return Err(e),
        };
    reject_x25519_pubkey_passed_as_signer(as_path, None, keystore_dir)?;
    let content_trimmed = content.trim();
    if content_trimmed.starts_with("-----BEGIN YACRYPT PUBLIC KEY BUNDLE") {
        return Err(CryptError::Key(format!(
            "'{}' is a combined public key bundle; import it first via 'yacrypt key-import {}' or pass its Ed25519 public_<FP>.asc / local label",
            as_path.display(),
            as_path.display()
        )));
    }
    let key_bytes = decode_ed25519_pubkey_str(content_trimmed)?;
    reject_x25519_pubkey_passed_as_signer(as_path, Some(&key_bytes), keystore_dir)?;
    let computed_fp = compute_fingerprint(&key_bytes);
    if let Some(exp) = expected_fp {
        if !computed_fp.eq_ignore_ascii_case(exp) {
            return Err(CryptError::Key(format!(
                "Signer public key file '{}' content fingerprint ({}) does not match expected keyring fingerprint ({})",
                as_path.display(),
                computed_fp,
                exp.to_uppercase()
            )));
        }
    }
    Ok(computed_fp)
}

/// 读取并核验指定 Ed25519 验签公钥文件（拒绝 X25519 公钥/未导入公钥包/弱公钥，并校验可选预期指纹）
pub fn verify_signer_pubkey_file(
    pub_path: &Path,
    expected_fp: Option<&str>,
    keystore_dir: &Path,
) -> Result<String, CryptError> {
    load_and_verify_signer_ed25519_pubkey(pub_path, expected_fp, keystore_dir)
}

/// 解析用户传入的 `--signer` 参数，同时返回所读取的 Ed25519 公钥文件路径（若有），供调用方纳入输出自覆盖预检
pub fn resolve_signer_fingerprint_and_path_in_dir(
    signer_arg: &str,
    keystore_dir: &Path,
) -> Result<(String, Option<PathBuf>), CryptError> {
    let trimmed = signer_arg.trim();
    if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return Ok((trimmed.to_uppercase(), None));
    }

    if is_inline_bech32_pubkey(trimmed) {
        let key_bytes = decode_ed25519_pubkey_str(trimmed)?;
        return Ok((compute_fingerprint(&key_bytes), None));
    }

    if is_explicit_key_path_syntax(trimmed) {
        let p = PathBuf::from(trimmed);
        let fp = load_and_verify_signer_ed25519_pubkey(&p, None, keystore_dir)?;
        return Ok((fp, Some(p)));
    }

    // 精确匹配本地 keystore 条目的别名，并强制读取和校验其 public_<FP>.asc 公钥内容与指纹（拒绝孤儿条目、弱公钥或篡改文件）
    if let Ok(entries) = scan_keystore(keystore_dir) {
        if let Some(entry) = entries.into_iter().find(|e| {
            e.label.as_deref().map(|lbl| lbl.eq_ignore_ascii_case(trimmed)).unwrap_or(false)
        }) {
            let disp = entry.display_name();
            let ed_pub_path = entry.ed25519_pub_path.ok_or_else(|| {
                CryptError::Key(format!(
                    "Signer key {} in {} is missing its Ed25519 verifying public key file (public_{}.asc)",
                    disp,
                    keystore_dir.display(),
                    entry.fingerprint
                ))
            })?;
            let fp = load_and_verify_signer_ed25519_pubkey(
                &ed_pub_path,
                Some(&entry.fingerprint),
                keystore_dir,
            )?;
            return Ok((fp, Some(ed_pub_path)));
        }
    }

    Err(CryptError::Key(format!(
        "Invalid --signer value '{}': must be a full 64-character hex fingerprint, an inline Bech32m Ed25519 key ('ycedpub1...'), a local key label, or a path to an Ed25519 public key file (public_<FP>.asc)",
        signer_arg
    )))
}

/// 解析用户传入的 `--signer` 参数（支持完整 64 位十六进制指纹、已验证公钥完整性的本地别名或显式 Ed25519 公钥路径；防 CWD 同名裸文件劫持）
pub fn resolve_signer_fingerprint_in_dir(
    signer_arg: &str,
    keystore_dir: &Path,
) -> Result<String, CryptError> {
    resolve_signer_fingerprint_and_path_in_dir(signer_arg, keystore_dir).map(|(fp, _)| fp)
}

/// 解析用户传入的 `--signer` 参数（使用默认解析的本地 keystore 目录）
pub fn resolve_signer_fingerprint(signer_arg: &str) -> Result<String, CryptError> {
    let ks_dir = resolve_keystore_dir(None);
    resolve_signer_fingerprint_in_dir(signer_arg, &ks_dir)
}

/// 在 AEAD 解密之后、明文落盘之前验证 SCFv2 内层 Ed25519 签名与信任锚指纹
fn verify_pubenc_v2_signature(
    signature_opt: Option<&PubencSignature>,
    ephemeral_pub: &[u8; 32],
    recipient_pub: &[u8; 32],
    plaintext: &[u8],
    trusted_fp: Option<&str>,
    require_signature: bool,
) -> Result<Option<String>, String> {
    if let Some(sig_data) = signature_opt {
        let verifying_key = VerifyingKey::from_bytes(&sig_data.verifying_key)
            .map_err(|e| format!("Invalid Ed25519 verifying key in SCFv2 payload: {}", e))?;
        if verifying_key.is_weak() {
            return Err(
                "❌ Signature verification FAILED — weak Ed25519 verifying key in file. Decrypted content NOT written to disk."
                    .into(),
            );
        }
        let signature = Signature::from_bytes(&sig_data.signature);
        let transcript = build_pubenc_v2_sig_transcript(ephemeral_pub, recipient_pub, plaintext);
        if verifying_key.verify_strict(&*transcript, &signature).is_err() {
            return Err(
                "❌ Signature verification FAILED — file may have been tampered with. Decrypted content NOT written to disk."
                    .into(),
            );
        }

        let actual_fp = compute_fingerprint(&sig_data.verifying_key);
        match trusted_fp {
            Some(expected_fp) if actual_fp.eq_ignore_ascii_case(expected_fp) => Ok(Some(actual_fp)),
            Some(expected_fp) => Err(format!(
                "❌ Signature verification FAILED — untrusted signer fingerprint {} (expected {}). Decrypted content NOT written to disk.",
                actual_fp,
                expected_fp.to_uppercase()
            )),
            None => Err(format!(
                "❌ Signature verification FAILED — no trusted signer anchor available for signer {}. Specify --signer <fingerprint>. Decrypted content NOT written to disk.",
                actual_fp
            )),
        }
    } else {
        if require_signature {
            return Err(
                "❌ Signature verification FAILED — file has no embedded signature, but signature verification was required. Decrypted content NOT written to disk."
                    .into(),
            );
        }

        Ok(None)
    }
}

/// 完整的解密与验签流程（接收已获取的私钥口令，严格执行先验签后落盘）
pub fn decrypt_workflow_with_password(
    input: &Path,
    private_key_path: &Path,
    password: &str,
    output: Option<&Path>,
    signer: Option<&str>,
    require_signature: bool,
    force: bool,
) -> Result<DecryptOutcome, CryptError> {
    let ks_dir = resolve_keystore_dir(None);
    decrypt_workflow_with_password_in_dir(
        &ks_dir,
        input,
        private_key_path,
        password,
        output,
        signer,
        require_signature,
        force,
    )
}

/// 两阶段公钥混合解密事务句柄（`SCFv2`）：
/// - 阶段 1 (`prepare`) 在提示口令前单句柄打开密文完成流式头/封闭 AAD/体积上限校验、读取并校验 X25519 私钥备份头/Argon2 边界、
///   校验可选 `--signer` 信任锚，并对所有输入/密钥/签名者公钥执行统一防自覆盖预检；
/// - 阶段 2 (`execute`) 消费已打开密文句柄（消除预检与执行间二次 open TOCTOU），在锁页内存中派生并解锁私钥、原地解密并先验签后落盘。
pub struct PreparedPubencDecrypt {
    in_file: File,
    pubenc_hdr: PubencV2Header,
    pubenc_info: PubencInfo,
    key_data: Vec<u8>,
    key_owner_fp: String,
    explicit_signer_fp: Option<String>,
    out_path: PathBuf,
    require_signature: bool,
    force: bool,
}

impl PreparedPubencDecrypt {
    pub fn prepare(
        keystore_dir: &Path,
        input: &Path,
        private_key_path: &Path,
        opts: DecryptOptions,
    ) -> Result<Self, CryptError> {
        let key_data = read_regular_bytes_bounded(
            private_key_path,
            MAX_KEY_BACKUP_BYTES,
            "Private key file not found",
        )?;

        // 单句柄打开密文并完成流式头部校验 + 体积上限预检（消除二次按路径 open 的 TOCTOU 窗口，避免超限或格式错误白跑 Argon2id）
        let (mut in_file, in_len) =
            open_regular_file_nonblocking(input, "Encrypted file not found")?;
        let mut magic_buf = [0u8; 5];
        read_exact_or_format(&mut in_file, &mut magic_buf, "pubenc blob too small")?;
        if &magic_buf == LEGACY_SCFV1_MAGIC {
            return Err(CryptError::Format(
                "Legacy SCFv1 (.pubenc) container format has been retired; re-encrypt with SCFv2"
                    .into(),
            ));
        } else if &magic_buf != PUBENC_V2_MAGIC {
            return Err(CryptError::Format("bad magic — not a valid SCFv2 pubenc file".into()));
        }
        let (pubenc_hdr, ephemeral_pub_hex) =
            read_and_validate_pubenc_v2_header(&mut in_file, in_len)?;
        if in_len > MAX_IN_MEMORY_CONTAINER_BYTES {
            return Err(CryptError::Format(format!(
                "Encrypted file '{}' ({} bytes) exceeds in-memory decryption limit ({} bytes)",
                sanitize_for_terminal(&input.display().to_string()),
                in_len,
                MAX_IN_MEMORY_CONTAINER_BYTES
            )));
        }

        let (explicit_signer_fp, explicit_signer_path) = match opts.signer.as_deref() {
            Some(s) => {
                let (fp, p) = resolve_signer_fingerprint_and_path_in_dir(s, keystore_dir)?;
                (Some(fp), p)
            }
            None => (None, None),
        };

        let out_path = match opts.output {
            Some(p) => p,
            None => default_decrypt_output_path(input, "pubenc"),
        };
        let mut protected: Vec<&Path> = vec![input, private_key_path];
        if let Some(ref sp) = explicit_signer_path {
            protected.push(sp.as_path());
        }
        preflight_check_output_path_against(&protected, &out_path, opts.force)?;

        let blob = unpack_encrypted_blob_ref(&key_data)
            .map_err(|s| CryptError::Format(format!("Invalid private key blob format: {}", s)))?;
        validate_argon2_params(blob.mem_kib, blob.t_cost, blob.p_cost).map_err(CryptError::Key)?;

        // 强制校验封闭私钥 AAD（`fp` + `type=x25519` + 标准文件名指纹一致性）并提取默认信任锚 (H-1 / L-5)
        let key_aad_map = parse_aad_map(blob.aad)
            .map_err(|s| CryptError::Format(format!("Invalid private key AAD: {}", s)))?;
        let key_owner_fp = validate_key_backup_aad(
            &key_aad_map,
            "x25519",
            private_key_path,
            "x25519_private_",
            |_| {
                CryptError::Key(
                    "Invalid private key type: expected X25519 encryption key (x25519_private_<FP>.asc.enc)"
                        .into(),
                )
            },
        )?;

        let pubenc_info = PubencInfo {
            format_version: 2,
            ephemeral_pub_hex,
            ciphertext_len: pubenc_hdr.ciphertext_len,
            padding_enabled: true,
        };

        Ok(Self {
            in_file,
            pubenc_hdr,
            pubenc_info,
            key_data,
            key_owner_fp,
            explicit_signer_fp,
            out_path,
            require_signature: opts.require_signature,
            force: opts.force,
        })
    }

    pub fn header(&self) -> &PubencInfo {
        &self.pubenc_info
    }

    pub fn output_path(&self) -> &Path {
        &self.out_path
    }

    pub fn execute(mut self, password: &str) -> Result<DecryptOutcome, CryptError> {
        let blob = unpack_encrypted_blob_ref(&self.key_data)
            .map_err(|s| CryptError::Format(format!("Invalid private key blob format: {}", s)))?;

        let key = derive_key_locked(password, blob.salt, blob.mem_kib, blob.t_cost, blob.p_cost)?;

        let x25519_secret_bytes =
            crate::crypto::decrypt_with_aad(&key, blob.nonce, blob.ciphertext, blob.aad).map_err(
                |_| {
                    CryptError::PrivateKeyUnlockFailed(
                        "Failed to unlock private key — wrong password or corrupted key backup"
                            .into(),
                    )
                },
            )?;
        drop(key);

        if x25519_secret_bytes.len() != 32 {
            return Err(CryptError::Key("Invalid X25519 private key length".into()));
        }

        let mut x25519_secret_locked = LockedArray::<32>::new_zeroed()?;
        x25519_secret_locked.copy_from_slice(x25519_secret_bytes.as_slice());
        let static_secret = StaticSecret::from(*x25519_secret_locked);
        drop(x25519_secret_locked);
        drop(x25519_secret_bytes);
        drop(self.key_data);

        // 直接从当前已定位到密文体首字节的句柄读入单份密文缓冲并原地认证解密（Argon2 64 MiB 块已释放，零二次大缓冲拷贝）
        let ephemeral_pub_bytes = self.pubenc_hdr.ephemeral_pub;
        let ephemeral_public = X25519PublicKey::from(ephemeral_pub_bytes);
        let recipient_public_bytes = X25519PublicKey::from(&static_secret).to_bytes();

        let shared_secret = static_secret.diffie_hellman(&ephemeral_public);
        if !shared_secret.was_contributory() {
            return Err(CryptError::Crypto(
                "Invalid ephemeral X25519 public key in file (non-contributory / low-order point)"
                    .into(),
            ));
        }
        let shared_secret_bytes = LockedArray::<32>::from_slice(shared_secret.as_bytes())?;
        let sym_key_array = derive_pubenc_v2_symmetric_key_locked(
            &shared_secret_bytes,
            &ephemeral_pub_bytes,
            &recipient_public_bytes,
        )?;
        drop(shared_secret_bytes);

        let mut inner_payload =
            read_exact_ciphertext_and_check_eof(&mut self.in_file, self.pubenc_hdr.ciphertext_len)?;

        decrypt_in_place_with_aad(
            &sym_key_array,
            &self.pubenc_hdr.nonce,
            &self.pubenc_hdr.aad,
            &mut inner_payload,
        )?;
        drop(sym_key_array);

        let trusted_fp = self.explicit_signer_fp.as_deref().or(Some(self.key_owner_fp.as_str()));
        let must_have_sig = self.require_signature || self.explicit_signer_fp.is_some();

        let verified_signer_fingerprint = {
            let (plaintext_slice, inner_sig) = unpack_pubenc_v2_inner_payload(&inner_payload)?;
            match verify_pubenc_v2_signature(
                inner_sig.as_ref(),
                &ephemeral_pub_bytes,
                &recipient_public_bytes,
                plaintext_slice,
                trusted_fp,
                must_have_sig,
            ) {
                Ok(fp_opt) => {
                    // 仅在签名与信任锚验证全部通过后才将明文落盘
                    write_file_strict_with_options(&self.out_path, plaintext_slice, self.force)?;
                    fp_opt
                }
                Err(err_msg) => {
                    drop(inner_payload);
                    return Err(CryptError::SignatureFailed(err_msg));
                }
            }
        };
        drop(inner_payload);

        Ok(DecryptOutcome { decrypted_file: self.out_path, verified_signer_fingerprint })
    }
}

/// 完整的解密与验签流程（指定显式 keystore 目录以解析本地签名者别名）
#[allow(clippy::too_many_arguments)]
pub fn decrypt_workflow_with_password_in_dir(
    keystore_dir: &Path,
    input: &Path,
    private_key_path: &Path,
    password: &str,
    output: Option<&Path>,
    signer: Option<&str>,
    require_signature: bool,
    force: bool,
) -> Result<DecryptOutcome, CryptError> {
    let opts = DecryptOptions {
        output: output.map(Path::to_path_buf),
        signer: signer.map(str::to_string),
        require_signature,
        force,
    };
    PreparedPubencDecrypt::prepare(keystore_dir, input, private_key_path, opts)?.execute(password)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{SALT_LEN, XNONCE_LEN};
    use crate::crypto::{derive_pubenc_v2_symmetric_key, PubencSignature};
    use base64::{engine::general_purpose, Engine as _};
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn verify_scfv2_rejects_forged_signer_fingerprint_h1_and_unsigned_when_required() {
        let eph = [0x11u8; 32];
        let recipient = [0x22u8; 32];
        let payload = b"FORGED CONTENT";

        let attacker_sk = SigningKey::from_bytes(&[0x99u8; 32]);
        let attacker_vk = attacker_sk.verifying_key().to_bytes();
        let transcript = build_pubenc_v2_sig_transcript(&eph, &recipient, payload);
        let sig = attacker_sk.sign(&*transcript).to_bytes();
        let sig_block = PubencSignature { verifying_key: attacker_vk, signature: sig };

        let victim_fp = "A".repeat(64);
        let res = verify_pubenc_v2_signature(
            Some(&sig_block),
            &eph,
            &recipient,
            payload,
            Some(&victim_fp),
            false,
        );
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("untrusted signer fingerprint"));

        let attacker_fp = compute_fingerprint(&attacker_vk);
        let ok_res = verify_pubenc_v2_signature(
            Some(&sig_block),
            &eph,
            &recipient,
            payload,
            Some(&attacker_fp),
            true,
        )
        .unwrap();
        assert_eq!(ok_res, Some(attacker_fp));

        assert_eq!(
            verify_pubenc_v2_signature(None, &eph, &recipient, b"msg", None, false).unwrap(),
            None
        );
        assert!(verify_pubenc_v2_signature(None, &eph, &recipient, b"msg", None, true).is_err());
    }

    #[test]
    fn resolve_signer_fingerprint_prefers_hex_over_path() {
        let upper = "AB".repeat(32);
        assert_eq!(resolve_signer_fingerprint(&upper).unwrap(), upper);
        let lower = "ab".repeat(32);
        assert_eq!(resolve_signer_fingerprint(&lower).unwrap(), upper);
        assert_eq!(resolve_signer_fingerprint(&format!("  {}  ", lower)).unwrap(), upper);
    }

    #[test]
    fn resolve_signer_fingerprint_accepts_pubkey_file_and_rejects_garbage() {
        let dir =
            std::env::temp_dir().join(format!("yacrypt_signer_fp_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let sk = SigningKey::from_bytes(&[0x21u8; 32]);
        let vk = sk.verifying_key();
        let pub_path = dir.join("public_test.asc");
        std::fs::write(&pub_path, general_purpose::STANDARD.encode(vk.to_bytes())).unwrap();
        let got = resolve_signer_fingerprint(pub_path.to_str().unwrap()).unwrap();
        assert_eq!(got, compute_fingerprint(&vk.to_bytes()));

        // Short hex prefix MUST be rejected for --signer
        assert!(resolve_signer_fingerprint(&"AB".repeat(8)).is_err());
        assert!(resolve_signer_fingerprint("not-a-fingerprint").is_err());
        assert!(resolve_signer_fingerprint(&"ZZ".repeat(32)).is_err());

        // Passing x25519_public_<FP>.asc (or a renamed copy of it) to --signer MUST be rejected
        let ks_dir = dir.join("keystore");
        let keys = crate::keystore::generate_and_store_keys_with_label(
            &ks_dir,
            Some("signer-guard-pass-12"),
            Some("trusted-bob"),
        )
        .unwrap();
        let err_x =
            resolve_signer_fingerprint_in_dir(keys.x25519_pub_path.to_str().unwrap(), &ks_dir)
                .unwrap_err();
        assert!(err_x.to_string().contains("X25519"));

        let renamed_x = dir.join("renamed_sender.asc");
        std::fs::copy(&keys.x25519_pub_path, &renamed_x).unwrap();
        let err_renamed_x =
            resolve_signer_fingerprint_in_dir(renamed_x.to_str().unwrap(), &ks_dir).unwrap_err();
        assert!(err_renamed_x.to_string().contains("X25519"));

        // Local petname resolves cleanly in that keystore, while 16-char hex prefix is still rejected
        assert_eq!(
            resolve_signer_fingerprint_in_dir("trusted-bob", &ks_dir).unwrap(),
            keys.fingerprint
        );
        assert!(resolve_signer_fingerprint_in_dir(&keys.fingerprint[..16], &ks_dir).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn signer_label_verifies_ed25519_pubkey_and_ignores_cwd_bare_entry() {
        let dir =
            std::env::temp_dir().join(format!("yacrypt_signer_hijack_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let ks_dir = dir.join("keystore");
        // "Cargo.toml" exists as a regular file in the repo root CWD; label "Cargo.toml" MUST resolve from keystore, not CWD file!
        let keys = crate::keystore::generate_and_store_keys_with_label(
            &ks_dir,
            Some("signer-hijack-pw-12"),
            Some("Cargo.toml"),
        )
        .unwrap();
        assert_eq!(
            resolve_signer_fingerprint_in_dir("Cargo.toml", &ks_dir).unwrap(),
            keys.fingerprint
        );

        // Tampering public_<FP>.asc content with another Ed25519 key MUST cause --signer <label> to fail closed
        let other_sk = SigningKey::from_bytes(&[0x44u8; 32]);
        let saved_pub = std::fs::read(&keys.pub_path).unwrap();
        std::fs::write(
            &keys.pub_path,
            general_purpose::STANDARD.encode(other_sk.verifying_key().to_bytes()),
        )
        .unwrap();
        assert!(
            resolve_signer_fingerprint_in_dir("Cargo.toml", &ks_dir).is_err(),
            "--signer <label> must reject tampered public_<FP>.asc"
        );
        std::fs::write(&keys.pub_path, &saved_pub).unwrap();
        assert_eq!(
            resolve_signer_fingerprint_in_dir("Cargo.toml", &ks_dir).unwrap(),
            keys.fingerprint
        );

        // Deleting public_<FP>.asc while leaving recovery_instructions_<FP>.txt intact MUST also fail closed
        std::fs::remove_file(&keys.pub_path).unwrap();
        assert!(keys.instr_path.exists());
        assert!(
            resolve_signer_fingerprint_in_dir("Cargo.toml", &ks_dir).is_err(),
            "--signer <label> must reject entry missing public_<FP>.asc"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::cognitive_complexity)] // 连续多步骤端到端断言复用单次 Argon2id 密钥夹具
    fn full_workflow_and_inspect_file_roundtrip() {
        let dir = std::env::temp_dir().join(format!("yacrypt_wf_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let ks_dir = dir.join("keystore");
        let input = dir.join("doc.txt");
        std::fs::write(&input, b"workflow payload").unwrap();

        let pw = "workflow-pass-1234";
        let enc_out =
            encrypt_workflow_with_new_keys(&ks_dir, &input, Some(pw), None, false).unwrap();
        assert_eq!(enc_out.encrypted_file.parent(), Some(dir.as_path()));
        assert_eq!(enc_out.encrypted_file.extension().and_then(|s| s.to_str()), Some("pubenc"));
        let enc_fname = enc_out.encrypted_file.file_name().unwrap().to_string_lossy().into_owned();
        assert!(
            !enc_fname.contains("doc.txt"),
            "default encrypted file name must be anonymous: {}",
            enc_fname
        );
        assert!(enc_out.encrypted_file.exists());
        assert!(!enc_out.instructions_written);
        assert!(enc_out.instructions_skipped);
        assert!(!enc_out.instructions_file.exists());

        // Explicit write_instructions = true writes .decrypt.txt recording only file_name(), NOT local parent directory path
        let with_instr_out = encrypt_workflow_with_existing_key_opts(
            &input,
            &enc_out.keys.x25519_pub_path,
            Some(&dir.join("with_instr_cipher.pubenc")),
            None,
            true,
            false,
        )
        .unwrap();
        assert!(with_instr_out.instructions_written);
        assert!(!with_instr_out.instructions_skipped);
        let instr_text = std::fs::read_to_string(&with_instr_out.instructions_file).unwrap();
        assert!(instr_text.contains("with_instr_cipher.pubenc"));
        assert!(!instr_text.contains(dir.to_str().unwrap()));

        // Inspect SCFv2 .pubenc (streaming header check — signature & signer FP MUST be concealed)
        let pub_info = match inspect_file(&enc_out.encrypted_file).unwrap() {
            InspectedFile::Pubenc(info) => {
                assert_eq!(info.format_version, 2);
                assert!(info.padding_enabled);
                info
            }
            other => panic!("Expected Pubenc, got {:?}", other),
        };
        assert_eq!(inspect_pubenc_file(&enc_out.encrypted_file).unwrap(), pub_info);

        // Privacy guarantee: outer SCFv2 file MUST NOT leak signer fingerprint, Ed25519 vk, or exact plaintext length
        let raw_pubenc = std::fs::read(&enc_out.encrypted_file).unwrap();
        assert!(raw_pubenc.starts_with(PUBENC_V2_MAGIC));
        assert_eq!(raw_pubenc[5], 0x00);
        assert!(raw_pubenc.len() > 1024);
        assert!(!String::from_utf8_lossy(&raw_pubenc).contains(&enc_out.keys.fingerprint));
        let vk_raw_text = std::fs::read_to_string(&enc_out.keys.pub_path).unwrap();
        assert!(vk_raw_text.starts_with("ycedpub1"), "new Ed25519 .asc should use Bech32m");
        let vk_bytes = decode_ed25519_pubkey_str(&vk_raw_text).unwrap();
        assert!(!raw_pubenc.windows(32).any(|w| w == vk_bytes.as_slice()));

        // Mutating outer SCFv2 flags to non-zero is immediately caught by passwordless inspect_file
        let mut bad_flags_blob = raw_pubenc.clone();
        bad_flags_blob[5] = 0x01;
        let bad_flags_path = dir.join("bad_flags.pubenc");
        std::fs::write(&bad_flags_path, &bad_flags_blob).unwrap();
        assert!(inspect_file(&bad_flags_path).is_err());

        // Streaming inspect detects truncated and trailing bytes
        let trunc_path = dir.join("trunc.pubenc");
        std::fs::write(&trunc_path, &raw_pubenc[..raw_pubenc.len() - 1]).unwrap();
        assert!(inspect_file(&trunc_path).is_err());

        let mut trailing_bytes = raw_pubenc.clone();
        trailing_bytes.push(0xAA);
        let trail_path = dir.join("trail.pubenc");
        std::fs::write(&trail_path, &trailing_bytes).unwrap();
        assert!(inspect_file(&trail_path).is_err());

        // Inspect SGPGv1 .asc.enc key backup
        match inspect_file(&enc_out.keys.x25519_enc_path).unwrap() {
            InspectedFile::Sgpg(info) => {
                assert_eq!(info.format_version, 1);
                assert!(!info.padding_enabled);
                assert_eq!(info.blob_type.as_deref(), Some("x25519"));
                assert_eq!(info.fingerprint.as_deref(), Some(enc_out.keys.fingerprint.as_str()));
            }
            other => panic!("Expected Sgpg, got {:?}", other),
        }

        // Inspect SGPGv2 .enc symmetric file
        let sym_enc_path = dir.join("doc_sym.enc");
        crate::file_ops::encrypt_file_symmetric(&input, pw, Some(&sym_enc_path), false).unwrap();
        match inspect_file(&sym_enc_path).unwrap() {
            InspectedFile::Sgpg(info) => {
                assert_eq!(info.format_version, 2);
                assert!(info.padding_enabled);
                assert_eq!(info.blob_type.as_deref(), Some("file"));
                assert_eq!(info.fingerprint, None);
            }
            other => panic!("Expected Sgpg v2, got {:?}", other),
        }

        // Default decrypt strips .pubenc -> restores doc.txt and verifies inner SCFv2 signature before disk write
        let sub = dir.join("restore_sub");
        std::fs::create_dir_all(&sub).unwrap();
        let copied_pubenc = sub.join("doc.txt.pubenc");
        std::fs::copy(&enc_out.encrypted_file, &copied_pubenc).unwrap();

        let dec_out = decrypt_workflow_with_password_in_dir(
            &ks_dir,
            &copied_pubenc,
            &enc_out.keys.x25519_enc_path,
            pw,
            None,
            None,
            true,
            false,
        )
        .unwrap();
        assert_eq!(dec_out.decrypted_file, sub.join("doc.txt"));
        assert_eq!(dec_out.verified_signer_fingerprint, Some(enc_out.keys.fingerprint.clone()));
        assert_eq!(std::fs::read(sub.join("doc.txt")).unwrap(), b"workflow payload");

        // Unsigned SCFv2 rejects --require-signature before writing any output
        let unsigned_path = dir.join("unsigned_v2.pubenc");
        crate::file_ops::encrypt_file_with_key_in_dir(
            &input,
            &enc_out.keys.x25519_pub_path,
            Some(&unsigned_path),
            None,
            false,
            Some(&ks_dir),
        )
        .unwrap();
        let unsigned_dec_out = dir.join("should_not_exist.txt");
        let err_req_sig = decrypt_workflow_with_password_in_dir(
            &ks_dir,
            &unsigned_path,
            &enc_out.keys.x25519_enc_path,
            pw,
            Some(&unsigned_dec_out),
            None,
            true,
            false,
        )
        .unwrap_err();
        assert!(err_req_sig.to_string().contains("no embedded signature"));
        assert!(!unsigned_dec_out.exists());

        // Unsigned SCFv2 succeeds when require_signature == false and no explicit --signer
        decrypt_workflow_with_password_in_dir(
            &ks_dir,
            &unsigned_path,
            &enc_out.keys.x25519_enc_path,
            pw,
            Some(&unsigned_dec_out),
            None,
            false,
            false,
        )
        .unwrap();
        assert_eq!(std::fs::read(&unsigned_dec_out).unwrap(), b"workflow payload");

        // --no-instructions skips creating .decrypt.txt
        let no_instr_out = encrypt_workflow_with_existing_key_opts(
            &input,
            &enc_out.keys.x25519_pub_path,
            Some(&dir.join("no_instr_cipher")),
            None,
            false,
            false,
        )
        .unwrap();
        assert!(!no_instr_out.instructions_written);
        assert!(no_instr_out.instructions_skipped);
        assert!(!dir.join("no_instr_cipher.decrypt.txt").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::cognitive_complexity)] // 连续多步骤安全拒绝断言复用单次 Argon2id 密钥夹具
    fn workflow_rejects_retired_scfv1_retargeted_sig_wrong_anchor_and_non_regular_files() {
        let dir = std::env::temp_dir().join(format!("yacrypt_wf_sec_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let ks_dir = dir.join("keystore");
        let input = dir.join("doc.txt");
        std::fs::write(&input, b"workflow payload").unwrap();

        let pw = "workflow-pass-1234";
        let keys = crate::keystore::generate_and_store_keys_in_dir(&ks_dir, Some(pw)).unwrap();

        // Retired SCFv1 containers MUST be rejected fail-closed by inspect_file, inspect_pubenc_file, and decrypt_workflow
        let xpub_text = std::fs::read_to_string(&keys.x25519_pub_path).unwrap();
        assert!(xpub_text.starts_with("ycxpub1"), "new X25519 .asc should use Bech32m");
        let xpub_bytes: [u8; 32] = decode_x25519_pubkey_str(&xpub_text).unwrap();
        let mut legacy_nonce = [0u8; XNONCE_LEN];
        rand::RngCore::fill_bytes(&mut chacha20poly1305::aead::OsRng, &mut legacy_nonce);
        let mut legacy_v1_raw = Vec::new();
        legacy_v1_raw.extend_from_slice(b"SCFv1\x01");
        legacy_v1_raw.extend_from_slice(&[0xAAu8; 96 + 32 + 24]);
        legacy_v1_raw.extend_from_slice(&0u16.to_be_bytes());
        legacy_v1_raw.extend_from_slice(&32u64.to_be_bytes());
        legacy_v1_raw.extend_from_slice(&[0xBBu8; 32]);
        let legacy_v1_path = dir.join("legacy_v1.pubenc");
        std::fs::write(&legacy_v1_path, &legacy_v1_raw).unwrap();

        let err_v1_insp = inspect_file(&legacy_v1_path).unwrap_err();
        assert!(
            err_v1_insp.to_string().contains("retired"),
            "inspect_file must reject retired SCFv1: {}",
            err_v1_insp
        );
        let err_v1_pub_insp = inspect_pubenc_file(&legacy_v1_path).unwrap_err();
        assert!(
            err_v1_pub_insp.to_string().contains("retired"),
            "inspect_pubenc_file must reject retired SCFv1: {}",
            err_v1_pub_insp
        );
        let legacy_v1_dec = dir.join("legacy_v1_out.txt");
        let err_v1_dec = decrypt_workflow_with_password_in_dir(
            &ks_dir,
            &legacy_v1_path,
            &keys.x25519_enc_path,
            pw,
            Some(&legacy_v1_dec),
            None,
            true,
            false,
        )
        .unwrap_err();
        assert!(
            err_v1_dec.to_string().contains("retired"),
            "decrypt_workflow must reject retired SCFv1: {}",
            err_v1_dec
        );
        assert!(!legacy_v1_dec.exists());

        // SCFv2 inner signature tampering / recipient-retargeting / wrong trust-anchor MUST write zero bytes
        let attacker_keys =
            crate::keystore::generate_and_store_keys_in_dir(&ks_dir, Some(pw)).unwrap();
        let attacker_sk =
            crate::keystore::load_signing_key_with_password(&attacker_keys.enc_path, pw).unwrap();
        let mut forged_eph = [0u8; 32];
        rand::RngCore::fill_bytes(&mut chacha20poly1305::aead::OsRng, &mut forged_eph);
        let forged_eph_secret =
            x25519_dalek::EphemeralSecret::random_from_rng(chacha20poly1305::aead::OsRng);
        let forged_eph_pub = X25519PublicKey::from(&forged_eph_secret).to_bytes();
        let forged_shared = forged_eph_secret.diffie_hellman(&X25519PublicKey::from(xpub_bytes));
        let forged_sym =
            derive_pubenc_v2_symmetric_key(forged_shared.as_bytes(), &forged_eph_pub, &xpub_bytes);
        // Sign transcript bound to a DIFFERENT recipient public key (retargeting attack)
        let bad_transcript =
            build_pubenc_v2_sig_transcript(&forged_eph_pub, &[0x77u8; 32], b"retargeted!");
        let bad_sig = attacker_sk.sign(&*bad_transcript);
        let forged_inner = crate::crypto::pack_pubenc_v2_inner_payload(
            b"retargeted!",
            Some(&PubencSignature {
                verifying_key: attacker_sk.verifying_key().to_bytes(),
                signature: bad_sig.to_bytes(),
            }),
        )
        .unwrap();
        let forged_aad = format!("v=2|ephemeral_pub={}", hex::encode(forged_eph_pub));
        let forged_ct = crate::crypto::encrypt_with_aad(
            &forged_sym,
            &legacy_nonce,
            &forged_inner,
            forged_aad.as_bytes(),
        )
        .unwrap();
        let forged_blob = crate::crypto::pack_pubenc_v2_blob(
            &forged_eph_pub,
            &legacy_nonce,
            forged_aad.as_bytes(),
            &forged_ct,
        )
        .unwrap();
        let forged_path = dir.join("retargeted_v2.pubenc");
        let forged_out = dir.join("retargeted_out.txt");
        std::fs::write(&forged_path, &forged_blob).unwrap();
        let err_retarget = decrypt_workflow_with_password_in_dir(
            &ks_dir,
            &forged_path,
            &keys.x25519_enc_path,
            pw,
            Some(&forged_out),
            Some(&attacker_keys.fingerprint),
            true,
            false,
        )
        .unwrap_err();
        assert!(err_retarget.to_string().contains("Signature verification FAILED"));
        assert!(!forged_out.exists());

        // Cross-sender trust anchor mismatch on valid SCFv2 signature also writes zero output
        let cross_path = dir.join("cross_sender.pubenc");
        let cross_out = dir.join("cross_out.txt");
        crate::file_ops::encrypt_file_with_key_in_dir(
            &input,
            &keys.x25519_pub_path,
            Some(&cross_path),
            Some(&attacker_sk),
            false,
            Some(&ks_dir),
        )
        .unwrap();
        let err_trust = decrypt_workflow_with_password_in_dir(
            &ks_dir,
            &cross_path,
            &keys.x25519_enc_path,
            pw,
            Some(&cross_out),
            None,
            true,
            false,
        )
        .unwrap_err();
        assert!(err_trust.to_string().contains("untrusted signer fingerprint"));
        assert!(!cross_out.exists());
        // With explicit --signer attacker_fp it succeeds
        let ok_cross = decrypt_workflow_with_password_in_dir(
            &ks_dir,
            &cross_path,
            &keys.x25519_enc_path,
            pw,
            Some(&cross_out),
            Some(&attacker_keys.fingerprint),
            true,
            false,
        )
        .unwrap();
        assert_eq!(ok_cross.verified_signer_fingerprint, Some(attacker_keys.fingerprint));
        assert_eq!(std::fs::read(&cross_out).unwrap(), b"workflow payload");

        // Directory and writerless FIFO MUST fail immediately without blocking or lying about magic
        let err_dir = inspect_file(&ks_dir).unwrap_err();
        assert!(err_dir.to_string().contains("non-regular file"));
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            let fifo = dir.join("writerless.pipe");
            let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
            let err_fifo = inspect_file(&fifo).unwrap_err();
            assert!(err_fifo.to_string().contains("non-regular file"));
        }

        // Unimported bundle passed to --signer suggests key-import; deleted key's orphan label is rejected
        let bundle_path = dir.join("peer_bundle.asc");
        crate::keystore::export_public_key_bundle(
            &ks_dir,
            &keys.fingerprint,
            pw,
            Some(&bundle_path),
            false,
        )
        .unwrap();
        let err_bundle_signer =
            resolve_signer_fingerprint_in_dir(bundle_path.to_str().unwrap(), &ks_dir).unwrap_err();
        assert!(err_bundle_signer.to_string().contains("key-import"));

        set_key_label(&ks_dir, &keys.fingerprint, Some("temp-sender")).unwrap();
        assert_eq!(
            resolve_signer_fingerprint_in_dir("temp-sender", &ks_dir).unwrap(),
            keys.fingerprint
        );
        for p in [
            &keys.pub_path,
            &keys.x25519_pub_path,
            &keys.enc_path,
            &keys.x25519_enc_path,
            &keys.instr_path,
        ] {
            std::fs::remove_file(p).unwrap();
        }
        assert!(resolve_signer_fingerprint_in_dir("temp-sender", &ks_dir).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn inspect_and_workflows_enforce_closed_aad_argon2_bounds_fp_match_and_size_caps() {
        use crate::constants::{MAX_ARGON_M_COST_KIB, MAX_IN_MEMORY_FILE_BYTES};

        let dir = std::env::temp_dir().join(format!("yacrypt_wf_hardening_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let ks = dir.join("ks");
        let pw = "wf-hardening-pass-1234";
        let keys = crate::keystore::generate_and_store_keys_in_dir(&ks, Some(pw)).unwrap();

        // 1. inspect_file MUST reject SGPG blobs with out-of-range Argon2 parameters or unexpected extra AAD fields
        let bad_argon_blob = crate::crypto::pack_encrypted_blob_v2(
            MAX_ARGON_M_COST_KIB + 1024,
            2,
            1,
            &[0x11u8; SALT_LEN],
            &[0x22u8; XNONCE_LEN],
            b"type=file|v=2",
            &[0x33u8; 32],
        )
        .unwrap();
        let bad_argon_path = dir.join("bad_argon.enc");
        std::fs::write(&bad_argon_path, &bad_argon_blob).unwrap();
        assert!(inspect_file(&bad_argon_path).is_err());

        let extra_sgpg_aad = crate::crypto::pack_encrypted_blob_v2(
            256,
            1,
            1,
            &[0x11u8; SALT_LEN],
            &[0x22u8; XNONCE_LEN],
            b"type=file|v=2|extra=1",
            &[0x33u8; 32],
        )
        .unwrap();
        let extra_sgpg_path = dir.join("extra_aad.enc");
        std::fs::write(&extra_sgpg_path, &extra_sgpg_aad).unwrap();
        assert!(inspect_file(&extra_sgpg_path).is_err());
        assert!(crate::file_ops::decrypt_file_symmetric(&extra_sgpg_path, pw, None, false).is_err());

        let eph = [0x55u8; 32];
        let extra_pub_aad = format!("v=2|ephemeral_pub={}|extra=1", hex::encode(eph));
        let extra_pub_blob = crate::crypto::pack_pubenc_v2_blob(
            &eph,
            &[0x66u8; XNONCE_LEN],
            extra_pub_aad.as_bytes(),
            &[0x77u8; 32],
        )
        .unwrap();
        let extra_pub_path = dir.join("extra_aad.pubenc");
        std::fs::write(&extra_pub_path, &extra_pub_blob).unwrap();
        assert!(inspect_file(&extra_pub_path).is_err());

        // 2. decrypt_workflow MUST reject x25519_private_<WRONG_FP>.asc.enc filename mismatch
        let plain = dir.join("msg.txt");
        std::fs::write(&plain, b"hello").unwrap();
        let pubenc = crate::file_ops::encrypt_file_with_key(
            &plain,
            &keys.x25519_pub_path,
            None,
            Some(&keys.signing_key),
            false,
        )
        .unwrap();
        let renamed_x_priv = dir.join(format!("x25519_private_{}.asc.enc", "D".repeat(64)));
        std::fs::copy(&keys.x25519_enc_path, &renamed_x_priv).unwrap();
        assert!(decrypt_workflow_with_password_in_dir(
            &ks,
            &pubenc,
            &renamed_x_priv,
            pw,
            Some(&dir.join("never.txt")),
            None,
            true,
            false,
        )
        .is_err());

        // 3. Oversized sparse input (> MAX_IN_MEMORY_FILE_BYTES) is rejected preflight before reading into RAM
        let sparse_huge = dir.join("huge.bin");
        let f_huge = File::create(&sparse_huge).unwrap();
        f_huge.set_len(MAX_IN_MEMORY_FILE_BYTES + 1).unwrap();
        drop(f_huge);
        assert!(crate::file_ops::encrypt_file_with_key(
            &sparse_huge,
            &keys.x25519_pub_path,
            None,
            None,
            false,
        )
        .is_err());
        assert!(crate::file_ops::encrypt_file_symmetric(&sparse_huge, pw, None, false).is_err());

        // 4. decrypt_workflow MUST refuse overwriting explicit --signer public_<FP>.asc (by path or label) even with force=true
        crate::keystore::set_key_label(&ks, &keys.fingerprint, Some("self-signer")).unwrap();
        let pub_before = std::fs::read(&keys.pub_path).unwrap();
        for signer_ref in [keys.pub_path.to_str().unwrap(), "self-signer"] {
            let err = decrypt_workflow_with_password_in_dir(
                &ks,
                &pubenc,
                &keys.x25519_enc_path,
                pw,
                Some(&keys.pub_path),
                Some(signer_ref),
                true,
                true,
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("same file inode"),
                "expected same-inode refusal for signer={:?}, got: {}",
                signer_ref,
                err
            );
            assert_eq!(std::fs::read(&keys.pub_path).unwrap(), pub_before);
        }

        // 5. Companion .decrypt.txt with --instructions --force MUST NOT overwrite the input file when input == <out>.decrypt.txt
        let out_cipher = dir.join("collision.pubenc");
        let tricky_input = dir.join("collision.pubenc.decrypt.txt");
        std::fs::write(&tricky_input, b"PRECIOUS_INPUT_MATCHES_COMPANION_NAME").unwrap();
        let existing_out = encrypt_workflow_with_existing_key_in_dir(
            Some(&ks),
            &tricky_input,
            &keys.x25519_pub_path,
            Some(&out_cipher),
            Some(&keys.signing_key),
            true,
            true,
        )
        .unwrap();
        assert!(!existing_out.instructions_written);
        assert!(existing_out
            .instructions_error
            .as_deref()
            .is_some_and(|m| m.contains("same file inode")));
        assert_eq!(std::fs::read(&tricky_input).unwrap(), b"PRECIOUS_INPUT_MATCHES_COMPANION_NAME");

        let out_cipher_new = dir.join("collision_new.pubenc");
        let tricky_input_new = dir.join("collision_new.pubenc.decrypt.txt");
        std::fs::write(&tricky_input_new, b"PRECIOUS_NEW_KEY_INPUT").unwrap();
        let new_out = encrypt_workflow_with_new_keys_opts(
            &ks,
            &tricky_input_new,
            Some(pw),
            Some(&out_cipher_new),
            None,
            true,
            true,
        )
        .unwrap();
        assert!(!new_out.instructions_written);
        assert!(new_out
            .instructions_error
            .as_deref()
            .is_some_and(|m| m.contains("same file inode")));
        assert_eq!(std::fs::read(&tricky_input_new).unwrap(), b"PRECIOUS_NEW_KEY_INPUT");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prepared_pubenc_decrypt_and_options_structured_errors() {
        let dir =
            std::env::temp_dir().join(format!("yacrypt_phase2_pubenc_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let ks = dir.join("ks");
        let pw = "phase2-prepared-pass-1234";
        let plain = dir.join("payload.bin");
        std::fs::write(&plain, b"two-phase prepared payload").unwrap();

        let enc_defaults = EncryptOptions::default();
        assert!(!enc_defaults.write_instructions);
        assert!(!enc_defaults.force);
        let dec_defaults = DecryptOptions::default();
        assert!(dec_defaults.require_signature);
        assert!(!dec_defaults.force);

        let enc_opts = EncryptOptions::default().with_label(Some("alice".into()));
        let outcome =
            encrypt_workflow_with_new_keys_with_options(&ks, &plain, Some(pw), &enc_opts).unwrap();

        let dec_out = dir.join("restored_pubenc.bin");
        let dec_opts = DecryptOptions::default().with_output(Some(dec_out.clone()));

        let prep_wrong = PreparedPubencDecrypt::prepare(
            &ks,
            &outcome.encrypted_file,
            &outcome.keys.x25519_enc_path,
            dec_opts.clone(),
        )
        .unwrap();
        assert_eq!(prep_wrong.header().format_version, 2);
        assert_eq!(prep_wrong.output_path(), dec_out.as_path());
        assert!(matches!(
            prep_wrong.execute("wrong-password-9999"),
            Err(CryptError::PrivateKeyUnlockFailed(_))
        ));
        assert!(!dec_out.exists());

        let prep_bad_anchor = PreparedPubencDecrypt::prepare(
            &ks,
            &outcome.encrypted_file,
            &outcome.keys.x25519_enc_path,
            dec_opts.clone().with_signer(Some("A".repeat(64))),
        )
        .unwrap();
        assert!(matches!(prep_bad_anchor.execute(pw), Err(CryptError::SignatureFailed(_))));
        assert!(!dec_out.exists());

        let prep_ok = PreparedPubencDecrypt::prepare(
            &ks,
            &outcome.encrypted_file,
            &outcome.keys.x25519_enc_path,
            dec_opts,
        )
        .unwrap();
        let dec_res = prep_ok.execute(pw).unwrap();
        assert_eq!(dec_res.verified_signer_fingerprint, Some(outcome.keys.fingerprint));
        assert_eq!(std::fs::read(&dec_out).unwrap(), b"two-phase prepared payload");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prepared_symmetric_and_bundle_export_structured_errors() {
        use crate::file_ops::{PreparedSymmetricDecrypt, PreparedSymmetricEncrypt};
        use crate::keystore::{
            import_public_key_bundle, validate_key_label, PreparedKeyBundleExport,
        };

        let dir = std::env::temp_dir().join(format!("yacrypt_phase2_sym_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let ks = dir.join("ks");
        let pw = "phase2-prepared-pass-1234";
        let plain = dir.join("payload.bin");
        std::fs::write(&plain, b"two-phase symmetric payload").unwrap();

        assert!(matches!(
            PreparedSymmetricDecrypt::prepare(&dir.join("missing.enc"), None, false),
            Err(CryptError::NotFound(_))
        ));

        let sym_out = dir.join("sym.enc");
        let sym_dec = dir.join("sym_restored.bin");
        let prep_sym_enc =
            PreparedSymmetricEncrypt::prepare(&plain, Some(&sym_out), false).unwrap();
        assert_eq!(prep_sym_enc.output_path(), sym_out.as_path());
        prep_sym_enc.execute(pw).unwrap();

        let prep_sym_bad =
            PreparedSymmetricDecrypt::prepare(&sym_out, Some(&sym_dec), false).unwrap();
        assert!(matches!(
            prep_sym_bad.execute("wrong-sym-pass-1234"),
            Err(CryptError::AuthenticationFailed(_))
        ));
        assert!(!sym_dec.exists());

        PreparedSymmetricDecrypt::prepare(&sym_out, Some(&sym_dec), false)
            .unwrap()
            .execute(pw)
            .unwrap();
        assert_eq!(std::fs::read(&sym_dec).unwrap(), b"two-phase symmetric payload");

        let keys = generate_and_store_keys_with_label(&ks, Some(pw), Some("alice")).unwrap();
        let bundle_out = dir.join("alice_bundle.asc");
        let prep_exp_bad =
            PreparedKeyBundleExport::prepare(&ks, "alice", Some(&bundle_out), false).unwrap();
        assert_eq!(prep_exp_bad.fingerprint(), keys.fingerprint);
        assert!(matches!(
            prep_exp_bad.execute("wrong-export-pw-123"),
            Err(CryptError::PrivateKeyUnlockFailed(_))
        ));
        assert!(!bundle_out.exists());

        PreparedKeyBundleExport::prepare(&ks, "alice", Some(&bundle_out), false)
            .unwrap()
            .execute(pw)
            .unwrap();
        assert!(matches!(validate_key_label("-bad-label"), Err(CryptError::InvalidLabel(_))));
        assert!(matches!(
            import_public_key_bundle(&ks, &bundle_out, Some("bad/label"), true),
            Err(CryptError::InvalidLabel(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
