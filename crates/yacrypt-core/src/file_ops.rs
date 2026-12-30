/// 文件加密/解密操作模块（`SCFv3` / `SGPGv3` STREAM 分块认证加密 + CTX 密钥承诺）
use crate::archive::{
    collect_keystore_protected_paths, preflight_extract_dir, ArchivePlan, ExtractOutcome,
};
use crate::constants::{
    DECRYPT_IN_MEMORY_THRESHOLD_BYTES, DEFAULT_ARGON_M_COST_KIB, DEFAULT_ARGON_P_COST,
    DEFAULT_ARGON_T_COST, LEGACY_SGPGV2_MAGIC, MAGIC, MAGIC_V3, MAX_KEY_TEXT_BYTES, SALT_LEN,
    STREAM_NONCE_PREFIX_LEN,
};
use crate::crypto::{
    derive_key_locked, read_sgpg_header_after_magic, validate_argon2_params, PubencSignature,
};
use crate::error::CryptError;
use crate::keystore::{is_contributory_x25519_pubkey, resolve_keystore_dir, scan_keystore};
use crate::progress::{OperationControl, ProgressStage};
use crate::pubkey::decode_x25519_pubkey_str;
use crate::secret::LockedArray;
use crate::stream::{
    build_scfv3_sig_transcript, decrypt_stream_to_sink_with_control, derive_scfv3_stream_keys,
    derive_sgpgv3_stream_keys, encode_scfv3_header, encode_sgpgv3_header,
    encrypt_stream_chunks_with_control, pack_scfv3_trailer, pack_sgpgv3_trailer,
    read_sgpgv3_header_after_magic, DecryptSink, Sgpgv3Header,
};
use crate::utils::{
    compute_fingerprint, default_decrypt_output_path, default_pubenc_output_path,
    default_symmetric_output_path, open_regular_file_nonblocking, parse_aad_map,
    preflight_check_output_path, preflight_check_output_path_against, read_regular_string_bounded,
    sanitize_for_terminal, validate_password_length, write_file_strict_stream,
};
use chacha20poly1305::aead::OsRng;
use ed25519_dalek::{Signer, SigningKey};
use rand::RngCore;
use std::{
    fs::File,
    io::{BufReader, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::Zeroizing;

/// 拦截将 Ed25519 签名公钥（`public_<FP>.asc` 或其重命名副本）误传为 X25519 加密公钥，防止文件被加密到无人持有私钥的曲线点
fn reject_ed25519_pubkey_passed_as_x25519(
    public_key_path: &Path,
    pub_bytes: Option<&[u8; 32]>,
    keystore_dir: Option<&Path>,
) -> Result<(), CryptError> {
    let fname_opt = public_key_path.file_name().and_then(|s| s.to_str());
    let parent_dir = public_key_path.parent().unwrap_or_else(|| Path::new("."));

    if let Some(fname) = fname_opt {
        if let Some(fp_part) = fname.strip_prefix("public_").and_then(|s| s.strip_suffix(".asc")) {
            let suggested = parent_dir.join(format!("x25519_public_{}.asc", fp_part));
            return Err(CryptError::Key(format!(
                "Refusing to encrypt with Ed25519 signing public key '{}'; use the X25519 encryption public key '{}' instead",
                public_key_path.display(),
                suggested.display()
            )));
        }
    }

    if let Some(bytes) = pub_bytes {
        let self_fp = compute_fingerprint(bytes);
        if let Some(fname) = fname_opt {
            if fname.to_uppercase().contains(&self_fp) {
                let suggested = parent_dir.join(format!("x25519_public_{}.asc", self_fp));
                return Err(CryptError::Key(format!(
                    "Refusing to encrypt with Ed25519 signing public key '{}' (SHA-256 matches fingerprint {}); use '{}' instead",
                    public_key_path.display(),
                    self_fp,
                    suggested.display()
                )));
            }
        }

        let sibling_x = parent_dir.join(format!("x25519_public_{}.asc", self_fp));
        let sibling_ed = parent_dir.join(format!("public_{}.asc", self_fp));
        if sibling_x.exists() || sibling_ed.exists() {
            return Err(CryptError::Key(format!(
                "Refusing to encrypt with Ed25519 signing public key '{}' (matches keypair {}); use '{}' instead",
                public_key_path.display(),
                self_fp,
                sibling_x.display()
            )));
        }

        let default_ks = resolve_keystore_dir(None);
        let mut dirs_to_check: Vec<&Path> = Vec::with_capacity(2);
        if let Some(ks) = keystore_dir {
            dirs_to_check.push(ks);
        }
        let default_same = dirs_to_check.iter().any(|d| {
            *d == default_ks.as_path()
                || d.canonicalize()
                    .ok()
                    .is_some_and(|c| default_ks.canonicalize().ok().is_some_and(|dc| c == dc))
        });
        if !default_same {
            dirs_to_check.push(default_ks.as_path());
        }
        for dir_to_check in dirs_to_check {
            if let Ok(entries) = scan_keystore(dir_to_check) {
                if let Some(entry) = entries.into_iter().find(|e| e.fingerprint == self_fp) {
                    let hint = entry.x25519_pub_path.unwrap_or_else(|| {
                        dir_to_check.join(format!("x25519_public_{}.asc", self_fp))
                    });
                    return Err(CryptError::Key(format!(
                        "Refusing to encrypt with Ed25519 signing public key '{}' (matches local keyring fingerprint {}); use '{}' instead",
                        public_key_path.display(),
                        self_fp,
                        hint.display()
                    )));
                }
            }
        }
    }

    Ok(())
}

/// 前置校验接收方 X25519 公钥文件（存在性、拒绝误传 Ed25519 公钥/未导入 Bundle、Base64 长度及 L-1 低阶点检查）
pub fn preflight_validate_recipient_pubkey(
    public_key_path: &Path,
    keystore_dir: Option<&Path>,
) -> Result<[u8; 32], CryptError> {
    let pub_data_raw = match read_regular_string_bounded(
        public_key_path,
        MAX_KEY_TEXT_BYTES,
        "Public key file not found",
    ) {
        Ok(s) => s,
        Err(CryptError::Format(msg)) => return Err(CryptError::Key(msg)),
        Err(e) => return Err(e),
    };

    reject_ed25519_pubkey_passed_as_x25519(public_key_path, None, keystore_dir)?;

    let pub_data = pub_data_raw.trim();
    if pub_data.starts_with("-----BEGIN YACRYPT PUBLIC KEY BUNDLE") {
        return Err(CryptError::Key(format!(
            "'{}' is a combined public key bundle; import it first via 'yacrypt key-import {}'",
            public_key_path.display(),
            public_key_path.display()
        )));
    }

    let pub_bytes_array = decode_x25519_pubkey_str(pub_data)?;
    reject_ed25519_pubkey_passed_as_x25519(public_key_path, Some(&pub_bytes_array), keystore_dir)?;

    Ok(pub_bytes_array)
}

/// 使用 X25519 公钥加密文件（混合加密：X25519 + XChaCha20-Poly1305）
/// 可选地使用 Ed25519 密钥对文件签名，签名将嵌入加密文件格式中，返回输出文件路径
pub fn encrypt_file_with_key(
    input: &Path,
    public_key_path: &Path,
    output: Option<&Path>,
    signing_key: Option<&SigningKey>,
    force: bool,
) -> Result<PathBuf, CryptError> {
    encrypt_file_with_key_in_dir(input, public_key_path, output, signing_key, force, None)
}

/// 直接使用已校验的 32 字节接收方 X25519 公钥流式加密文件（`SCFv3` STREAM + CTX，O(1) 内存，无 512 MiB 上限）
pub fn encrypt_file_with_pubkey_bytes(
    input: &Path,
    recipient_pub_bytes: &[u8; 32],
    extra_protected_paths: &[&Path],
    output: Option<&Path>,
    signing_key: Option<&SigningKey>,
    force: bool,
) -> Result<PathBuf, CryptError> {
    let mut ctrl = OperationControl::none();
    encrypt_file_with_pubkey_bytes_with_control(
        input,
        recipient_pub_bytes,
        extra_protected_paths,
        output,
        signing_key,
        force,
        &mut ctrl,
    )
}

#[allow(clippy::too_many_arguments)]
fn encrypt_reader_scfv3_with_control<R: Read>(
    reader: &mut R,
    total_input_bytes: u64,
    recipient_pub_bytes: &[u8; 32],
    out_path: &Path,
    signing_key: Option<&SigningKey>,
    force: bool,
    ctrl: &mut OperationControl<'_>,
) -> Result<PathBuf, CryptError> {
    let pub_bytes_array = *recipient_pub_bytes;
    let recipient_public = X25519PublicKey::from(pub_bytes_array);

    // 生成临时 X25519 密钥对并派生页隔离 64B 流密钥 (K_enc || K_cmt)
    let ephemeral_secret = EphemeralSecret::random_from_rng(OsRng);
    let ephemeral_public = X25519PublicKey::from(&ephemeral_secret);
    let ephemeral_public_bytes = ephemeral_public.to_bytes();

    let shared_secret = ephemeral_secret.diffie_hellman(&recipient_public);
    if !shared_secret.was_contributory() {
        return Err(CryptError::Key(
            "Invalid recipient X25519 public key (non-contributory / low-order point)".into(),
        ));
    }
    let shared_secret_bytes = LockedArray::<32>::from_slice(shared_secret.as_bytes())?;
    let stream_keys =
        derive_scfv3_stream_keys(&shared_secret_bytes, &ephemeral_public_bytes, &pub_bytes_array)?;
    drop(shared_secret_bytes);

    let mut nonce_prefix = [0u8; STREAM_NONCE_PREFIX_LEN];
    OsRng.fill_bytes(&mut nonce_prefix);

    // 外层 AAD 仅绑定版本与临时公钥，绝不暴露签名存在性、签名者公钥或文件名 (M-3)
    let aad_str = format!("v=3|ephemeral_pub={}", hex::encode(ephemeral_public_bytes));
    let (header_bytes, header_hash) =
        encode_scfv3_header(&ephemeral_public_bytes, &nonce_prefix, aad_str.as_bytes())?;

    let trailer_base_len =
        if signing_key.is_some() { 1 + 8 + 8 + 1 + 32 + 64 } else { 1 + 8 + 8 + 1 };

    write_file_strict_stream::<CryptError, _>(out_path, force, |out_file| {
        let mut writer = BufWriter::with_capacity(128 * 1024, out_file);
        writer.write_all(&header_bytes)?;
        encrypt_stream_chunks_with_control(
            reader,
            &mut writer,
            &stream_keys,
            &nonce_prefix,
            &header_hash,
            trailer_base_len,
            total_input_bytes,
            ctrl,
            |total_pt_len, data_chunks, pt_sha256, tail_pad| {
                let sig_opt = signing_key.map(|sk| {
                    let transcript = build_scfv3_sig_transcript(
                        &ephemeral_public_bytes,
                        &pub_bytes_array,
                        &header_hash,
                        total_pt_len,
                        pt_sha256,
                    );
                    let sig_bytes = Zeroizing::new(sk.sign(&*transcript).to_bytes());
                    PubencSignature {
                        verifying_key: sk.verifying_key().to_bytes(),
                        signature: *sig_bytes,
                    }
                });
                pack_scfv3_trailer(total_pt_len, data_chunks, sig_opt.as_ref(), tail_pad)
            },
        )?;
        ctrl.check_cancelled()?;
        ctrl.report(ProgressStage::Committing, total_input_bytes, total_input_bytes);
        writer.flush()?;
        let inner_file = writer.into_inner().map_err(|e| CryptError::Io(e.into_error()))?;
        inner_file.sync_all()?;
        Ok(())
    })?;
    drop(stream_keys);

    Ok(out_path.to_path_buf())
}

/// 直接使用已校验的 32 字节接收方 X25519 公钥流式加密文件（支持进度上报与 `AtomicBool` 协作取消）
pub fn encrypt_file_with_pubkey_bytes_with_control(
    input: &Path,
    recipient_pub_bytes: &[u8; 32],
    extra_protected_paths: &[&Path],
    output: Option<&Path>,
    signing_key: Option<&SigningKey>,
    force: bool,
    ctrl: &mut OperationControl<'_>,
) -> Result<PathBuf, CryptError> {
    ctrl.check_cancelled()?;
    if !is_contributory_x25519_pubkey(recipient_pub_bytes) {
        return Err(CryptError::Key(
            "Invalid recipient X25519 public key (non-contributory / low-order point)".into(),
        ));
    }

    let (in_file, file_len) = open_regular_file_nonblocking(input, "Input file not found")?;

    // 确定输出路径并执行前置冲突与输入/关联密钥同文件自覆盖预检
    let out_path = match output {
        Some(p) => p.to_path_buf(),
        None => default_pubenc_output_path(input),
    };
    let mut protected: Vec<&Path> = Vec::with_capacity(1 + extra_protected_paths.len());
    protected.push(input);
    protected.extend_from_slice(extra_protected_paths);
    preflight_check_output_path_against(&protected, &out_path, force)?;

    let mut reader = BufReader::with_capacity(128 * 1024, in_file);
    encrypt_reader_scfv3_with_control(
        &mut reader,
        file_len,
        recipient_pub_bytes,
        &out_path,
        signing_key,
        force,
        ctrl,
    )
}

/// 直接使用已校验的 32 字节接收方 X25519 公钥流式加密目录/多文件 PAX/USTAR 归档（零明文临时 `.tar`，支持进度与取消）
pub fn encrypt_archive_with_pubkey_bytes_with_control(
    plan: &ArchivePlan,
    recipient_pub_bytes: &[u8; 32],
    extra_protected_paths: &[&Path],
    output: Option<&Path>,
    signing_key: Option<&SigningKey>,
    force: bool,
    ctrl: &mut OperationControl<'_>,
) -> Result<PathBuf, CryptError> {
    ctrl.check_cancelled()?;
    if !is_contributory_x25519_pubkey(recipient_pub_bytes) {
        return Err(CryptError::Key(
            "Invalid recipient X25519 public key (non-contributory / low-order point)".into(),
        ));
    }
    let out_path = match output {
        Some(p) => p.to_path_buf(),
        None => plan.default_output_path("pubenc"),
    };
    plan.check_output_path(&out_path, extra_protected_paths, force)?;

    let mut tar_reader = plan.open_reader();
    encrypt_reader_scfv3_with_control(
        &mut tar_reader,
        plan.stats().total_tar_bytes,
        recipient_pub_bytes,
        &out_path,
        signing_key,
        force,
        ctrl,
    )
}

/// 在指定密钥环目录上下文中使用 X25519 公钥流式加密目录/多文件 PAX/USTAR 归档
pub fn encrypt_archive_with_key_in_dir_with_control(
    plan: &ArchivePlan,
    public_key_path: &Path,
    output: Option<&Path>,
    signing_key: Option<&SigningKey>,
    force: bool,
    keystore_dir: Option<&Path>,
    ctrl: &mut OperationControl<'_>,
) -> Result<PathBuf, CryptError> {
    let pub_bytes_array = preflight_validate_recipient_pubkey(public_key_path, keystore_dir)?;
    encrypt_archive_with_pubkey_bytes_with_control(
        plan,
        &pub_bytes_array,
        &[public_key_path],
        output,
        signing_key,
        force,
        ctrl,
    )
}

/// 在指定密钥环目录上下文中使用 X25519 公钥加密文件（支持使用自定义 keystore_dir 检测误传的 Ed25519 公钥）
pub fn encrypt_file_with_key_in_dir(
    input: &Path,
    public_key_path: &Path,
    output: Option<&Path>,
    signing_key: Option<&SigningKey>,
    force: bool,
    keystore_dir: Option<&Path>,
) -> Result<PathBuf, CryptError> {
    let mut ctrl = OperationControl::none();
    encrypt_file_with_key_in_dir_with_control(
        input,
        public_key_path,
        output,
        signing_key,
        force,
        keystore_dir,
        &mut ctrl,
    )
}

/// 在指定密钥环目录上下文中使用 X25519 公钥流式加密文件（支持进度上报与协作取消）
pub fn encrypt_file_with_key_in_dir_with_control(
    input: &Path,
    public_key_path: &Path,
    output: Option<&Path>,
    signing_key: Option<&SigningKey>,
    force: bool,
    keystore_dir: Option<&Path>,
    ctrl: &mut OperationControl<'_>,
) -> Result<PathBuf, CryptError> {
    let pub_bytes_array = preflight_validate_recipient_pubkey(public_key_path, keystore_dir)?;
    encrypt_file_with_pubkey_bytes_with_control(
        input,
        &pub_bytes_array,
        &[public_key_path],
        output,
        signing_key,
        force,
        ctrl,
    )
}

fn encrypt_reader_sgpgv3_with_control<R: Read>(
    reader: &mut R,
    total_input_bytes: u64,
    password: &str,
    out_path: &Path,
    force: bool,
    ctrl: &mut OperationControl<'_>,
) -> Result<PathBuf, CryptError> {
    ctrl.check_cancelled()?;
    validate_password_length(password)?;

    let mem_kib = DEFAULT_ARGON_M_COST_KIB;
    let t_cost = DEFAULT_ARGON_T_COST;
    let p_cost = DEFAULT_ARGON_P_COST;

    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let mut nonce_prefix = [0u8; STREAM_NONCE_PREFIX_LEN];
    OsRng.fill_bytes(&mut nonce_prefix);

    ctrl.report(ProgressStage::DerivingKey, 0, total_input_bytes);
    // 先完成 Argon2id 派生并立即释放 64 MiB 工作内存，再扩展 64B 页隔离流密钥
    let argon_key = derive_key_locked(password, &salt, mem_kib, t_cost, p_cost)?;
    ctrl.check_cancelled()?;
    let stream_keys = derive_sgpgv3_stream_keys(&argon_key, &salt)?;
    drop(argon_key);

    // AAD 仅绑定 `type=file|v=3` 实现与私钥备份 (`type=ed25519` / `type=x25519`) 的严格域分离，不泄漏文件名 (M-3)
    let aad_bytes = b"type=file|v=3";
    let (header_bytes, header_hash) =
        encode_sgpgv3_header(mem_kib, t_cost, p_cost, &salt, &nonce_prefix, aad_bytes)?;

    write_file_strict_stream::<CryptError, _>(out_path, force, |out_file| {
        let mut writer = BufWriter::with_capacity(128 * 1024, out_file);
        writer.write_all(&header_bytes)?;
        encrypt_stream_chunks_with_control(
            reader,
            &mut writer,
            &stream_keys,
            &nonce_prefix,
            &header_hash,
            1 + 8 + 8,
            total_input_bytes,
            ctrl,
            |total_pt_len, data_chunks, _sha, tail_pad| {
                pack_sgpgv3_trailer(total_pt_len, data_chunks, tail_pad)
            },
        )?;
        ctrl.check_cancelled()?;
        ctrl.report(ProgressStage::Committing, total_input_bytes, total_input_bytes);
        writer.flush()?;
        let inner_file = writer.into_inner().map_err(|e| CryptError::Io(e.into_error()))?;
        inner_file.sync_all()?;
        Ok(())
    })?;
    drop(stream_keys);

    Ok(out_path.to_path_buf())
}

/// 两阶段纯口令对称加密事务句柄（`SGPGv3` STREAM + CTX）：
/// - 阶段 1 (`prepare`) 在提示口令前打开单句柄普通文件、锁定输出路径并预检冲突/自覆盖（无 512 MiB 上限）；
/// - 阶段 2 (`execute`) 消费句柄，在校验口令长度并派生锁页流密钥后按 64 KiB 分块流式加密落盘。
pub struct PreparedSymmetricEncrypt {
    input_file: File,
    file_len: u64,
    out_path: PathBuf,
    force: bool,
}

impl PreparedSymmetricEncrypt {
    pub fn prepare(input: &Path, output: Option<&Path>, force: bool) -> Result<Self, CryptError> {
        let (input_file, file_len) = open_regular_file_nonblocking(input, "Input file not found")?;

        let out_path = match output {
            Some(p) => p.to_path_buf(),
            None => default_symmetric_output_path(input),
        };
        preflight_check_output_path(Some(input), &out_path, force)?;

        Ok(Self { input_file, file_len, out_path, force })
    }

    pub fn output_path(&self) -> &Path {
        &self.out_path
    }

    pub fn execute(self, password: &str) -> Result<PathBuf, CryptError> {
        let mut ctrl = OperationControl::none();
        self.execute_with_control(password, &mut ctrl)
    }

    pub fn execute_with_control(
        self,
        password: &str,
        ctrl: &mut OperationControl<'_>,
    ) -> Result<PathBuf, CryptError> {
        let mut reader = BufReader::with_capacity(128 * 1024, self.input_file);
        encrypt_reader_sgpgv3_with_control(
            &mut reader,
            self.file_len,
            password,
            &self.out_path,
            self.force,
            ctrl,
        )
    }
}

/// 两阶段纯口令对称归档加密事务句柄（零明文临时 `.tar`，直接流式喂入 `SGPGv3` STREAM + CTX）
pub struct PreparedSymmetricArchiveEncrypt {
    plan: ArchivePlan,
    out_path: PathBuf,
    force: bool,
}

impl PreparedSymmetricArchiveEncrypt {
    pub fn prepare(
        plan: ArchivePlan,
        output: Option<&Path>,
        force: bool,
    ) -> Result<Self, CryptError> {
        let out_path = match output {
            Some(p) => p.to_path_buf(),
            None => plan.default_output_path("enc"),
        };
        plan.check_output_path(&out_path, &[], force)?;
        Ok(Self { plan, out_path, force })
    }

    pub fn output_path(&self) -> &Path {
        &self.out_path
    }

    pub fn plan(&self) -> &ArchivePlan {
        &self.plan
    }

    pub fn execute_with_control(
        self,
        password: &str,
        ctrl: &mut OperationControl<'_>,
    ) -> Result<PathBuf, CryptError> {
        let total_tar_bytes = self.plan.stats().total_tar_bytes;
        let mut tar_reader = self.plan.open_reader();
        encrypt_reader_sgpgv3_with_control(
            &mut tar_reader,
            total_tar_bytes,
            password,
            &self.out_path,
            self.force,
            ctrl,
        )
    }
}

/// 使用口令直接对称流式加密目录/多文件归档（`SGPGv3` STREAM + CTX，支持进度上报与协作取消）
pub fn encrypt_archive_symmetric_with_control(
    plan: ArchivePlan,
    password: &str,
    output: Option<&Path>,
    force: bool,
    ctrl: &mut OperationControl<'_>,
) -> Result<PathBuf, CryptError> {
    PreparedSymmetricArchiveEncrypt::prepare(plan, output, force)?
        .execute_with_control(password, ctrl)
}

/// 使用口令直接对称加密文件（Argon2id + XChaCha20-Poly1305 STREAM + CTX，`SGPGv3` 容器，AAD 绑定 `type=file|v=3`）
pub fn encrypt_file_symmetric(
    input: &Path,
    password: &str,
    output: Option<&Path>,
    force: bool,
) -> Result<PathBuf, CryptError> {
    let prepared = PreparedSymmetricEncrypt::prepare(input, output, force)?;
    prepared.execute(password)
}

/// 使用口令直接对称加密文件（支持进度上报与 `AtomicBool` 协作取消）
pub fn encrypt_file_symmetric_with_control(
    input: &Path,
    password: &str,
    output: Option<&Path>,
    force: bool,
    ctrl: &mut OperationControl<'_>,
) -> Result<PathBuf, CryptError> {
    let prepared = PreparedSymmetricEncrypt::prepare(input, output, force)?;
    prepared.execute_with_control(password, ctrl)
}

fn open_and_validate_sgpgv3_input(input: &Path) -> Result<(File, u64, Sgpgv3Header), CryptError> {
    let (mut f, file_len) = open_regular_file_nonblocking(input, "Encrypted file not found")?;

    let mut magic_buf = [0u8; 6];
    match f.read_exact(&mut magic_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
            return Err(CryptError::Format("blob too small".into()));
        }
        Err(e) => return Err(CryptError::Io(e)),
    }

    if &magic_buf == MAGIC {
        // 识别 SGPGv1 子类型：私钥备份给出域分离指引，已退役的 SGPGv1 type=file 明确报错
        let hdr = read_sgpg_header_after_magic(&mut f, file_len, 1)?;
        let aad_map = parse_aad_map(&hdr.aad)
            .map_err(|e| CryptError::Format(format!("Invalid SGPGv1 AAD: {}", e)))?;
        return match aad_map.get("type").map(String::as_str) {
            Some("file") => Err(CryptError::Format(
                "Legacy unpadded SGPGv1 symmetric file (.enc) format has been retired; re-encrypt with SGPGv3"
                    .into(),
            )),
            Some(other) => Err(CryptError::Key(format!(
                "Refusing to decrypt key backup (type='{}') as a regular file — use 'decrypt-private-key' instead",
                sanitize_for_terminal(other)
            ))),
            None => Err(CryptError::Format("Missing 'type=file' in SGPGv1 AAD".into())),
        };
    }
    if &magic_buf == LEGACY_SGPGV2_MAGIC {
        return Err(CryptError::Format(
            "Legacy SGPGv2 (.enc) container format has been retired in v3.0; decrypt with YaCrypt v2.1 and re-encrypt with SGPGv3"
                .into(),
        ));
    }
    if &magic_buf != MAGIC_V3 {
        return Err(CryptError::Format("bad magic — not a valid SGPGv3 file".into()));
    }

    let hdr = read_sgpgv3_header_after_magic(&mut f, file_len)?;
    validate_argon2_params(hdr.mem_kib, hdr.t_cost, hdr.p_cost).map_err(CryptError::Key)?;
    Ok((f, file_len, hdr))
}

/// 两阶段纯口令对称解密事务句柄（`SGPGv3` STREAM + CTX + `128 MiB` 双模先验后显）：
/// - 阶段 1 (`prepare` / `prepare_extract_in_dir`) 在提示口令前单句柄打开密文、流式校验头部/Argon2 成本边界/封闭 AAD 及输出目标；
/// - 阶段 2 (`execute` / `execute_extract_with_control`) 消费句柄，仅在全部 CTX 与末尾帧认证通过后发布文件或安全解包目录。
pub struct PreparedSymmetricDecrypt {
    input_file: File,
    file_len: u64,
    header: Sgpgv3Header,
    out_path: PathBuf,
    protected_paths: Vec<PathBuf>,
    force: bool,
}

impl PreparedSymmetricDecrypt {
    pub fn prepare(input: &Path, output: Option<&Path>, force: bool) -> Result<Self, CryptError> {
        let out_path = match output {
            Some(p) => p.to_path_buf(),
            None => default_decrypt_output_path(input, "enc"),
        };
        let (f, file_len, hdr) = open_and_validate_sgpgv3_input(input)?;
        preflight_check_output_path(Some(input), &out_path, force)?;

        Ok(Self {
            input_file: f,
            file_len,
            header: hdr,
            out_path,
            protected_paths: vec![input.to_path_buf()],
            force,
        })
    }

    /// 预检 `SGPGv3` 对称归档解密并安全解包到 `extract_dir`（绝不自动解包普通文件，保护输入与本地 keystore 文件）
    pub fn prepare_extract_in_dir(
        keystore_dir: &Path,
        input: &Path,
        extract_dir: &Path,
        force: bool,
    ) -> Result<Self, CryptError> {
        let (f, file_len, hdr) = open_and_validate_sgpgv3_input(input)?;
        preflight_extract_dir(extract_dir)?;

        let mut protected_paths = vec![input.to_path_buf()];
        protected_paths.extend(collect_keystore_protected_paths(keystore_dir));
        Ok(Self {
            input_file: f,
            file_len,
            header: hdr,
            out_path: extract_dir.to_path_buf(),
            protected_paths,
            force,
        })
    }

    pub fn output_path(&self) -> &Path {
        &self.out_path
    }

    /// 消费已预检句柄执行 `SGPGv3` 解密（默认使用 `128 MiB` 内存/暂存文件双模阈值）
    pub fn execute(mut self, password: &str) -> Result<PathBuf, CryptError> {
        let mut ctrl = OperationControl::none();
        self.execute_attempt_with_threshold_and_control(
            password,
            DECRYPT_IN_MEMORY_THRESHOLD_BYTES,
            &mut ctrl,
        )
    }

    /// 消费已预检句柄执行 `SGPGv3` 解密（支持进度上报与协作取消）
    pub fn execute_with_control(
        mut self,
        password: &str,
        ctrl: &mut OperationControl<'_>,
    ) -> Result<PathBuf, CryptError> {
        self.execute_attempt_with_threshold_and_control(
            password,
            DECRYPT_IN_MEMORY_THRESHOLD_BYTES,
            ctrl,
        )
    }

    /// 可重试单次 `SGPGv3` 解密尝试（复用同一已打开 fd，起始自动复位偏移至载荷起点，防口令重试引入 TOCTOU）
    pub fn execute_attempt_with_control(
        &mut self,
        password: &str,
        ctrl: &mut OperationControl<'_>,
    ) -> Result<PathBuf, CryptError> {
        self.execute_attempt_with_threshold_and_control(
            password,
            DECRYPT_IN_MEMORY_THRESHOLD_BYTES,
            ctrl,
        )
    }

    /// 可重试单次 `SGPGv3` 归档解密并安全解包尝试（仅在全部 STREAM 分块与 32B CTX 认证通过后执行两阶段解包）
    pub fn execute_extract_attempt_with_control(
        &mut self,
        password: &str,
        ctrl: &mut OperationControl<'_>,
    ) -> Result<ExtractOutcome, CryptError> {
        self.execute_extract_attempt_with_threshold_and_control(
            password,
            DECRYPT_IN_MEMORY_THRESHOLD_BYTES,
            ctrl,
        )
    }

    /// 消费已预检句柄执行 `SGPGv3` 归档解密并安全解包（支持进度上报与协作取消）
    pub fn execute_extract_with_control(
        mut self,
        password: &str,
        ctrl: &mut OperationControl<'_>,
    ) -> Result<ExtractOutcome, CryptError> {
        self.execute_extract_attempt_with_threshold_and_control(
            password,
            DECRYPT_IN_MEMORY_THRESHOLD_BYTES,
            ctrl,
        )
    }

    #[cfg(test)]
    pub(crate) fn execute_with_threshold(
        mut self,
        password: &str,
        in_memory_threshold: u64,
    ) -> Result<PathBuf, CryptError> {
        let mut ctrl = OperationControl::none();
        self.execute_attempt_with_threshold_and_control(password, in_memory_threshold, &mut ctrl)
    }

    #[cfg(test)]
    pub(crate) fn execute_extract_with_threshold(
        mut self,
        password: &str,
        in_memory_threshold: u64,
    ) -> Result<ExtractOutcome, CryptError> {
        let mut ctrl = OperationControl::none();
        self.execute_extract_attempt_with_threshold_and_control(
            password,
            in_memory_threshold,
            &mut ctrl,
        )
    }

    fn decrypt_to_verified_sink(
        &mut self,
        password: &str,
        in_memory_threshold: u64,
        ctrl: &mut OperationControl<'_>,
    ) -> Result<DecryptSink, CryptError> {
        ctrl.check_cancelled()?;
        ctrl.report(ProgressStage::DerivingKey, 0, self.header.payload_len);
        let argon_key = derive_key_locked(
            password,
            &self.header.salt,
            self.header.mem_kib,
            self.header.t_cost,
            self.header.p_cost,
        )?;
        ctrl.check_cancelled()?;
        let stream_keys = derive_sgpgv3_stream_keys(&argon_key, &self.header.salt)?;
        drop(argon_key);

        self.input_file.seek(SeekFrom::Start(self.header.header_len))?;
        let mut reader = BufReader::with_capacity(128 * 1024, &mut self.input_file);
        let mut sink =
            DecryptSink::open_for_size(self.file_len, in_memory_threshold, &self.out_path)?;
        let _trailer = decrypt_stream_to_sink_with_control(
            &mut reader,
            &stream_keys,
            &self.header.nonce_prefix,
            &self.header.header_hash,
            false,
            self.header.payload_len,
            &mut sink,
            ctrl,
        )?;
        drop(stream_keys);
        Ok(sink)
    }

    pub(crate) fn execute_attempt_with_threshold_and_control(
        &mut self,
        password: &str,
        in_memory_threshold: u64,
        ctrl: &mut OperationControl<'_>,
    ) -> Result<PathBuf, CryptError> {
        let sink = self.decrypt_to_verified_sink(password, in_memory_threshold, ctrl)?;
        ctrl.check_cancelled()?;
        ctrl.report(ProgressStage::Committing, self.header.payload_len, self.header.payload_len);
        sink.commit(&self.out_path, self.force)?;
        Ok(self.out_path.clone())
    }

    pub(crate) fn execute_extract_attempt_with_threshold_and_control(
        &mut self,
        password: &str,
        in_memory_threshold: u64,
        ctrl: &mut OperationControl<'_>,
    ) -> Result<ExtractOutcome, CryptError> {
        let sink = self.decrypt_to_verified_sink(password, in_memory_threshold, ctrl)?;
        ctrl.check_cancelled()?;
        let prot_refs: Vec<&Path> = self.protected_paths.iter().map(PathBuf::as_path).collect();
        sink.extract_tar(&self.out_path, &prot_refs, self.force, ctrl)
    }
}

/// 解密使用 `encrypt_file_symmetric` 加密的 `SGPGv3` 对称文件（强制校验封闭 AAD `type=file|v=3` 与 CTX 承诺；拒绝私钥备份与已下线的 `SGPGv1 type=file` / `SGPGv2`）
pub fn decrypt_file_symmetric(
    input: &Path,
    password: &str,
    output: Option<&Path>,
    force: bool,
) -> Result<PathBuf, CryptError> {
    PreparedSymmetricDecrypt::prepare(input, output, force)?.execute(password)
}

/// 解密 `SGPGv3` 对称文件（支持进度上报与 `AtomicBool` 协作取消）
pub fn decrypt_file_symmetric_with_control(
    input: &Path,
    password: &str,
    output: Option<&Path>,
    force: bool,
    ctrl: &mut OperationControl<'_>,
) -> Result<PathBuf, CryptError> {
    PreparedSymmetricDecrypt::prepare(input, output, force)?.execute_with_control(password, ctrl)
}

/// 解密 `SGPGv3` 对称归档并执行两阶段 Verify-Before-Visible 安全解包（零明文中间 `.tar`）
pub fn decrypt_and_extract_symmetric_in_dir_with_control(
    keystore_dir: &Path,
    input: &Path,
    password: &str,
    extract_dir: &Path,
    force: bool,
    ctrl: &mut OperationControl<'_>,
) -> Result<ExtractOutcome, CryptError> {
    PreparedSymmetricDecrypt::prepare_extract_in_dir(keystore_dir, input, extract_dir, force)?
        .execute_extract_with_control(password, ctrl)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symmetric_file_encrypt_decrypt_roundtrip_and_domain_separation() {
        let dir = std::env::temp_dir().join(format!("yacrypt_sym_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let input = dir.join("notes.txt");
        std::fs::write(&input, b"symmetric secret payload").unwrap();

        let pw = "symmetric-pass-1234";
        let enc_path = encrypt_file_symmetric(&input, pw, None, false).unwrap();
        assert_eq!(enc_path.parent(), Some(dir.as_path()));
        assert_eq!(enc_path.extension().and_then(|s| s.to_str()), Some("enc"));
        assert!(
            !enc_path.file_name().unwrap().to_string_lossy().contains("notes.txt"),
            "default symmetric output filename must not leak original filename: {:?}",
            enc_path
        );

        // Ensure SGPGv3 magic + padded size hiding + no filename leaked in the blob
        let raw_blob = std::fs::read(&enc_path).unwrap();
        assert!(raw_blob.starts_with(crate::constants::MAGIC_V3));
        assert!(raw_blob.len() > 1024);
        assert!(!String::from_utf8_lossy(&raw_blob).contains("notes.txt"));

        // Empty 0-byte file roundtrips cleanly and still produces >= 1KB padded ciphertext
        let empty_in = dir.join("empty.bin");
        let empty_enc = dir.join("empty.bin.enc");
        let empty_dec = dir.join("empty_out.bin");
        std::fs::write(&empty_in, b"").unwrap();
        encrypt_file_symmetric(&empty_in, pw, Some(&empty_enc), false).unwrap();
        assert!(std::fs::metadata(&empty_enc).unwrap().len() > 1024);
        decrypt_file_symmetric(&empty_enc, pw, Some(&empty_dec), false).unwrap();
        assert_eq!(std::fs::read(&empty_dec).unwrap(), b"");

        // Multi-chunk (>64 KiB) symmetric streaming roundtrip + TempFile mode (threshold=512)
        let multi_in = dir.join("multi.bin");
        let multi_data: Vec<u8> = (0..(140 * 1024)).map(|i| ((i * 17) % 251) as u8).collect();
        std::fs::write(&multi_in, &multi_data).unwrap();
        let multi_enc = dir.join("multi.enc");
        let multi_dec = dir.join("multi_out.bin");
        encrypt_file_symmetric(&multi_in, pw, Some(&multi_enc), false).unwrap();
        PreparedSymmetricDecrypt::prepare(&multi_enc, Some(&multi_dec), false)
            .unwrap()
            .execute_with_threshold(pw, 512)
            .unwrap();
        assert_eq!(std::fs::read(&multi_dec).unwrap(), multi_data);

        // Wrong password fails
        let dec_out = dir.join("notes_out.txt");
        assert!(
            decrypt_file_symmetric(&enc_path, "wrong-password-123", Some(&dec_out), false).is_err()
        );
        assert!(!dec_out.exists());

        // Correct password succeeds
        let got_out = decrypt_file_symmetric(&enc_path, pw, Some(&dec_out), false).unwrap();
        assert_eq!(got_out, dec_out);
        assert_eq!(std::fs::read(&dec_out).unwrap(), b"symmetric secret payload");

        // Retired formats: legacy SGPGv1 (type=file) & SGPGv2 MUST be rejected fail-closed
        let legacy_salt = [0x44u8; SALT_LEN];
        let legacy_nonce = [0x55u8; crate::constants::XNONCE_LEN];
        let legacy_key = crate::crypto::derive_key(pw, &legacy_salt, 256, 1, 1).unwrap();
        let legacy_ct = crate::crypto::encrypt_with_aad(
            &legacy_key,
            &legacy_nonce,
            b"legacy sgpgv1 content",
            b"type=file",
        )
        .unwrap();
        let legacy_blob = crate::crypto::pack_encrypted_blob(
            256,
            1,
            1,
            &legacy_salt,
            &legacy_nonce,
            b"type=file",
            &legacy_ct,
        )
        .unwrap();
        let legacy_enc = dir.join("legacy.enc");
        let legacy_dec = dir.join("legacy_dec.txt");
        std::fs::write(&legacy_enc, &legacy_blob).unwrap();
        assert!(crate::workflow::inspect_file(&legacy_enc)
            .unwrap_err()
            .to_string()
            .contains("retired"));
        assert!(decrypt_file_symmetric(&legacy_enc, pw, Some(&legacy_dec), false)
            .unwrap_err()
            .to_string()
            .contains("retired"));
        assert!(!legacy_dec.exists());

        let mut legacy_v2_blob = legacy_blob;
        legacy_v2_blob[..6].copy_from_slice(b"SGPGv2");
        let legacy_v2_enc = dir.join("legacy_v2.enc");
        std::fs::write(&legacy_v2_enc, &legacy_v2_blob).unwrap();
        assert!(crate::workflow::inspect_file(&legacy_v2_enc)
            .unwrap_err()
            .to_string()
            .contains("retired in v3.0"));
        assert!(decrypt_file_symmetric(&legacy_v2_enc, pw, Some(&legacy_dec), false)
            .unwrap_err()
            .to_string()
            .contains("retired in v3.0"));
        assert!(!legacy_dec.exists());

        // Domain separation: an SGPGv1 key backup (type=ed25519) MUST be rejected by decrypt_file_symmetric
        let ks_dir = dir.join("keystore");
        let keys = crate::keystore::generate_and_store_keys_in_dir(&ks_dir, Some(pw)).unwrap();
        let err = decrypt_file_symmetric(&keys.enc_path, pw, Some(&dir.join("leak.bin")), false)
            .unwrap_err();
        assert!(err.to_string().contains("Refusing to decrypt key backup"));

        // Public-key encryption writes SCFv3 with flags=0x00 and no plaintext sig_vk / size leak
        let out_pub =
            encrypt_file_with_key(&input, &keys.x25519_pub_path, None, None, false).unwrap();
        let raw_pub = std::fs::read(&out_pub).unwrap();
        assert!(raw_pub.starts_with(crate::constants::PUBENC_V3_MAGIC));
        assert_eq!(raw_pub[5], 0x00);
        assert!(raw_pub.len() > 1024);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn encrypt_file_with_key_appends_pubenc_and_rejects_ed25519_pubkey() {
        let dir =
            std::env::temp_dir().join(format!("yacrypt_ed_guard_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let ks_dir = dir.join("keystore");
        let keys =
            crate::keystore::generate_and_store_keys_in_dir(&ks_dir, Some("guard-pass-12345"))
                .unwrap();

        let input = dir.join("report.pdf");
        std::fs::write(&input, b"quarterly numbers").unwrap();

        // 1. Passing public_<FP>.asc directly is rejected and suggests x25519_public_<FP>.asc
        let err_direct =
            encrypt_file_with_key(&input, &keys.pub_path, None, None, false).unwrap_err();
        let msg_direct = err_direct.to_string();
        assert!(msg_direct.contains("Ed25519 signing public key"));
        assert!(msg_direct.contains("x25519_public_"));

        // 2. Copying public_<FP>.asc next to x25519_public_<FP>.asc under an alias name is also caught via SHA-256 match
        let renamed_ed = ks_dir.join("recipient_key.asc");
        std::fs::copy(&keys.pub_path, &renamed_ed).unwrap();
        let err_renamed =
            encrypt_file_with_key(&input, &renamed_ed, None, None, false).unwrap_err();
        assert!(err_renamed.to_string().contains("Ed25519 signing public key"));

        // 3. Valid x25519_public_<FP>.asc generates anonymous <16hex>.pubenc in input dir
        let out = encrypt_file_with_key(&input, &keys.x25519_pub_path, None, None, false).unwrap();
        assert_eq!(out.parent(), Some(dir.as_path()));
        assert_eq!(out.extension().and_then(|s| s.to_str()), Some("pubenc"));
        assert!(
            !out.file_name().unwrap().to_string_lossy().contains("report.pdf"),
            "default pubenc output filename must not leak original filename: {:?}",
            out
        );

        // 4. Same-file self-overwrite (both input and recipient public key) is rejected even with force=true
        let err_same =
            encrypt_file_with_key(&input, &keys.x25519_pub_path, Some(&input), None, true)
                .unwrap_err();
        assert!(err_same.to_string().contains("same file inode"));
        assert_eq!(std::fs::read(&input).unwrap(), b"quarterly numbers");

        let pub_before = std::fs::read(&keys.x25519_pub_path).unwrap();
        let err_same_pub = encrypt_file_with_key(
            &input,
            &keys.x25519_pub_path,
            Some(&keys.x25519_pub_path),
            None,
            true,
        )
        .unwrap_err();
        assert!(err_same_pub.to_string().contains("same file inode"));
        assert_eq!(std::fs::read(&keys.x25519_pub_path).unwrap(), pub_before);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bech32m_cross_machine_key_rejection_inline_and_legacy_base64_and_rfc9106_argon2() {
        use crate::keystore::{
            change_keypair_password, generate_and_store_keys_in_dir, resolve_recipient_key_target,
            validate_key_label, PreparedKeyBundleExport, ResolvedRecipientKey,
        };
        use crate::pubkey::{decode_ed25519_pubkey_str, decode_x25519_pubkey_str};
        use crate::workflow::{inspect_file, resolve_signer_fingerprint_in_dir, InspectedFile};
        use base64::{engine::general_purpose, Engine as _};

        let dir = std::env::temp_dir().join(format!("yacrypt_step3b_core_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ks_dir = dir.join("ks");
        let isolated_dir = dir.join("isolated_machine");
        let empty_ks = dir.join("empty_ks");
        std::fs::create_dir_all(&isolated_dir).unwrap();
        std::fs::create_dir_all(&empty_ks).unwrap();

        let pw = "step3b-strong-pass-1234";
        let keys = generate_and_store_keys_in_dir(&ks_dir, Some(pw)).unwrap();
        let ed_text = std::fs::read_to_string(&keys.pub_path).unwrap();
        let x_text = std::fs::read_to_string(&keys.x25519_pub_path).unwrap();
        assert!(ed_text.starts_with("ycedpub1"));
        assert!(x_text.starts_with("ycxpub1"));

        // 1. Uniform RFC 9106 Argon2id defaults (m=64 MiB, t=3, p=4) on key backups & symmetric .enc
        for path in [&keys.enc_path, &keys.x25519_enc_path] {
            match inspect_file(path).unwrap() {
                InspectedFile::Sgpg(info) => {
                    assert_eq!(info.mem_kib, 65536);
                    assert_eq!(info.t_cost, 3);
                    assert_eq!(info.p_cost, 4);
                }
                other => panic!("expected SGPG key backup, got {:?}", other),
            }
        }
        let plain = dir.join("data.bin");
        std::fs::write(&plain, b"step3b payload").unwrap();
        let sym_out = dir.join("data.enc");
        encrypt_file_symmetric(&plain, pw, Some(&sym_out), false).unwrap();
        match inspect_file(&sym_out).unwrap() {
            InspectedFile::Sgpg(info) => {
                assert_eq!(info.mem_kib, 65536);
                assert_eq!(info.t_cost, 3);
                assert_eq!(info.p_cost, 4);
            }
            other => panic!("expected SGPG symmetric file, got {:?}", other),
        }

        // 2. Cross-machine renamed .asc files with ZERO sibling files and empty keystore are still deterministically rejected by HRP
        let renamed_ed = isolated_dir.join("some_key.asc");
        let renamed_x = isolated_dir.join("some_signer.asc");
        std::fs::copy(&keys.pub_path, &renamed_ed).unwrap();
        std::fs::copy(&keys.x25519_pub_path, &renamed_x).unwrap();

        let err_ed =
            encrypt_file_with_key_in_dir(&plain, &renamed_ed, None, None, false, Some(&empty_ks))
                .unwrap_err()
                .to_string();
        assert!(err_ed.contains("Ed25519 signing public key"), "err: {}", err_ed);

        let err_x = resolve_signer_fingerprint_in_dir(renamed_x.to_str().unwrap(), &empty_ks)
            .unwrap_err()
            .to_string();
        assert!(err_x.contains("X25519 encryption public key"), "err: {}", err_x);

        // 3. Inline Bech32m keys work and cross-HRP / reserved labels are rejected
        let resolved = resolve_recipient_key_target(&empty_ks, &x_text).unwrap();
        let ResolvedRecipientKey::Inline(x_bytes) = resolved else {
            panic!("expected inline recipient key");
        };
        assert_eq!(x_bytes, decode_x25519_pubkey_str(&x_text).unwrap());
        assert!(resolve_recipient_key_target(&empty_ks, &ed_text).is_err());
        assert_eq!(
            resolve_signer_fingerprint_in_dir(&ed_text, &empty_ks).unwrap(),
            keys.fingerprint
        );
        assert!(resolve_signer_fingerprint_in_dir(&x_text, &empty_ks).is_err());
        assert!(validate_key_label(&x_text).is_err());
        assert!(validate_key_label(&ed_text).is_err());

        // 4. Legacy Base64 .asc files remain readable by encrypt, signer verify, bundle export, and password rotation
        let ed_raw = decode_ed25519_pubkey_str(&ed_text).unwrap();
        let x_raw = decode_x25519_pubkey_str(&x_text).unwrap();
        std::fs::write(&keys.pub_path, general_purpose::STANDARD.encode(ed_raw)).unwrap();
        std::fs::write(&keys.x25519_pub_path, general_purpose::STANDARD.encode(x_raw)).unwrap();

        let leg_enc = dir.join("legacy_key_enc.pubenc");
        encrypt_file_with_key_in_dir(
            &plain,
            &keys.x25519_pub_path,
            Some(&leg_enc),
            Some(&keys.signing_key),
            false,
            Some(&ks_dir),
        )
        .unwrap();
        assert_eq!(
            resolve_signer_fingerprint_in_dir(keys.pub_path.to_str().unwrap(), &ks_dir).unwrap(),
            keys.fingerprint
        );
        let bundle_out = dir.join("legacy_export.asc");
        PreparedKeyBundleExport::prepare(&ks_dir, &keys.fingerprint, Some(&bundle_out), false)
            .unwrap()
            .execute(pw)
            .unwrap();
        change_keypair_password(&ks_dir, &keys.fingerprint, pw, "rotated-step3b-pass-999").unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn symmetric_archive_roundtrip_dual_mode_ram_and_staged_tempfile() {
        let dir = std::env::temp_dir().join(format!("yacrypt_sym_arch_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ks = dir.join("ks");
        let src = dir.join("bundle_dir");
        std::fs::create_dir_all(&ks).unwrap();
        std::fs::create_dir_all(src.join("nested")).unwrap();
        let big: Vec<u8> = (0..130_000).map(|i| ((i * 29) % 251) as u8).collect();
        std::fs::write(src.join("nested/data.bin"), &big).unwrap();
        std::fs::write(src.join(".secret"), b"dotfile").unwrap();

        let plan = ArchivePlan::prepare(&[&src], false).unwrap();
        let pw = "Strong-Sym-Archive-Pass-2026";
        let mut ctrl = OperationControl::none();
        let enc_path =
            encrypt_archive_symmetric_with_control(plan, pw, None, false, &mut ctrl).unwrap();
        assert_eq!(enc_path.parent(), Some(dir.as_path()));
        assert_eq!(enc_path.extension().and_then(|s| s.to_str()), Some("enc"));

        // 1. RAM mode extraction (default 128 MiB threshold)
        let out_ram = dir.join("out_ram");
        let res_ram = decrypt_and_extract_symmetric_in_dir_with_control(
            &ks, &enc_path, pw, &out_ram, false, &mut ctrl,
        )
        .unwrap();
        assert_eq!(res_ram.file_count, 2);
        assert_eq!(std::fs::read(out_ram.join("bundle_dir/nested/data.bin")).unwrap(), big);
        assert_eq!(std::fs::read(out_ram.join("bundle_dir/.secret")).unwrap(), b"dotfile");

        // 2. StagedTempFile mode extraction (threshold = 512 bytes forces hidden 0600 temp file + cleanup)
        let out_staged = dir.join("out_staged");
        let res_staged =
            PreparedSymmetricDecrypt::prepare_extract_in_dir(&ks, &enc_path, &out_staged, false)
                .unwrap()
                .execute_extract_with_threshold(pw, 512)
                .unwrap();
        assert_eq!(res_staged.file_count, 2);
        assert_eq!(std::fs::read(out_staged.join("bundle_dir/nested/data.bin")).unwrap(), big);
        // Ensure zero hidden .yacrypt_dec_* temp files remain in parent dir
        let leftover: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".yacrypt_dec_"))
            .collect();
        assert!(leftover.is_empty(), "leftover staged temp files: {:?}", leftover);

        // 3. Wrong password leaves zero directory/files created
        let out_bad = dir.join("out_bad");
        assert!(decrypt_and_extract_symmetric_in_dir_with_control(
            &ks,
            &enc_path,
            "wrong-sym-archive-pass",
            &out_bad,
            false,
            &mut ctrl,
        )
        .is_err());
        assert!(!out_bad.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
