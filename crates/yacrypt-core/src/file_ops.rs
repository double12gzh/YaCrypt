/// 文件加密/解密操作模块
use crate::constants::{
    DEFAULT_ARGON_M_COST_KIB, DEFAULT_ARGON_P_COST, DEFAULT_ARGON_T_COST, MAGIC, MAGIC_V2,
    MAX_IN_MEMORY_CONTAINER_BYTES, MAX_IN_MEMORY_FILE_BYTES, MAX_KEY_TEXT_BYTES,
    PUBENC_FLAG_HAS_SIGNATURE, PUBENC_V2_INNER_VERSION, SALT_LEN, SGPG_V2_INNER_VERSION,
    XNONCE_LEN,
};
use crate::crypto::{
    build_pubenc_v2_sig_transcript, compute_padded_target_len, decrypt_in_place_with_aad,
    derive_key_locked, derive_pubenc_v2_symmetric_key_locked, encode_encrypted_blob_header,
    encode_pubenc_v2_header, encrypt_in_place_with_aad, read_exact_ciphertext_and_check_eof,
    read_sgpg_header_after_magic, unpad_sgpg_v2_plaintext, validate_argon2_params, SgpgHeader,
};
use crate::error::CryptError;
use crate::keystore::{is_contributory_x25519_pubkey, resolve_keystore_dir, scan_keystore};
use crate::pubkey::decode_x25519_pubkey_str;
use crate::secret::LockedArray;
use crate::utils::{
    compute_fingerprint, default_decrypt_output_path, default_pubenc_output_path,
    default_symmetric_output_path, open_regular_file_nonblocking, parse_aad_map,
    preflight_check_output_path, preflight_check_output_path_against, read_regular_string_bounded,
    sanitize_for_terminal, validate_password_length, write_file_slices_strict_with_options,
    write_file_strict_with_options,
};
use chacha20poly1305::aead::OsRng;
use ed25519_dalek::{Signer, SigningKey};
use rand::RngCore;
use std::{
    fs::File,
    io::{ErrorKind, Read},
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

/// 将 `Zeroizing<Vec<u8>>` 安全扩容到至少 `min_cap`：分配新缓冲拷贝后立即释放并清零旧堆块，
/// 避免并发文件增长触发标准 `Vec` 重分配导致旧明文堆块未经清零即归还分配器。
fn grow_zeroizing_vec(buf: &mut Zeroizing<Vec<u8>>, min_cap: usize) {
    if min_cap <= buf.capacity() {
        return;
    }
    let doubled = buf.capacity().saturating_mul(2).min(MAX_IN_MEMORY_CONTAINER_BYTES as usize);
    let new_cap = min_cap.max(doubled);
    let mut next = Zeroizing::new(Vec::with_capacity(new_cap));
    next.extend_from_slice(buf.as_slice());
    let old = std::mem::replace(buf, next);
    drop(old);
}

/// 直接将输入文件读入预留了内层头部与 16 字节 Poly1305 标签空间的单份 `Zeroizing<Vec<u8>>` 缓冲，
/// 并原地追加随机混淆填充（Padmé + 随机抖动），使整个加解密过程仅保留 ~1× 大缓冲。
fn read_and_pad_into_single_buffer(
    f: File,
    file_len: u64,
    input: &Path,
    header_len: usize,
) -> Result<(Zeroizing<Vec<u8>>, usize), CryptError> {
    let initial_core = header_len
        .checked_add(file_len as usize)
        .ok_or_else(|| CryptError::Format("plaintext length overflow".into()))?;
    let initial_target = compute_padded_target_len(initial_core)?;
    let initial_cap = initial_target
        .checked_add(16)
        .ok_or_else(|| CryptError::Format("padded payload length overflow".into()))?;

    let mut buf = Zeroizing::new(Vec::with_capacity(initial_cap));
    buf.resize(header_len, 0u8);

    let mut reader = f.take(MAX_IN_MEMORY_FILE_BYTES.saturating_add(1));
    let mut chunk = Zeroizing::new([0u8; 64 * 1024]);
    loop {
        let n = reader.read(&mut *chunk)?;
        if n == 0 {
            break;
        }
        let needed = buf
            .len()
            .checked_add(n)
            .ok_or_else(|| CryptError::Format("plaintext length overflow".into()))?;
        grow_zeroizing_vec(&mut buf, needed);
        buf.extend_from_slice(&chunk[..n]);
    }

    let actual_pt_len = buf.len() - header_len;
    if actual_pt_len as u64 > MAX_IN_MEMORY_FILE_BYTES {
        return Err(CryptError::Format(format!(
            "Input file '{}' exceeds in-memory encryption limit ({} bytes)",
            sanitize_for_terminal(&input.display().to_string()),
            MAX_IN_MEMORY_FILE_BYTES
        )));
    }

    let core_len = header_len
        .checked_add(actual_pt_len)
        .ok_or_else(|| CryptError::Format("plaintext length overflow".into()))?;
    let target_len = if actual_pt_len as u64 == file_len {
        initial_target
    } else {
        let recomputed = compute_padded_target_len(core_len)?;
        let needed_cap = recomputed
            .checked_add(16)
            .ok_or_else(|| CryptError::Format("padded payload length overflow".into()))?;
        grow_zeroizing_vec(&mut buf, needed_cap);
        recomputed
    };

    buf.resize(target_len, 0u8);
    OsRng.fill_bytes(&mut buf[core_len..target_len]);
    Ok((buf, actual_pt_len))
}

/// 直接使用已校验的 32 字节接收方 X25519 公钥加密文件（支持内联 Bech32m `ycxpub1...` 与文件公钥统一通道）
pub fn encrypt_file_with_pubkey_bytes(
    input: &Path,
    recipient_pub_bytes: &[u8; 32],
    extra_protected_paths: &[&Path],
    output: Option<&Path>,
    signing_key: Option<&SigningKey>,
    force: bool,
) -> Result<PathBuf, CryptError> {
    if !is_contributory_x25519_pubkey(recipient_pub_bytes) {
        return Err(CryptError::Key(
            "Invalid recipient X25519 public key (non-contributory / low-order point)".into(),
        ));
    }

    let (f, file_len) = open_regular_file_nonblocking(input, "Input file not found")?;
    if file_len > MAX_IN_MEMORY_FILE_BYTES {
        return Err(CryptError::Format(format!(
            "Input file '{}' ({} bytes) exceeds in-memory encryption limit ({} bytes)",
            sanitize_for_terminal(&input.display().to_string()),
            file_len,
            MAX_IN_MEMORY_FILE_BYTES
        )));
    }

    // 确定输出路径并执行前置冲突与输入/关联密钥同文件自覆盖预检
    let out_path = match output {
        Some(p) => p.to_path_buf(),
        None => default_pubenc_output_path(input),
    };
    let mut protected: Vec<&Path> = Vec::with_capacity(1 + extra_protected_paths.len());
    protected.push(input);
    protected.extend_from_slice(extra_protected_paths);
    preflight_check_output_path_against(&protected, &out_path, force)?;

    let pub_bytes_array = *recipient_pub_bytes;
    let recipient_public = X25519PublicKey::from(pub_bytes_array);

    // 直接将明文读入含 SCFv2 内层头与 16B Poly1305 标签预留空间的单份 Zeroizing 缓冲，避免明文/内层/密文三份驻留
    let inner_header_len = 1 + 1 + if signing_key.is_some() { 32 + 64 } else { 0 } + 8;
    let (mut payload_buf, pt_len) =
        read_and_pad_into_single_buffer(f, file_len, input, inner_header_len)?;

    // 生成临时 X25519 密钥对用于密钥交换
    let ephemeral_secret = EphemeralSecret::random_from_rng(OsRng);
    let ephemeral_public = X25519PublicKey::from(&ephemeral_secret);
    let ephemeral_public_bytes = ephemeral_public.to_bytes();

    // 执行密钥交换，得到共享密钥（EphemeralSecret 在此被消费并自动清零）
    let shared_secret = ephemeral_secret.diffie_hellman(&recipient_public);
    // 拒绝低阶点/全零共享密钥 (L-1)
    if !shared_secret.was_contributory() {
        return Err(CryptError::Key(
            "Invalid recipient X25519 public key (non-contributory / low-order point)".into(),
        ));
    }
    let shared_secret_bytes = LockedArray::<32>::from_slice(shared_secret.as_bytes())?;

    // 原地写入 SCFv2 内层头部（含签名与公钥，彻底阻止外层无密钥的已知明文离线验证与指纹泄漏）
    payload_buf[0] = PUBENC_V2_INNER_VERSION;
    let mut idx = 1usize;
    if let Some(sk) = signing_key {
        let transcript = build_pubenc_v2_sig_transcript(
            &ephemeral_public_bytes,
            &pub_bytes_array,
            &payload_buf[inner_header_len..inner_header_len + pt_len],
        );
        let sig_bytes = Zeroizing::new(sk.sign(&*transcript).to_bytes());
        let vk = sk.verifying_key();
        payload_buf[idx] = PUBENC_FLAG_HAS_SIGNATURE;
        idx += 1;
        payload_buf[idx..idx + 32].copy_from_slice(&vk.to_bytes());
        idx += 32;
        payload_buf[idx..idx + 64].copy_from_slice(&*sig_bytes);
        idx += 64;
    } else {
        payload_buf[idx] = 0x00;
        idx += 1;
    }
    payload_buf[idx..idx + 8].copy_from_slice(&(pt_len as u64).to_be_bytes());

    // 使用 HKDF 从共享密钥派生与临时公钥、接收者公钥共同绑定的页隔离锁页对称加密密钥
    let sym_key_array = derive_pubenc_v2_symmetric_key_locked(
        &shared_secret_bytes,
        &ephemeral_public_bytes,
        &pub_bytes_array,
    )?;
    drop(shared_secret_bytes);

    // 生成随机 nonce
    let mut nonce = [0u8; XNONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

    // 外层 AAD 仅绑定版本与临时公钥，绝不暴露签名存在性、签名者公钥或文件名 (M-3)
    let aad_str = format!("v=2|ephemeral_pub={}", hex::encode(ephemeral_public_bytes));
    let aad_bytes = aad_str.as_bytes();

    // 使用 XChaCha20-Poly1305 原地加密内层载荷并追加 16B 标签（零额外大缓冲分配）
    encrypt_in_place_with_aad(&sym_key_array, &nonce, aad_bytes, &mut payload_buf)?;
    drop(sym_key_array);

    // 直接分段写入 SCFv2 头部与原地密文体，避免额外分配整份密文大小的打包缓冲
    let header =
        encode_pubenc_v2_header(&ephemeral_public_bytes, &nonce, aad_bytes, payload_buf.len())?;
    write_file_slices_strict_with_options(&out_path, &[&header, &payload_buf], force)?;

    Ok(out_path)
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
    let pub_bytes_array = preflight_validate_recipient_pubkey(public_key_path, keystore_dir)?;
    encrypt_file_with_pubkey_bytes(
        input,
        &pub_bytes_array,
        &[public_key_path],
        output,
        signing_key,
        force,
    )
}

/// 两阶段纯口令对称加密事务句柄（SGPGv2）：
/// - 阶段 1 (`prepare`) 在提示口令前打开单句柄普通文件、校验 512 MiB 上限、锁定输出路径并预检冲突/自覆盖；
/// - 阶段 2 (`execute`) 消费句柄，在校验口令长度并派生锁页密钥后原地加密并落盘。
pub struct PreparedSymmetricEncrypt {
    input_path: PathBuf,
    input_file: File,
    file_len: u64,
    out_path: PathBuf,
    force: bool,
}

impl PreparedSymmetricEncrypt {
    pub fn prepare(input: &Path, output: Option<&Path>, force: bool) -> Result<Self, CryptError> {
        let (input_file, file_len) = open_regular_file_nonblocking(input, "Input file not found")?;
        if file_len > MAX_IN_MEMORY_FILE_BYTES {
            return Err(CryptError::Format(format!(
                "Input file '{}' ({} bytes) exceeds in-memory encryption limit ({} bytes)",
                sanitize_for_terminal(&input.display().to_string()),
                file_len,
                MAX_IN_MEMORY_FILE_BYTES
            )));
        }

        let out_path = match output {
            Some(p) => p.to_path_buf(),
            None => default_symmetric_output_path(input),
        };
        preflight_check_output_path(Some(input), &out_path, force)?;

        Ok(Self { input_path: input.to_path_buf(), input_file, file_len, out_path, force })
    }

    pub fn output_path(&self) -> &Path {
        &self.out_path
    }

    pub fn execute(self, password: &str) -> Result<PathBuf, CryptError> {
        validate_password_length(password)?;

        let mem_kib = DEFAULT_ARGON_M_COST_KIB;
        let t_cost = DEFAULT_ARGON_T_COST;
        let p_cost = DEFAULT_ARGON_P_COST;

        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        let mut nonce = [0u8; XNONCE_LEN];
        OsRng.fill_bytes(&mut nonce);

        // 先完成 Argon2id 派生并释放 64 MiB 工作内存，再分配单份明文/密文缓冲避免二者叠加峰值 RSS
        let sym_key = derive_key_locked(password, &salt, mem_kib, t_cost, p_cost)?;

        let (mut payload_buf, pt_len) =
            read_and_pad_into_single_buffer(self.input_file, self.file_len, &self.input_path, 9)?;
        payload_buf[0] = SGPG_V2_INNER_VERSION;
        payload_buf[1..9].copy_from_slice(&(pt_len as u64).to_be_bytes());

        // AAD 仅绑定 `type=file|v=2` 实现与私钥备份 (`type=ed25519` / `type=x25519`) 的严格域分离，不泄漏文件名 (M-3)
        let aad_bytes = b"type=file|v=2";
        encrypt_in_place_with_aad(&sym_key, &nonce, aad_bytes, &mut payload_buf)?;
        drop(sym_key);

        let header = encode_encrypted_blob_header(
            MAGIC_V2,
            mem_kib,
            t_cost,
            p_cost,
            &salt,
            &nonce,
            aad_bytes,
            payload_buf.len(),
        )?;
        write_file_slices_strict_with_options(
            &self.out_path,
            &[&header, &payload_buf],
            self.force,
        )?;

        Ok(self.out_path)
    }
}

/// 使用口令直接对称加密文件（Argon2id + XChaCha20-Poly1305，SGPGv2 容器，带随机长度混淆填充，AAD 绑定 `type=file|v=2`）
pub fn encrypt_file_symmetric(
    input: &Path,
    password: &str,
    output: Option<&Path>,
    force: bool,
) -> Result<PathBuf, CryptError> {
    let prepared = PreparedSymmetricEncrypt::prepare(input, output, force)?;
    prepared.execute(password)
}

/// 两阶段纯口令对称解密事务句柄（SGPGv2）：
/// - 阶段 1 (`prepare`) 在提示口令前单句柄打开密文、流式校验头部/Argon2 成本边界/封闭 AAD 及输出路径；
/// - 阶段 2 (`execute`) 消费已打开句柄（消除二次 open TOCTOU），完成锁页派生、原地解密与解填充后落盘。
pub struct PreparedSymmetricDecrypt {
    input_file: File,
    header: SgpgHeader,
    out_path: PathBuf,
    force: bool,
}

impl PreparedSymmetricDecrypt {
    pub fn prepare(input: &Path, output: Option<&Path>, force: bool) -> Result<Self, CryptError> {
        let (mut f, file_len) = open_regular_file_nonblocking(input, "Encrypted file not found")?;
        if file_len > MAX_IN_MEMORY_CONTAINER_BYTES {
            return Err(CryptError::Format(format!(
                "Encrypted file '{}' ({} bytes) exceeds in-memory decryption limit ({} bytes)",
                sanitize_for_terminal(&input.display().to_string()),
                file_len,
                MAX_IN_MEMORY_CONTAINER_BYTES
            )));
        }

        let out_path = match output {
            Some(p) => p.to_path_buf(),
            None => default_decrypt_output_path(input, "enc"),
        };
        preflight_check_output_path(Some(input), &out_path, force)?;

        let mut magic_buf = [0u8; 6];
        match f.read_exact(&mut magic_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                return Err(CryptError::Format("blob too small".into()));
            }
            Err(e) => return Err(CryptError::Io(e)),
        }
        let version = if &magic_buf == MAGIC {
            1u8
        } else if &magic_buf == MAGIC_V2 {
            2u8
        } else {
            return Err(CryptError::Format("bad magic".into()));
        };

        let hdr = read_sgpg_header_after_magic(&mut f, file_len, version)?;
        let aad_map = parse_aad_map(&hdr.aad)
            .map_err(|e| CryptError::Format(format!("Invalid SGPGv{} AAD: {}", hdr.version, e)))?;

        match aad_map.get("type").map(String::as_str) {
            Some("file") => {}
            Some(other) => {
                return Err(CryptError::Key(format!(
                    "Refusing to decrypt key backup (type='{}') as a regular file — use 'decrypt-private-key' instead",
                    sanitize_for_terminal(other)
                )));
            }
            None => {
                return Err(CryptError::Format(format!(
                    "Missing 'type=file' in SGPGv{} AAD",
                    hdr.version
                )));
            }
        }

        if hdr.version != 2 {
            return Err(CryptError::Format(
                "Legacy unpadded SGPGv1 symmetric file (.enc) format has been retired; re-encrypt with SGPGv2"
                    .into(),
            ));
        }
        if aad_map.get("v").map(String::as_str) != Some("2") || aad_map.len() != 2 {
            return Err(CryptError::Format(
                "Invalid SGPGv2 AAD: expected exact closed keyset 'type=file|v=2'".into(),
            ));
        }
        validate_argon2_params(hdr.mem_kib, hdr.t_cost, hdr.p_cost).map_err(CryptError::Key)?;

        Ok(Self { input_file: f, header: hdr, out_path, force })
    }

    pub fn output_path(&self) -> &Path {
        &self.out_path
    }

    pub fn execute(mut self, password: &str) -> Result<PathBuf, CryptError> {
        // 先完成 Argon2id 派生并释放工作块，再按精确长度读入单份密文体原地解密，避免工作块叠加与 EOF 探测扩容
        let sym_key = derive_key_locked(
            password,
            &self.header.salt,
            self.header.mem_kib,
            self.header.t_cost,
            self.header.p_cost,
        )?;

        let mut ct_buf =
            read_exact_ciphertext_and_check_eof(&mut self.input_file, self.header.ciphertext_len)?;

        decrypt_in_place_with_aad(&sym_key, &self.header.nonce, &self.header.aad, &mut ct_buf)?;
        drop(sym_key);

        let pt_slice = unpad_sgpg_v2_plaintext(&ct_buf)?;
        write_file_strict_with_options(&self.out_path, pt_slice, self.force)?;
        drop(ct_buf);

        Ok(self.out_path)
    }
}

/// 解密使用 `encrypt_file_symmetric` 加密的 `SGPGv2` 对称文件（强制校验封闭 AAD `type=file|v=2`；拒绝私钥备份与已下线的无填充 `SGPGv1 type=file`）
pub fn decrypt_file_symmetric(
    input: &Path,
    password: &str,
    output: Option<&Path>,
    force: bool,
) -> Result<PathBuf, CryptError> {
    PreparedSymmetricDecrypt::prepare(input, output, force)?.execute(password)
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

        // Ensure SGPGv2 magic + padded size hiding + no filename leaked in the blob
        let raw_blob = std::fs::read(&enc_path).unwrap();
        assert!(raw_blob.starts_with(crate::constants::MAGIC_V2));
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

        // Retired format: legacy unpadded SGPGv1 (type=file) MUST be rejected by both inspect_file and decrypt_file_symmetric
        let legacy_salt = [0x44u8; SALT_LEN];
        let legacy_nonce = [0x55u8; XNONCE_LEN];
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
        let err_insp_leg = crate::workflow::inspect_file(&legacy_enc).unwrap_err();
        assert!(
            err_insp_leg.to_string().contains("retired"),
            "inspect_file must reject retired SGPGv1 type=file, got: {}",
            err_insp_leg
        );
        let err_dec_leg =
            decrypt_file_symmetric(&legacy_enc, pw, Some(&legacy_dec), false).unwrap_err();
        assert!(
            err_dec_leg.to_string().contains("retired"),
            "decrypt_file_symmetric must reject retired SGPGv1 type=file, got: {}",
            err_dec_leg
        );
        assert!(!legacy_dec.exists());

        // Domain separation: an SGPGv1 key backup (type=ed25519) MUST be rejected by decrypt_file_symmetric
        let ks_dir = dir.join("keystore");
        let keys = crate::keystore::generate_and_store_keys_in_dir(&ks_dir, Some(pw)).unwrap();
        let err = decrypt_file_symmetric(&keys.enc_path, pw, Some(&dir.join("leak.bin")), false)
            .unwrap_err();
        assert!(err.to_string().contains("Refusing to decrypt key backup"));

        // Public-key encryption writes SCFv2 with flags=0x00 and no plaintext sig_vk / size leak
        let out_pub =
            encrypt_file_with_key(&input, &keys.x25519_pub_path, None, None, false).unwrap();
        let raw_pub = std::fs::read(&out_pub).unwrap();
        assert!(raw_pub.starts_with(crate::constants::PUBENC_V2_MAGIC));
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
    fn read_and_pad_handles_concurrent_file_growth_via_grow_zeroizing_vec() {
        let dir = std::env::temp_dir().join(format!("yacrypt_grow_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Write 80 KiB payload (> 64 KiB read chunk & > initial 1 KiB padding floor)
        // but simulate a concurrent file that reported file_len=16 bytes at open time.
        let path = dir.join("growing.bin");
        let payload: Vec<u8> = (0..(80 * 1024)).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &payload).unwrap();
        let f = File::open(&path).unwrap();

        let header_len = 9usize;
        let (buf, actual_len) = read_and_pad_into_single_buffer(f, 16, &path, header_len).unwrap();
        assert_eq!(actual_len, payload.len());
        assert_eq!(&buf[header_len..header_len + actual_len], payload.as_slice());
        assert!(buf.len() >= header_len + actual_len);
        assert!(
            buf.capacity() >= buf.len() + 16,
            "must preserve >= 16 bytes spare capacity for in-place Poly1305 tag"
        );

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
}
