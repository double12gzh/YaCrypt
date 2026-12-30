/// 工具函数模块
use crate::constants::{MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH};
use crate::error::CryptError;
use chacha20poly1305::aead::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs, io,
    io::{Read, Write},
    path::{Path, PathBuf},
};

/// 禁止当前进程在崩溃或收到异常信号时生成核心转储（Core Dump），防止残留内存中的敏感密钥落盘。
/// - Unix 通用：`setrlimit(RLIMIT_CORE, 0)` 将软硬上限同时降为 0；
/// - Linux 额外加固：`prctl(PR_SET_DUMPABLE, 0)` 阻断 ptrace 附加与核心转储。
pub fn disable_core_dumps() -> io::Result<()> {
    #[cfg(unix)]
    {
        let zero_lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: `zero_lim` points to a valid `libc::rlimit` initialized to 0.
        let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero_lim) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `PR_SET_DUMPABLE` takes integer argument 0 with remaining args 0.
            let pr_rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
            if pr_rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

/// 尝试锁定当前进程内存页，防止敏感数据被交换到磁盘（零终端 I/O，错误交由前端按 CLI/TUI 模式决定是否展示）。
/// 注意：仅使用 MCL_CURRENT 而不使用 MCL_FUTURE，避免在 Linux 默认 RLIMIT_MEMLOCK (8~64 MiB)
/// 下导致后续 Argon2id 64 MiB 工作内存分配触发 ENOMEM / SIGABRT (H-2)。
pub fn try_mlockall() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `mlockall(MCL_CURRENT)` locks currently mapped pages of the calling process.
        let rc = unsafe { libc::mlockall(libc::MCL_CURRENT) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// 默认以严格权限安全创建并写入文件（0o600，拒绝覆盖已有文件与符号链接）
pub fn write_file_strict(path: &Path, data: &[u8]) -> io::Result<()> {
    write_file_strict_with_options(path, data, false)
}

/// 以严格权限写入文件（0o600）：
/// - 始终拒绝符号链接（前置检查 + O_NOFOLLOW）与非普通文件（目录、FIFO、设备等）
/// - `force = false` 时使用 `create_new(true)` 防止静默覆盖既有文件
/// - `force = true` 时允许覆盖普通文件：先对 fd 执行 `fchmod(0o600)` 收紧权限，再截断写入
pub fn write_file_strict_with_options(path: &Path, data: &[u8], force: bool) -> io::Result<()> {
    write_file_slices_strict_with_options(path, &[data], force)
}

/// 以严格权限分段顺序写入文件（0o600），避免在打包容器头与大密文体时额外拷贝整块密文内存。
/// 对新建文件（`force = false` 及 `force = true` 且目标尚不存在的场景）绑定 RAII 清理守卫，
/// 若权限设置、写入或 `sync_all` 中途失败（如 `ENOSPC`），自动删除半截文件。
pub fn write_file_slices_strict_with_options(
    path: &Path,
    slices: &[&[u8]],
    force: bool,
) -> io::Result<()> {
    write_file_slices_with_writer(path, force, |f| {
        for chunk in slices {
            f.write_all(chunk)?;
        }
        f.sync_all()
    })
}

fn write_file_slices_atomic_replace<E, W>(path: &Path, write_fn: W) -> Result<(), E>
where
    W: FnOnce(&mut fs::File) -> Result<(), E>,
    E: From<io::Error>,
{
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    struct TempCleanupGuard<'a> {
        tmp_path: &'a Path,
        armed: bool,
    }
    impl Drop for TempCleanupGuard<'_> {
        fn drop(&mut self) {
            if self.armed {
                let _ = fs::remove_file(self.tmp_path);
            }
        }
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    let tmp_path = parent.join(format!(".yacrypt_tmp_{}", hex::encode(rnd)));

    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&tmp_path)?;
    let mut guard = TempCleanupGuard { tmp_path: &tmp_path, armed: true };

    f.set_permissions(fs::Permissions::from_mode(0o600))?;
    write_fn(&mut f)?;
    drop(f);

    if let Ok(meta) = fs::symlink_metadata(path) {
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Refusing to write to symlink: {}", path.display()),
            )
            .into());
        }
        if !ft.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Refusing to write to non-regular file: {}", path.display()),
            )
            .into());
        }
        if meta.nlink() > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Refusing to overwrite file with multiple hard links (nlink={}): {}",
                    meta.nlink(),
                    path.display()
                ),
            )
            .into());
        }
    }

    fs::rename(&tmp_path, path)?;
    guard.armed = false;
    if let Ok(dir_fd) = fs::File::open(parent) {
        let _ = dir_fd.sync_all();
    }
    Ok(())
}

/// 以严格权限（`0o600`、`O_NOFOLLOW`、`O_NONBLOCK`、`nlink <= 1`、宽松模式旧文件新 inode 原子替换及新建失败 RAII 自动清理）
/// 供流式加密器直接写入目标文件。
pub(crate) fn write_file_strict_stream<E, W>(path: &Path, force: bool, write_fn: W) -> Result<(), E>
where
    W: FnOnce(&mut fs::File) -> Result<(), E>,
    E: From<io::Error>,
{
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    struct NewFileCleanupGuard<'a> {
        path: &'a Path,
        armed: bool,
    }
    impl Drop for NewFileCleanupGuard<'_> {
        fn drop(&mut self) {
            if self.armed {
                let _ = fs::remove_file(self.path);
            }
        }
    }

    if let Ok(meta) = fs::symlink_metadata(path) {
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Refusing to write to symlink: {}", path.display()),
            )
            .into());
        }
        if !ft.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Refusing to write to non-regular file: {}", path.display()),
            )
            .into());
        }
        if force && meta.nlink() > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Refusing to overwrite file with multiple hard links (nlink={}): {}",
                    meta.nlink(),
                    path.display()
                ),
            )
            .into());
        }
    }

    let mut create_opts = fs::OpenOptions::new();
    create_opts
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);

    let (mut guard, mut f, overwriting_existing) = match create_opts.open(path) {
        Ok(file) => (NewFileCleanupGuard { path, armed: true }, file, false),
        Err(e) if force && e.kind() == io::ErrorKind::AlreadyExists => {
            let mut open_opts = fs::OpenOptions::new();
            open_opts.write(true).mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            let file = open_opts.open(path)?;
            (NewFileCleanupGuard { path, armed: false }, file, true)
        }
        Err(e) => return Err(e.into()),
    };

    let fd_meta = f.metadata()?;
    if !fd_meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Refusing to write to non-regular file: {}", path.display()),
        )
        .into());
    }
    if overwriting_existing && fd_meta.nlink() > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Refusing to overwrite file with multiple hard links (nlink={}): {}",
                fd_meta.nlink(),
                path.display()
            ),
        )
        .into());
    }
    if overwriting_existing {
        // 覆盖既有普通文件时统一通过同目录 0600 临时文件原子替换：
        // 既避免宽松旧权限 FD 窥探新密文，又保证流式加密中途取消或 I/O 失败时保留既有目标文件完好无损。
        drop(f);
        return write_file_slices_atomic_replace(path, write_fn);
    }
    f.set_permissions(fs::Permissions::from_mode(0o600))?;
    write_fn(&mut f)?;
    guard.armed = false;
    Ok(())
}

fn write_file_slices_with_writer<W>(path: &Path, force: bool, write_fn: W) -> io::Result<()>
where
    W: FnOnce(&mut fs::File) -> io::Result<()>,
{
    write_file_strict_stream(path, force, write_fn)
}

/// 同目录隐藏 `0600` 流式暂存文件与 RAII 清理守卫（用于 >128 MiB 大文件解密的 Verify-Before-Visible 原子发布）
pub(crate) struct StagedTempFile {
    parent: PathBuf,
    tmp_path: PathBuf,
    armed: bool,
}

impl Drop for StagedTempFile {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.tmp_path);
        }
    }
}

impl StagedTempFile {
    /// 在 `target_path` 同目录下独占创建 `0o600` 隐藏暂存文件，并返回 `(守卫, 打开的写句柄)`
    pub(crate) fn create(target_path: &Path, prefix: &str) -> io::Result<(Self, fs::File)> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let parent = match target_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let tmp_path = parent.join(format!(".{}_{}", prefix, hex::encode(rnd)));

        let f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&tmp_path)?;
        let staged = Self { parent, tmp_path, armed: true };
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok((staged, f))
    }

    /// 仅在全部密文认证、CTX 承诺与签名校验通过后，将已 `sync_all` 并关闭的暂存文件原子发布到 `target_path`
    pub(crate) fn publish(mut self, target_path: &Path, force: bool) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;

        if let Ok(meta) = fs::symlink_metadata(target_path) {
            let ft = meta.file_type();
            if ft.is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Refusing to write to symlink: {}", target_path.display()),
                ));
            }
            if !ft.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Refusing to write to non-regular file: {}", target_path.display()),
                ));
            }
            if !force {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("Output file already exists: {}", target_path.display()),
                ));
            }
            if meta.nlink() > 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Refusing to overwrite file with multiple hard links (nlink={}): {}",
                        meta.nlink(),
                        target_path.display()
                    ),
                ));
            }
        }

        if force {
            fs::rename(&self.tmp_path, target_path)?;
            self.armed = false;
        } else {
            match fs::hard_link(&self.tmp_path, target_path) {
                Ok(()) => {
                    let _ = fs::remove_file(&self.tmp_path);
                    self.armed = false;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("Output file already exists: {}", target_path.display()),
                    ));
                }
                Err(e) if is_hardlink_unsupported_error(&e, target_path) => {
                    let src_path = &self.tmp_path;
                    write_file_strict_stream::<io::Error, _>(target_path, false, |dst| {
                        let mut src = fs::File::open(src_path)?;
                        io::copy(&mut src, dst)?;
                        dst.sync_all()
                    })?;
                    let _ = fs::remove_file(&self.tmp_path);
                    self.armed = false;
                }
                Err(e) => return Err(e),
            }
        }

        if let Ok(dir_fd) = fs::File::open(&self.parent) {
            let _ = dir_fd.sync_all();
        }
        Ok(())
    }
}

/// 同目录 `0o600` 临时文件 + `sync_all` + `rename` 原子替换（默认允许替换既有普通文件，绝不跟随或覆盖符号链接）
pub fn write_file_atomic_strict(path: &Path, data: &[u8]) -> io::Result<()> {
    write_file_atomic_strict_with_options(path, data, true)
}

/// 同目录 `0o600` 临时文件 + `sync_all` + `rename` 原子写入/替换：
/// - 始终拒绝符号链接与非普通文件（目录、FIFO、设备等）
/// - 在目标同目录以 `create_new` + `O_NOFOLLOW` 创建 `0o600` 随机临时文件，写满并 `sync_all` 后原子 `rename`，最后同步父目录项
/// - 任何错误路径均通过 RAII 守卫自动清理临时文件，保证既有目标文件不会出现半截损坏状态
pub fn write_file_atomic_strict_with_options(
    path: &Path,
    data: &[u8],
    force: bool,
) -> io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    struct TempCleanupGuard<'a> {
        tmp_path: &'a Path,
        armed: bool,
    }
    impl Drop for TempCleanupGuard<'_> {
        fn drop(&mut self) {
            if self.armed {
                let _ = fs::remove_file(self.tmp_path);
            }
        }
    }

    let check_existing_target = |p: &Path| -> io::Result<()> {
        if let Ok(meta) = fs::symlink_metadata(p) {
            let ft = meta.file_type();
            if ft.is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Refusing to write to symlink: {}", p.display()),
                ));
            }
            if !ft.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Refusing to write to non-regular file: {}", p.display()),
                ));
            }
            if !force {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("Output file already exists: {}", p.display()),
                ));
            }
        }
        Ok(())
    };

    check_existing_target(path)?;

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    let tmp_path = parent.join(format!(".yacrypt_tmp_{}", hex::encode(rnd)));

    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&tmp_path)?;
    let mut guard = TempCleanupGuard { tmp_path: &tmp_path, armed: true };

    f.set_permissions(fs::Permissions::from_mode(0o600))?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);

    if force {
        check_existing_target(path)?;
        fs::rename(&tmp_path, path)?;
        guard.armed = false;
    } else {
        // POSIX link(2) 提供内核级原子非覆盖发布语义，彻底消除检查后 rename 的并发覆写 TOCTOU 窗口；
        // 若目标位于不支持硬链接的文件系统（如 exFAT/FAT32/部分 FUSE 或 SMB，返回 EOPNOTSUPP/ENOTSUP/ENOSYS，
        // 或在目标尚不存在时返回 EPERM），则回退至 O_CREAT|O_EXCL|O_NOFOLLOW 安全独占创建并清理临时文件。
        match fs::hard_link(&tmp_path, path) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp_path);
                guard.armed = false;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("Output file already exists: {}", path.display()),
                ));
            }
            Err(e) if is_hardlink_unsupported_error(&e, path) => {
                write_file_slices_strict_with_options(path, &[data], false)?;
                let _ = fs::remove_file(&tmp_path);
                guard.armed = false;
            }
            Err(e) => return Err(e),
        }
    }

    if let Ok(dir_fd) = fs::File::open(parent) {
        let _ = dir_fd.sync_all();
    }
    Ok(())
}

fn is_hardlink_unsupported_error(err: &io::Error, target: &Path) -> bool {
    if err.kind() == io::ErrorKind::Unsupported {
        return true;
    }
    match err.raw_os_error() {
        Some(code) if code == libc::EOPNOTSUPP || code == libc::ENOTSUP || code == libc::ENOSYS => {
            true
        }
        // Linux/macOS 的 FAT32 / exFAT / 部分 SMB 挂载对 link(2) 返回 EPERM；仅当目标确不存在时回退
        Some(code) if code == libc::EPERM => {
            fs::symlink_metadata(target).is_err_and(|m| m.kind() == io::ErrorKind::NotFound)
        }
        _ => false,
    }
}

fn open_regular_file_impl(
    path: &Path,
    not_found_prefix: &str,
    nofollow: bool,
) -> Result<(fs::File, u64), CryptError> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut flags = libc::O_NONBLOCK;
    if nofollow {
        flags |= libc::O_NOFOLLOW;
    }
    let f = match fs::OpenOptions::new().read(true).custom_flags(flags).open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(CryptError::NotFound(format!("{}: {}", not_found_prefix, path.display())));
        }
        Err(e) if nofollow && e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Refusing to read symlink: {}", path.display()),
            )
            .into());
        }
        Err(e) => return Err(CryptError::Io(e)),
    };
    let meta = f.metadata()?;
    if meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Refusing to read non-regular file (directory): {} — YaCrypt only operates on single files; archive directories first (e.g. `tar -cf archive.tar <dir>` or `tar -czf archive.tar.gz <dir>`)",
                path.display()
            ),
        )
        .into());
    }
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Refusing to read non-regular file: {}", path.display()),
        )
        .into());
    }
    Ok((f, meta.len()))
}

/// 以非阻塞方式打开待读取的普通文件（允许指向普通文件的符号链接，立即拒绝目录、FIFO 命名管道、设备节点与套接字）
pub fn open_regular_file_nonblocking(
    path: &Path,
    not_found_prefix: &str,
) -> Result<(fs::File, u64), CryptError> {
    open_regular_file_impl(path, not_found_prefix, false)
}

/// 以非阻塞且 `O_NOFOLLOW` 方式打开待读取的普通文件（严格拒绝符号链接、目录、FIFO 命名管道、设备节点与套接字）
pub fn open_regular_file_nonblocking_nofollow(
    path: &Path,
    not_found_prefix: &str,
) -> Result<(fs::File, u64), CryptError> {
    open_regular_file_impl(path, not_found_prefix, true)
}

fn read_regular_bytes_bounded_impl(
    path: &Path,
    max_bytes: u64,
    not_found_prefix: &str,
    nofollow: bool,
) -> Result<Vec<u8>, CryptError> {
    let (f, len) = open_regular_file_impl(path, not_found_prefix, nofollow)?;
    if len > max_bytes {
        return Err(CryptError::Format(format!(
            "File '{}' ({} bytes) exceeds maximum allowed size ({} bytes)",
            sanitize_for_terminal(&path.display().to_string()),
            len,
            max_bytes
        )));
    }
    let mut buf = Vec::with_capacity((len as usize).saturating_add(1));
    f.take(max_bytes.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(CryptError::Format(format!(
            "File '{}' exceeds maximum allowed size ({} bytes)",
            sanitize_for_terminal(&path.display().to_string()),
            max_bytes
        )));
    }
    Ok(buf)
}

/// 以非阻塞方式读取普通文件字节，并强制限制最大字节数（拒绝目录、FIFO、设备节点及超大畸形文件触发内存耗尽）
pub fn read_regular_bytes_bounded(
    path: &Path,
    max_bytes: u64,
    not_found_prefix: &str,
) -> Result<Vec<u8>, CryptError> {
    read_regular_bytes_bounded_impl(path, max_bytes, not_found_prefix, false)
}

/// 以非阻塞方式读取普通 UTF-8 文本文件，并强制限制最大字节数
pub fn read_regular_string_bounded(
    path: &Path,
    max_bytes: u64,
    not_found_prefix: &str,
) -> Result<String, CryptError> {
    let bytes = read_regular_bytes_bounded(path, max_bytes, not_found_prefix)?;
    String::from_utf8(bytes).map_err(|_| {
        CryptError::Format(format!(
            "File '{}' is not valid UTF-8 text",
            sanitize_for_terminal(&path.display().to_string())
        ))
    })
}

/// 以非阻塞且 `O_NOFOLLOW` 方式读取普通 UTF-8 文本文件（严格拒绝符号链接与超限文件，用于 keystore 内部索引文件）
pub fn read_regular_string_bounded_nofollow(
    path: &Path,
    max_bytes: u64,
    not_found_prefix: &str,
) -> Result<String, CryptError> {
    let bytes = read_regular_bytes_bounded_impl(path, max_bytes, not_found_prefix, true)?;
    String::from_utf8(bytes).map_err(|_| {
        CryptError::Format(format!(
            "File '{}' is not valid UTF-8 text",
            sanitize_for_terminal(&path.display().to_string())
        ))
    })
}

/// 前置校验输入路径必须为可读普通文件（在提示口令与 Argon2id 派生前拦截不存在路径、目录及 FIFO/设备文件）
pub fn preflight_check_input_file(path: &Path, not_found_prefix: &str) -> Result<(), CryptError> {
    open_regular_file_nonblocking(path, not_found_prefix).map(|_| ())
}

/// 前置校验输入普通文件且体积不超过单次内存处理上限（防止超大文件在输入口令和 Argon2id 派生后才触发内存上限报错或 OOM）
pub fn preflight_check_input_file_bounded(
    path: &Path,
    max_bytes: u64,
    not_found_prefix: &str,
) -> Result<u64, CryptError> {
    let (_, len) = open_regular_file_nonblocking(path, not_found_prefix)?;
    if len > max_bytes {
        return Err(CryptError::Format(format!(
            "File '{}' ({} bytes) exceeds in-memory processing limit ({} bytes)",
            sanitize_for_terminal(&path.display().to_string()),
            len,
            max_bytes
        )));
    }
    Ok(len)
}

/// 前置输出冲突与同文件自覆盖预检（在提示口令与 Argon2id 派生之前执行）：
/// - 校验目标父目录必须存在且为目录
/// - 拒绝符号链接与非普通文件（目录、FIFO、设备等）
/// - 无条件比对 `input` 与 `output` 的 Unix `(dev, ino)`，即使 `force = true` 也严禁同文件/硬链接自覆盖
/// - 当 `!force && output` 已存在时提前返回 `AlreadyExists`
pub fn preflight_check_output_path(
    input: Option<&Path>,
    output: &Path,
    force: bool,
) -> Result<(), CryptError> {
    match input {
        Some(p) => preflight_check_output_path_against(&[p], output, force),
        None => preflight_check_output_path_against(&[], output, force),
    }
}

/// 前置输出冲突与多源文件自覆盖预检：比对全部受保护的只读输入/密钥路径与 `output` 的 Unix `(dev, ino)`
pub fn preflight_check_output_path_against(
    protected_inputs: &[&Path],
    output: &Path,
    force: bool,
) -> Result<(), CryptError> {
    use std::os::unix::fs::MetadataExt;

    if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
        match fs::metadata(parent) {
            Ok(parent_meta) if parent_meta.is_dir() => {}
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Output parent path is not a directory: {}", parent.display()),
                )
                .into());
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("Output directory does not exist: {}", parent.display()),
                )
                .into());
            }
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!("Cannot access output parent directory '{}': {}", parent.display(), e),
                )
                .into());
            }
        }
    }

    if let Ok(out_meta) = fs::symlink_metadata(output) {
        let ft = out_meta.file_type();
        if ft.is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Refusing to write to symlink: {}", output.display()),
            )
            .into());
        }
        if !ft.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Refusing to write to non-regular file: {}", output.display()),
            )
            .into());
        }
        for in_path in protected_inputs {
            if let Ok(in_meta) = fs::metadata(in_path) {
                if in_meta.dev() == out_meta.dev() && in_meta.ino() == out_meta.ino() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "Refusing to overwrite input file with output (same file inode): {}",
                            output.display()
                        ),
                    )
                    .into());
                }
            }
        }
        if !force {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "Output file already exists: {} (use --force to overwrite)",
                    output.display()
                ),
            )
            .into());
        }
        if out_meta.nlink() > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Refusing to overwrite file with multiple hard links (nlink={}): {}",
                    out_meta.nlink(),
                    output.display()
                ),
            )
            .into());
        }
    }
    Ok(())
}

// SECURITY INVARIANT (YC-010): Default ciphertext filenames MUST stay random/anonymous; never derive from input filename.
/// 生成脱敏随机输出路径（`<16位小写hex>.<ext>`），放置在原文件同目录下，避免通过默认密文名泄露原文件名或扩展名
fn random_anonymous_output_path(input: &Path, ext: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    let fname = format!("{}.{}", hex::encode(rnd), ext);
    if input.file_name().is_some() {
        input.with_file_name(fname)
    } else {
        PathBuf::from(fname)
    }
}

/// 默认公钥加密输出路径：在输入文件同目录生成随机匿名 `<16hex>.pubenc`，不泄露原文件名
pub fn default_pubenc_output_path(input: &Path) -> PathBuf {
    random_anonymous_output_path(input, "pubenc")
}

/// 默认对称加密输出路径：在输入文件同目录生成随机匿名 `<16hex>.enc`，不泄露原文件名
pub fn default_symmetric_output_path(input: &Path) -> PathBuf {
    random_anonymous_output_path(input, "enc")
}

/// 默认解密输出路径：若匹配预期扩展名（`pubenc` 或 `enc`）且剥离后仍为合法文件名则原样还原 `OsStr`，否则追加 `.decrypted`
pub fn default_decrypt_output_path(input: &Path, expected_ext: &str) -> PathBuf {
    if input.extension() == Some(OsStr::new(expected_ext)) {
        if let Some(stem) = input.file_stem() {
            if !stem.is_empty() && stem != OsStr::new(".") && stem != OsStr::new("..") {
                return input.with_file_name(stem);
            }
        }
    }
    let mut os: OsString = input.as_os_str().to_os_string();
    os.push(".decrypted");
    PathBuf::from(os)
}

/// 伴生 `.decrypt.txt` 说明文件路径：直接在输出密文路径后追加 `.decrypt.txt`（避免无扩展名时产生 `..decrypt.txt`）
pub fn companion_instructions_path(encrypted_path: &Path) -> PathBuf {
    let mut os: OsString = encrypted_path.as_os_str().to_os_string();
    os.push(".decrypt.txt");
    PathBuf::from(os)
}

/// 默认私钥导出 `.der` 路径：放置于输入密钥备份同目录（通常为 `0700` keystore 目录，避免裸私钥默认落入当前工作目录），剥离 `.asc.enc` 或 `.enc` 后追加 `.der`
pub fn default_der_output_path(enc_path: &Path) -> PathBuf {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    if let Some(fname) = enc_path.file_name() {
        let bytes = fname.as_bytes();
        let stripped = bytes
            .strip_suffix(b".asc.enc")
            .or_else(|| bytes.strip_suffix(b".enc"))
            .unwrap_or(bytes);
        if !stripped.is_empty() && stripped != b"." && stripped != b".." {
            let mut out = stripped.to_vec();
            out.extend_from_slice(b".der");
            return enc_path.with_file_name(OsString::from_vec(out));
        }
        return enc_path.with_file_name("private_out.der");
    }
    PathBuf::from("private_out.der")
}

/// 计算公钥指纹（使用完整 SHA256，提高安全性）
pub fn compute_fingerprint(pubkey_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(pubkey_bytes);
    let digest = hasher.finalize();

    hex::encode(digest.as_slice()).to_uppercase()
}

/// 判断是否为 Unicode BiDi 双向欺骗控制字符
pub fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// 判断是否为零宽或不可见格式控制字符（可造成视觉重名别名欺骗或隐蔽注入）
pub fn is_zero_width_or_invisible(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2028}'..='\u{2029}'
            | '\u{2060}'..='\u{2064}'
            | '\u{206A}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

/// 判断字符是否属于终端不可信控制、BiDi 欺骗或零宽不可见字符
pub fn is_terminal_unsafe_char(ch: char) -> bool {
    ch.is_control() || is_bidi_control(ch) || is_zero_width_or_invisible(ch)
}

/// 转义外部不可信文本中的控制字符（含 ANSI / OSC 终端转义序列、换行与 C1 控制符）、
/// Unicode BiDi 双向欺骗控制符及零宽不可见字符，防止污染终端、伪造日志或视觉欺骗
pub fn sanitize_for_terminal(s: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_control() {
            let _ = write!(out, "\\x{:02x}", ch as u32);
        } else if is_bidi_control(ch) || is_zero_width_or_invisible(ch) {
            let _ = write!(out, "\\u{{{:04x}}}", ch as u32);
        } else {
            out.push(ch);
        }
    }
    out
}

/// 解析形如 `k1=v1|k2=v2` 的 AAD 键值映射（严格拒绝任何控制字符、BiDi/零宽欺骗符与重复键）
pub fn parse_aad_map(aad: &[u8]) -> Result<BTreeMap<String, String>, String> {
    let s = std::str::from_utf8(aad).map_err(|_| "AAD is not valid UTF-8".to_string())?;
    if s.chars().any(is_terminal_unsafe_char) {
        return Err("AAD contains forbidden control characters".into());
    }
    let mut map = BTreeMap::new();
    if s.is_empty() {
        return Ok(map);
    }
    for part in s.split('|') {
        let (k, v) = part
            .split_once('=')
            .ok_or_else(|| format!("malformed AAD entry: {}", sanitize_for_terminal(part)))?;
        if k.is_empty() {
            return Err("empty AAD key".into());
        }
        if map.insert(k.to_string(), v.to_string()).is_some() {
            return Err(format!("duplicate AAD key: {}", sanitize_for_terminal(k)));
        }
    }
    Ok(map)
}

/// 校验用户口令长度是否符合至少 `MIN_PASSWORD_LENGTH` 个字符且不超过 `MAX_PASSWORD_LENGTH` 字节
pub fn validate_password_length(password: &str) -> Result<(), CryptError> {
    if password.chars().count() < MIN_PASSWORD_LENGTH {
        return Err(CryptError::Key(format!(
            "Password too short; must be >= {} chars",
            MIN_PASSWORD_LENGTH
        )));
    }
    if password.len() > MAX_PASSWORD_LENGTH {
        return Err(CryptError::Key(format!(
            "Password too long; must be <= {} bytes",
            MAX_PASSWORD_LENGTH
        )));
    }
    Ok(())
}

/// 匿名密文解密落盘后的轻量魔数文件类型提示（绝不修改密文协议、绝不自动重命名输出文件）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileTypeHint {
    pub label: &'static str,
    pub suggested_ext: &'static str,
}

fn is_likely_utf8_text(head: &[u8]) -> bool {
    if head.is_empty() || head.contains(&0) {
        return false;
    }
    let valid_text = match std::str::from_utf8(head) {
        Ok(s) => s,
        Err(e) if head.len() >= 512 && e.error_len().is_none() && e.valid_up_to() > 0 => {
            // 仅在命中 512 字节读取边界时容忍末尾被截断的多字节 UTF-8 字符，避免将短无效二进制误判为 UTF-8 文本
            match std::str::from_utf8(&head[..e.valid_up_to()]) {
                Ok(s) => s,
                Err(_) => return false,
            }
        }
        Err(_) => return false,
    };
    !valid_text.is_empty()
        && valid_text.chars().all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
}

/// 基于文件前最多 512 字节识别常见文件魔数（PDF / PNG / JPEG / GIF / WebP / ZIP / GZIP / ZSTD / XZ / BZIP2 / 7Z / TAR / SQLite / ELF / UTF-8 文本）
pub fn detect_file_type_from_bytes(head: &[u8]) -> Option<FileTypeHint> {
    if head.is_empty() {
        return None;
    }
    if head.starts_with(b"%PDF-") {
        return Some(FileTypeHint { label: "PDF document", suggested_ext: "pdf" });
    }
    if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some(FileTypeHint { label: "PNG image", suggested_ext: "png" });
    }
    if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(FileTypeHint { label: "JPEG image", suggested_ext: "jpg" });
    }
    if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        return Some(FileTypeHint { label: "GIF image", suggested_ext: "gif" });
    }
    if head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        return Some(FileTypeHint { label: "WebP image", suggested_ext: "webp" });
    }
    if head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06") {
        return Some(FileTypeHint { label: "ZIP archive", suggested_ext: "zip" });
    }
    if head.starts_with(&[0x1F, 0x8B, 0x08]) {
        return Some(FileTypeHint { label: "GZIP archive", suggested_ext: "gz" });
    }
    if head.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        return Some(FileTypeHint { label: "Zstandard archive", suggested_ext: "zst" });
    }
    if head.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) {
        return Some(FileTypeHint { label: "XZ archive", suggested_ext: "xz" });
    }
    if head.starts_with(b"BZh") && head.get(3).is_some_and(|b| b.is_ascii_digit() && *b != b'0') {
        return Some(FileTypeHint { label: "BZIP2 archive", suggested_ext: "bz2" });
    }
    if head.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return Some(FileTypeHint { label: "7-Zip archive", suggested_ext: "7z" });
    }
    if head.len() >= 263 && (&head[257..263] == b"ustar\0" || &head[257..263] == b"ustar ") {
        return Some(FileTypeHint { label: "TAR archive", suggested_ext: "tar" });
    }
    if head.starts_with(b"SQLite format 3\0") {
        return Some(FileTypeHint { label: "SQLite database", suggested_ext: "sqlite" });
    }
    if head.starts_with(b"\x7FELF") {
        return Some(FileTypeHint { label: "ELF executable", suggested_ext: "elf" });
    }
    if is_likely_utf8_text(head) {
        return Some(FileTypeHint { label: "UTF-8 text", suggested_ext: "txt" });
    }
    None
}

/// 仅对已成功解密落盘且无扩展名的普通文件读取前最多 512 字节做轻量类型识别（`O_NOFOLLOW | O_NONBLOCK`，栈缓冲读完即零化）
pub fn detect_file_type_hint(path: &Path) -> Option<FileTypeHint> {
    use zeroize::Zeroize;

    if path.extension().is_some() {
        return None;
    }
    let (mut f, _) = open_regular_file_nonblocking_nofollow(path, "File not found").ok()?;
    let mut head = [0u8; 512];
    let mut read_len = 0usize;
    while read_len < head.len() {
        match f.read(&mut head[read_len..]) {
            Ok(0) => break,
            Ok(n) => read_len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                head.zeroize();
                return None;
            }
        }
    }
    let hint = detect_file_type_from_bytes(&head[..read_len]);
    head.zeroize();
    hint
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn fingerprint_deterministic() {
        let fp1 = compute_fingerprint(&[0xFFu8; 32]);
        let fp2 = compute_fingerprint(&[0xFFu8; 32]);
        assert_eq!(fp1, fp2);
        assert_eq!(fp1.len(), 64);
        assert!(fp1.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn fingerprint_different_input() {
        let fp1 = compute_fingerprint(&[0x00u8; 32]);
        let fp2 = compute_fingerprint(&[0x01u8; 32]);
        assert_ne!(fp1, fp2);
    }

    #[test]
    fn parse_aad_map_valid_and_invalid() {
        let map = parse_aad_map(b"fp=ABCD|type=x25519").unwrap();
        assert_eq!(map.get("fp").map(String::as_str), Some("ABCD"));
        assert_eq!(map.get("type").map(String::as_str), Some("x25519"));
        assert!(parse_aad_map(b"invalid_entry_without_equals").is_err());
    }

    #[test]
    fn validate_password_length_bounds() {
        assert!(validate_password_length("short").is_err());
        // 3 emojis = 12 UTF-8 bytes, 4 CJK chars = 12 UTF-8 bytes — both are < 12 chars and MUST be rejected
        assert!(validate_password_length("🔑🔑🔑").is_err());
        assert!(validate_password_length("我爱北京").is_err());
        assert!(validate_password_length("我爱北京天安门太阳升起啦").is_ok());
        assert!(validate_password_length("valid-password-12").is_ok());
        assert!(validate_password_length(&"a".repeat(MAX_PASSWORD_LENGTH + 1)).is_err());
    }

    #[test]
    fn write_file_strict_enforces_no_overwrite_and_0600_and_no_symlink() {
        let dir = std::env::temp_dir().join(format!("yacrypt_utils_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("secret.bin");

        // 1. 新建文件权限为 0600
        write_file_strict(&file_path, b"first").unwrap();
        let mode = fs::metadata(&file_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // 2. 默认拒绝覆盖既有文件
        assert!(write_file_strict(&file_path, b"second").is_err());
        assert_eq!(fs::read(&file_path).unwrap(), b"first");

        // 3. 即使原文件权限是 0644，force=true 覆盖后权限也必须收紧为 0600
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o644)).unwrap();
        write_file_strict_with_options(&file_path, b"forced", true).unwrap();
        let mode_after = fs::metadata(&file_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_after, 0o600);
        assert_eq!(fs::read(&file_path).unwrap(), b"forced");

        // 4. 拒绝跟随符号链接（无论 force=false 还是 force=true）
        let link_path = dir.join("symlink.bin");
        std::os::unix::fs::symlink(&file_path, &link_path).unwrap();
        assert!(write_file_strict(&link_path, b"hacked").is_err());
        assert!(write_file_strict_with_options(&link_path, b"hacked", true).is_err());
        assert_eq!(fs::read(&file_path).unwrap(), b"forced");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_file_strict_rejects_fifo_without_blocking() {
        let dir = std::env::temp_dir().join(format!("yacrypt_fifo_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("secret.pipe");

        let c_path = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600 as libc::mode_t) };
        assert_eq!(rc, 0, "mkfifo failed");

        // 前置检查与 O_NONBLOCK 双保险：两种模式都必须立即报错而不是阻塞
        assert!(write_file_strict(&fifo, b"x").is_err());
        assert!(write_file_strict_with_options(&fifo, b"x", true).is_err());
        // 读取端同样必须非阻塞拒绝 FIFO 与目录，同时允许指向普通文件的符号链接
        assert!(open_regular_file_nonblocking(&fifo, "File not found").is_err());
        assert!(open_regular_file_nonblocking(&dir, "File not found").is_err());
        let reg = dir.join("regular.txt");
        fs::write(&reg, b"ok").unwrap();
        let sym_reg = dir.join("sym_regular.txt");
        std::os::unix::fs::symlink(&reg, &sym_reg).unwrap();
        let (_, len) = open_regular_file_nonblocking(&sym_reg, "File not found").unwrap();
        assert_eq!(len, 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn preflight_rejects_same_inode_even_with_force_and_existing_without_force() {
        let dir =
            std::env::temp_dir().join(format!("yacrypt_preflight_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let input = dir.join("source.pdf");
        let existing_out = dir.join("existing.pubenc");
        let hardlink_out = dir.join("source_hardlink.pdf");
        fs::write(&input, b"important data").unwrap();
        fs::write(&existing_out, b"old cipher").unwrap();
        fs::hard_link(&input, &hardlink_out).unwrap();

        // Same path rejected both with and without force
        assert!(preflight_check_output_path(Some(&input), &input, false).is_err());
        let err_self = preflight_check_output_path(Some(&input), &input, true).unwrap_err();
        assert!(err_self.to_string().contains("same file inode"));

        // Hardlink to input also rejected even with force=true
        let err_hl = preflight_check_output_path(Some(&input), &hardlink_out, true).unwrap_err();
        assert!(err_hl.to_string().contains("same file inode"));

        // Existing distinct file rejected when force=false, allowed when force=true
        assert!(preflight_check_output_path(Some(&input), &existing_out, false).is_err());
        assert!(preflight_check_output_path(Some(&input), &existing_out, true).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn path_helpers_preserve_extensions_osstr_and_avoid_double_dots() {
        use std::os::unix::ffi::OsStrExt;

        // 1. Default encrypted paths are anonymous (<16hex>.pubenc / .enc) in the same dir and never expose original filename
        let pdf = Path::new("/tmp/confidential_report.pdf");
        let pubenc_a = default_pubenc_output_path(pdf);
        let pubenc_b = default_pubenc_output_path(pdf);
        assert_ne!(pubenc_a, pubenc_b);
        assert_eq!(pubenc_a.parent(), Some(Path::new("/tmp")));
        assert_eq!(pubenc_a.extension(), Some(OsStr::new("pubenc")));
        let pubenc_name = pubenc_a.file_name().unwrap().to_string_lossy();
        assert!(!pubenc_name.contains("confidential"));
        assert!(!pubenc_name.contains("report"));
        assert!(!pubenc_name.contains("pdf"));
        assert_eq!(pubenc_name.len(), 16 + ".pubenc".len());

        let sym_a = default_symmetric_output_path(Path::new("/tmp/payroll_archive.tar.gz"));
        let sym_b = default_symmetric_output_path(Path::new("/tmp/payroll_archive.tar.gz"));
        assert_ne!(sym_a, sym_b);
        assert_eq!(sym_a.parent(), Some(Path::new("/tmp")));
        assert_eq!(sym_a.extension(), Some(OsStr::new("enc")));
        let sym_name = sym_a.file_name().unwrap().to_string_lossy();
        assert!(!sym_name.contains("payroll"));
        assert!(!sym_name.contains("tar"));
        assert_eq!(sym_name.len(), 16 + ".enc".len());

        assert_eq!(
            default_decrypt_output_path(Path::new("/tmp/report.pdf.pubenc"), "pubenc"),
            PathBuf::from("/tmp/report.pdf")
        );

        // 2. Non-UTF8 OsStr roundtrip on explicit .pubenc path
        let raw_path = Path::new(OsStr::from_bytes(b"/tmp/raw_\xff\xfe.tar.gz"));
        let mut raw_enc_os = raw_path.as_os_str().to_os_string();
        raw_enc_os.push(".pubenc");
        let raw_enc = PathBuf::from(raw_enc_os);
        let raw_dec = default_decrypt_output_path(&raw_enc, "pubenc");
        assert_eq!(raw_dec.as_os_str(), raw_path.as_os_str());

        // 3. Edge case: "..pubenc" or ".pubenc" does NOT resolve to "." or empty
        assert_eq!(
            default_decrypt_output_path(Path::new("/tmp/..pubenc"), "pubenc"),
            PathBuf::from("/tmp/..pubenc.decrypted")
        );
        assert_eq!(
            default_decrypt_output_path(Path::new("/tmp/.pubenc"), "pubenc"),
            PathBuf::from("/tmp/.pubenc.decrypted")
        );

        // 4. Companion instructions avoids "..decrypt.txt" on extensionless output
        assert_eq!(
            companion_instructions_path(Path::new("/tmp/cipher_no_ext")),
            PathBuf::from("/tmp/cipher_no_ext.decrypt.txt")
        );
        assert_eq!(
            companion_instructions_path(Path::new("/tmp/report.pdf.pubenc")),
            PathBuf::from("/tmp/report.pdf.pubenc.decrypt.txt")
        );

        // 5. DER default output strips .asc.enc cleanly and stays in the input key's directory (never CWD)
        assert_eq!(
            default_der_output_path(Path::new("keystore/private_ABCD1234.asc.enc")),
            PathBuf::from("keystore/private_ABCD1234.der")
        );
        assert_eq!(
            default_der_output_path(Path::new("private_ABCD1234.asc.enc")),
            PathBuf::from("private_ABCD1234.der")
        );
        assert_eq!(
            default_der_output_path(Path::new("keystore/.enc")),
            PathBuf::from("keystore/private_out.der")
        );
    }

    #[test]
    fn disable_core_dumps_sets_zero_rlimit_and_try_mlockall_has_no_terminal_io() {
        disable_core_dumps().unwrap();
        #[cfg(unix)]
        {
            let mut lim = libc::rlimit { rlim_cur: 1, rlim_max: 1 };
            let rc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut lim) };
            assert_eq!(rc, 0);
            assert_eq!(lim.rlim_cur, 0);
            assert_eq!(lim.rlim_max, 0);
        }
        let _ = try_mlockall();
    }

    #[test]
    fn write_file_atomic_strict_replaces_atomically_enforces_0600_and_leaves_no_temp_on_error() {
        use std::os::unix::fs::MetadataExt;

        let dir = std::env::temp_dir().join(format!("yacrypt_atomic_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let target = dir.join("labels.tsv");
        write_file_atomic_strict_with_options(&target, b"v1\n", false).unwrap();
        let meta1 = fs::metadata(&target).unwrap();
        assert_eq!(meta1.permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&target).unwrap(), b"v1\n");

        // force=false refuses overwrite and cleans up any temp file
        assert!(write_file_atomic_strict_with_options(&target, b"v2\n", false).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"v1\n");

        // force=true atomically swaps via rename (new inode, 0600 even if old file was 0644)
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        write_file_atomic_strict(&target, b"v2_atomic\n").unwrap();
        let meta2 = fs::metadata(&target).unwrap();
        assert_eq!(meta2.permissions().mode() & 0o777, 0o600);
        assert_ne!(meta1.ino(), meta2.ino(), "atomic write must replace via new inode rename");
        assert_eq!(fs::read(&target).unwrap(), b"v2_atomic\n");

        // Refuses symlink target and leaves zero temporary files behind
        let sym = dir.join("sym_labels.tsv");
        std::os::unix::fs::symlink(&target, &sym).unwrap();
        assert!(write_file_atomic_strict(&sym, b"hijack").is_err());
        assert_eq!(fs::read(&target).unwrap(), b"v2_atomic\n");

        let leftover_tmps: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".yacrypt_tmp_"))
            .collect();
        assert!(leftover_tmps.is_empty(), "leftover temp files: {:?}", leftover_tmps);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bounded_reads_control_char_aad_rejection_and_output_parent_preflight() {
        let dir = std::env::temp_dir().join(format!("yacrypt_bounded_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let big = dir.join("oversized.asc");
        fs::write(&big, vec![b'A'; 70 * 1024]).unwrap();
        assert!(read_regular_bytes_bounded(&big, 64 * 1024, "Key not found").is_err());
        assert!(read_regular_string_bounded(&big, 64 * 1024, "Key not found").is_err());

        let small = dir.join("ok.asc");
        fs::write(&small, b"hello").unwrap();
        assert_eq!(read_regular_string_bounded(&small, 64 * 1024, "Not found").unwrap(), "hello");

        // parse_aad_map rejects ANSI/OSC control characters AND duplicate keys, with sanitized errors
        let err_ctrl = parse_aad_map(b"type=file\x1b]52;c;evil\x07|v=2").unwrap_err();
        assert!(!err_ctrl.chars().any(|c| c.is_control()));
        let err_malformed_ctrl = parse_aad_map(b"malformed_\x1b[31mred").unwrap_err();
        assert!(!err_malformed_ctrl.chars().any(|c| c.is_control()));
        assert!(parse_aad_map(b"type=ed25519|fp=ABCD|type=file").is_err());

        let sanitized = sanitize_for_terminal("bad\x1b]52;c;pwn\x07\nline");
        assert!(!sanitized.chars().any(|c| c.is_control()));

        // Unicode BiDi spoofing controls (RLO, isolates, marks) must be escaped in terminal output and rejected in AAD
        let bidi =
            sanitize_for_terminal("invoice_\u{202e}txt.exe\u{2066}x\u{2069}\u{200f}\u{061c}");
        assert!(!bidi.contains('\u{202e}'), "RLO must be escaped: {}", bidi);
        assert!(!bidi.contains('\u{2066}'), "LRI must be escaped: {}", bidi);
        assert!(!bidi.contains('\u{200f}'), "RLM must be escaped: {}", bidi);
        assert!(!bidi.contains('\u{061c}'), "ALM must be escaped: {}", bidi);
        assert!(bidi.contains("\\u{202e}"), "expected escaped RLO notation: {}", bidi);
        assert!(parse_aad_map("type=file\u{202e}|v=2".as_bytes()).is_err());

        // Zero-width and invisible spoofing characters (including Hangul Filler U+3164 and line/para separators U+2028/U+2029)
        let zw = sanitize_for_terminal(
            "alice\u{200b}\u{200c}\u{200d}\u{2028}\u{2029}\u{3164}\u{feff}\u{e0041}",
        );
        assert!(!zw.chars().any(is_zero_width_or_invisible), "zero-width leaked: {}", zw);
        assert!(
            zw.contains("\\u{200b}")
                && zw.contains("\\u{2028}")
                && zw.contains("\\u{3164}")
                && zw.contains("\\u{feff}"),
            "got: {}",
            zw
        );
        assert!(parse_aad_map("type=file\u{200b}|v=2".as_bytes()).is_err());
        assert!(parse_aad_map("type=file\u{2028}|v=2".as_bytes()).is_err());
        assert!(parse_aad_map("type=file\u{3164}|v=2".as_bytes()).is_err());

        // preflight_check_output_path rejects missing parent directory and file-as-parent
        assert!(preflight_check_output_path(
            None,
            &dir.join("missing_parent").join("out.pubenc"),
            false
        )
        .is_err());
        assert!(preflight_check_output_path(None, &small.join("out.pubenc"), false).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_file_strict_rejects_multi_hardlink_on_force_and_atomic_preserves_hardlink_sibling() {
        use std::os::unix::fs::MetadataExt;

        let dir =
            std::env::temp_dir().join(format!("yacrypt_hardlink_guard_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let target = dir.join("target.bin");
        let sibling = dir.join("sibling.bin");
        fs::write(&target, b"shared-hardlink-content").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        fs::hard_link(&target, &sibling).unwrap();
        assert_eq!(fs::metadata(&target).unwrap().nlink(), 2);

        // 1. Preflight and direct in-place force write MUST refuse nlink > 1 without truncating or chmodding
        let pre_err = preflight_check_output_path(None, &target, true).unwrap_err();
        assert!(
            pre_err.to_string().to_lowercase().contains("hard link"),
            "unexpected preflight error: {}",
            pre_err
        );

        let write_err = write_file_strict_with_options(&target, b"clobber", true).unwrap_err();
        assert_eq!(write_err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(fs::read(&target).unwrap(), b"shared-hardlink-content");
        assert_eq!(fs::read(&sibling).unwrap(), b"shared-hardlink-content");
        assert_eq!(
            fs::metadata(&sibling).unwrap().permissions().mode() & 0o777,
            0o644,
            "refused hardlinked file must not have its permissions mutated"
        );

        // 2. Atomic force=false creates via hard_link without overwriting existing target, leaving zero temps
        let fresh = dir.join("fresh_atomic.bin");
        write_file_atomic_strict_with_options(&fresh, b"v1", false).unwrap();
        assert_eq!(fs::read(&fresh).unwrap(), b"v1");
        assert_eq!(fs::metadata(&fresh).unwrap().permissions().mode() & 0o777, 0o600);
        let dup_err = write_file_atomic_strict_with_options(&fresh, b"v2", false).unwrap_err();
        assert_eq!(dup_err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&fresh).unwrap(), b"v1");

        // 3. Atomic force=true swaps via new-inode rename, leaving hardlink sibling completely intact
        write_file_atomic_strict_with_options(&target, b"new-inode-data", true).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new-inode-data");
        assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&sibling).unwrap(), b"shared-hardlink-content");
        assert_eq!(fs::metadata(&sibling).unwrap().permissions().mode() & 0o777, 0o644);

        let leftover_tmps: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".yacrypt_tmp_"))
            .collect();
        assert!(leftover_tmps.is_empty(), "leftover temp files: {:?}", leftover_tmps);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn partial_write_cleans_up_new_files_and_preflight_distinguishes_parent_errors() {
        let dir = std::env::temp_dir().join(format!("yacrypt_batch2_utils_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. Partial write failure on newly created file MUST remove half-written artifact for both force=false and force=true
        for force in [false, true] {
            let target = dir.join(format!("partial_force_{}.bin", force));
            let err = write_file_slices_with_writer(&target, force, |f| {
                f.write_all(b"half-written-bytes")?;
                Err(io::Error::other("simulated ENOSPC"))
            })
            .unwrap_err();
            assert!(err.to_string().contains("simulated ENOSPC"));
            assert!(
                !target.exists(),
                "half-written new file (force={}) must be cleaned up on write failure",
                force
            );
        }

        // 2. preflight_check_output_path distinguishes NotFound from PermissionDenied on parent directory
        let missing_err = preflight_check_output_path(
            None,
            &dir.join("really_missing_dir").join("out.pubenc"),
            false,
        )
        .unwrap_err();
        assert!(missing_err.to_string().contains("Output directory does not exist"));

        let is_root = unsafe { libc::geteuid() } == 0;
        if !is_root {
            let sealed_parent = dir.join("sealed_parent");
            let nested = sealed_parent.join("inner");
            fs::create_dir_all(&nested).unwrap();
            fs::set_permissions(&sealed_parent, fs::Permissions::from_mode(0o000)).unwrap();
            let perm_err =
                preflight_check_output_path(None, &nested.join("out.pubenc"), false).unwrap_err();
            fs::set_permissions(&sealed_parent, fs::Permissions::from_mode(0o700)).unwrap();
            let msg = perm_err.to_string();
            assert!(
                msg.contains("Cannot access output parent directory")
                    && !msg.contains("does not exist"),
                "permission error must not misreport 'does not exist', got: {}",
                msg
            );
        }

        // 3. Hard-link fallback classification: EOPNOTSUPP always triggers fallback; EPERM only when target absent
        let absent = dir.join("absent.asc");
        let existing = dir.join("existing.asc");
        fs::write(&existing, b"keep").unwrap();
        assert!(is_hardlink_unsupported_error(
            &io::Error::from_raw_os_error(libc::EOPNOTSUPP),
            &absent
        ));
        assert!(is_hardlink_unsupported_error(&io::Error::from_raw_os_error(libc::EPERM), &absent));
        assert!(!is_hardlink_unsupported_error(
            &io::Error::from_raw_os_error(libc::EPERM),
            &existing
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn force_overwrite_of_loose_0644_file_replaces_inode_and_shields_preexisting_open_fd() {
        use std::io::Seek;
        use std::os::unix::fs::MetadataExt;

        let dir =
            std::env::temp_dir().join(format!("yacrypt_loose_fd_shield_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let target = dir.join("shared_output.txt");
        fs::write(&target, b"OLD_PUBLIC_CONTENT").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        let old_ino = fs::metadata(&target).unwrap().ino();

        // Simulate another local process holding a pre-existing O_RDONLY fd before overwrite
        let mut stale_reader = fs::File::open(&target).unwrap();

        write_file_strict_with_options(&target, b"NEW_TOP_SECRET_PLAINTEXT", true).unwrap();

        let new_meta = fs::metadata(&target).unwrap();
        assert_eq!(new_meta.permissions().mode() & 0o777, 0o600);
        assert_ne!(
            new_meta.ino(),
            old_ino,
            "force overwrite of loose-permission file must replace with a fresh 0600 inode"
        );
        assert_eq!(fs::read(&target).unwrap(), b"NEW_TOP_SECRET_PLAINTEXT");

        // Pre-existing open fd MUST NOT see the newly written secret plaintext
        stale_reader.seek(io::SeekFrom::Start(0)).unwrap();
        let mut observed = Vec::new();
        stale_reader.read_to_end(&mut observed).unwrap();
        assert_eq!(
            observed, b"OLD_PUBLIC_CONTENT",
            "pre-existing fd on 0644 target must never observe newly overwritten secret"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn directory_error_explains_single_file_and_tar_usage_and_file_type_sniffer_works() {
        let dir = std::env::temp_dir().join(format!("yacrypt_p1_utils_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. Directory input preserves "non-regular file" while giving friendly single-file + tar hint
        let dir_err = open_regular_file_nonblocking(&dir, "Input not found").unwrap_err();
        let msg = dir_err.to_string();
        assert!(msg.contains("non-regular file"), "must preserve compat text: {}", msg);
        assert!(msg.contains("directory"), "must mention directory: {}", msg);
        assert!(msg.contains("tar -cf"), "must include tar archiving example: {}", msg);

        // 2. Magic byte signatures across common formats + edge cases
        assert_eq!(detect_file_type_from_bytes(b""), None);
        assert_eq!(
            detect_file_type_from_bytes(b"%PDF-1.7\n"),
            Some(FileTypeHint { label: "PDF document", suggested_ext: "pdf" })
        );
        assert_eq!(
            detect_file_type_from_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"),
            Some(FileTypeHint { label: "PNG image", suggested_ext: "png" })
        );
        assert_eq!(
            detect_file_type_from_bytes(b"PK\x03\x04rest"),
            Some(FileTypeHint { label: "ZIP archive", suggested_ext: "zip" })
        );
        assert_eq!(
            detect_file_type_from_bytes(&[0x1F, 0x8B, 0x08, 0x00]),
            Some(FileTypeHint { label: "GZIP archive", suggested_ext: "gz" })
        );
        let mut tar_hdr = [0u8; 512];
        tar_hdr[257..263].copy_from_slice(b"ustar\0");
        assert_eq!(
            detect_file_type_from_bytes(&tar_hdr),
            Some(FileTypeHint { label: "TAR archive", suggested_ext: "tar" })
        );
        assert_eq!(
            detect_file_type_from_bytes("你好，世界\nHello!\n".as_bytes()),
            Some(FileTypeHint { label: "UTF-8 text", suggested_ext: "txt" })
        );
        // UTF-8 multibyte character truncated right at 512-byte boundary still recognized as UTF-8 text
        let mut truncated_utf8 = vec![b'a'; 510];
        truncated_utf8.extend_from_slice(&"中".as_bytes()[..2]);
        assert_eq!(
            detect_file_type_from_bytes(&truncated_utf8),
            Some(FileTypeHint { label: "UTF-8 text", suggested_ext: "txt" })
        );
        // Unknown binary payload, short truncated invalid UTF-8 (<512B), and C1 control bytes return None
        assert_eq!(detect_file_type_from_bytes(&[0x00, 0x01, 0x02, 0x99, 0xFE]), None);
        assert_eq!(detect_file_type_from_bytes(b"hello\xE4\xB8"), None);
        assert_eq!(detect_file_type_from_bytes("hello\u{009b}world".as_bytes()), None);
        assert_eq!(detect_file_type_from_bytes(b"hello\x7fworld"), None);

        // 3. detect_file_type_hint only inspects extensionless regular files (skips files with extensions & symlinks)
        let extless_pdf = dir.join("a1b2c3d4e5f60718");
        fs::write(&extless_pdf, b"%PDF-1.7\nbody").unwrap();
        assert_eq!(
            detect_file_type_hint(&extless_pdf),
            Some(FileTypeHint { label: "PDF document", suggested_ext: "pdf" })
        );

        let named_pdf = dir.join("already_named.pdf");
        fs::write(&named_pdf, b"%PDF-1.7\nbody").unwrap();
        assert_eq!(detect_file_type_hint(&named_pdf), None);

        let sym_extless = dir.join("symlink_no_ext");
        std::os::unix::fs::symlink(&extless_pdf, &sym_extless).unwrap();
        assert_eq!(detect_file_type_hint(&sym_extless), None);

        let _ = fs::remove_dir_all(&dir);
    }
}
