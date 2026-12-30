//! 零明文中间文件的流式目录/多文件归档（POSIX.1-2001 PAX/USTAR Tar）与两阶段先验后显安全解包引擎
//!
//! 设计与安全红线（Option A / P2）：
//! - **零外部协议变更 & 零明文临时 `.tar`**：标准无压缩 PAX/USTAR tar 字节流直接经 `TarArchiveReader: Read`
//!   流式喂入 `SCFv3` / `SGPGv3` 的 64 KiB STREAM 分块 AEAD + 32B CTX 引擎（O(1) 内存、O(1) 打开文件描述符，无压缩侧信道/炸弹）；
//! - **默认 Fail-Closed 特殊文件隔离与元数据脱敏**：递归扫描仅使用 `symlink_metadata`（绝不跟随符号链接），
//!   默认拒绝符号链接、FIFO、套接字与设备节点（仅在显式 `--skip-special` 时跳过并记录上报）；所有 tar 头统一脱敏
//!   （`uid=0, gid=0, uname="", gname="", mtime=0, devmajor=0, devminor=0`；目录 `0700`、普通文件 `0600`）；
//! - **流式防并发篡改（TOCTOU）**：打包阶段对每个普通文件以 `O_NONBLOCK | O_NOFOLLOW` 打开，复核普通文件类型、
//!   精确字节长度与 1 字节 EOF 探测，任一并发增删立即报错中止，由外层 RAII 守卫删除半截密文；
//! - **两阶段先验后显解包（Verify-Before-Visible）**：仅在 `DecryptSink` 完成全部 STREAM 分块、32B CTX 承诺、
//!   EOF 与（`.pubenc`）Ed25519 `verify_strict()` + 信任锚校验后执行：
//!   - Pass 1（零落盘）：全量 USTAR/PAX 头部、校验和与 EOF 校验，严格类型白名单（仅 `'0'`/`'\0'` 普通文件与 `'5'` 目录），
//!     严格相对路径清洗与硬上限（PAX <= 64 KiB、路径 <= 4096 B、深度 <= 64、条目 <= 100,000），重复路径与文件/目录冲突拦截，
//!     以及目标目录冲突、符号链接与输入/密钥库 `(dev, ino)` 碰撞预检；
//!   - Pass 2（严格 `openat` 落盘与逆序回滚）：逐步 `openat(..., O_NOFOLLOW | O_DIRECTORY)` 穿越创建 `0700` 目录与
//!     `0600` 普通文件（`create_new` 或 `--force` 原子替换且拒绝 `nlink > 1` / 符号链接），支持进度回调、协作取消与中途失败逆序回滚。

use crate::error::CryptError;
use crate::progress::{OperationControl, ProgressStage};
use crate::utils::{
    is_terminal_unsafe_char, open_regular_file_nonblocking_nofollow,
    preflight_check_output_path_against, sanitize_for_terminal,
};
use chacha20poly1305::aead::OsRng;
use rand::RngCore;
use std::{
    collections::{HashMap, HashSet},
    ffi::CString,
    fs::{self, File},
    io::{self, Cursor, ErrorKind, Read, Seek, SeekFrom, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::{
        ffi::OsStrExt,
        fs::{FileTypeExt, MetadataExt},
    },
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

/// POSIX.1-2001 PAX 扩展头允许的最大字节数（64 KiB）
pub const MAX_PAX_HEADER_BYTES: usize = 64 * 1024;
/// 单个归档条目相对路径的最大 UTF-8 字节数（4096 B）
pub const MAX_ARCHIVE_PATH_BYTES: usize = 4096;
/// 归档路径允许的最大目录层级深度（64 层）
pub const MAX_ARCHIVE_DEPTH: usize = 64;
/// 单个归档允许的最大条目总数（100,000 项）
pub const MAX_ARCHIVE_ENTRIES: usize = 100_000;

const TAR_BLOCK_SIZE: usize = 512;
const USTAR_MAX_OCTAL_SIZE: u64 = 0o77_777_777_777; // 8 GiB - 1
const MAX_SEGMENT_BYTES: usize = 255;
const COPY_BUF_BYTES: usize = 64 * 1024;

/// 归档条目类型（仅支持目录与普通文件）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveEntryKind {
    Dir,
    File { size: u64 },
}

/// 规范化用于 `lstat` / `O_NOFOLLOW` 检查的路径：
/// 剥离尾随 `/` 及尾随 `/.`（保留 `/`、`.`、`..` 本身），防止 POSIX 在遇 `sym_dir/` 或 `sym_dir/.`
/// 时先解引用符号链接再对 `.` 应用 `O_NOFOLLOW` 从而绕过符号链接拦截；
/// 同时返回原始路径是否显式带有尾随目录语法，以便对 `regular_file/` 保持 `ENOTDIR` 语义。
pub fn normalize_path_for_nofollow(raw: &Path) -> (PathBuf, bool) {
    let raw_bytes = raw.as_os_str().as_bytes();
    let has_trailing_dir_syntax =
        raw_bytes.len() > 1 && (raw_bytes.ends_with(b"/") || raw_bytes.ends_with(b"/."));
    let mut normalized = PathBuf::new();
    for comp in raw.components() {
        normalized.push(comp);
    }
    if normalized.as_os_str().is_empty() && !raw_bytes.is_empty() {
        return (raw.to_path_buf(), has_trailing_dir_syntax);
    }
    (normalized, has_trailing_dir_syntax)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TopDirAnchor {
    path: PathBuf,
    dev_ino: (u64, u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EntryOpenOrigin {
    TopFile,
    UnderTopDir { anchor_idx: usize, rel_segments: Vec<String> },
}

/// 单个经规划和排序的待归档条目
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEntry {
    pub source_path: PathBuf,
    pub archive_path: String,
    pub kind: ArchiveEntryKind,
    pub is_hidden: bool,
    pub dev_ino: Option<(u64, u64)>,
    open_origin: EntryOpenOrigin,
}

/// 在 `--skip-special` 模式下被跳过的特殊文件记录
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedSpecialEntry {
    pub path: PathBuf,
    pub kind: &'static str,
}

/// 归档扫描统计摘要（用于 CLI/TUI 预检与结果展示）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveStats {
    pub file_count: usize,
    pub dir_count: usize,
    pub hidden_file_count: usize,
    pub total_file_bytes: u64,
    pub total_tar_bytes: u64,
    pub skipped_special: Vec<SkippedSpecialEntry>,
}

/// 解包验证完成后的结构化结果摘要
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractOutcome {
    pub extract_dir: PathBuf,
    pub file_count: usize,
    pub dir_count: usize,
    pub total_bytes: u64,
    pub verified_signer_fingerprint: Option<String>,
}

/// 确定性归档执行计划（封装排序后的条目列表、规范化输入根目录、统计信息与特殊文件跳过清单）
#[derive(Debug, Clone)]
pub struct ArchivePlan {
    entries: Vec<ArchiveEntry>,
    input_dirs: Vec<PathBuf>,
    top_dir_anchors: Vec<TopDirAnchor>,
    single_dir_input: Option<PathBuf>,
    stats: ArchiveStats,
}

impl ArchivePlan {
    /// 判断输入路径集合是否应走目录/多文件归档管线：
    /// - 多个输入路径（`inputs.len() > 1`）一律走归档管线；
    /// - 单一路径为目录（或指向目录/带尾随 `/` 的符号链接，交由 `ArchivePlan::prepare` Fail-Closed 拒绝）时走归档管线；
    /// - 单一普通文件（或指向普通文件的符号链接、或不存在路径）保持现有单文件直通路径不变。
    pub fn is_archive_inputs<P: AsRef<Path>>(inputs: &[P]) -> bool {
        if inputs.len() > 1 {
            return true;
        }
        let Some(first) = inputs.first() else {
            return false;
        };
        let (norm, trailing_dir) = normalize_path_for_nofollow(first.as_ref());
        match fs::symlink_metadata(&norm) {
            Ok(meta) if meta.file_type().is_dir() => true,
            Ok(meta) if meta.file_type().is_symlink() => {
                trailing_dir || fs::metadata(&norm).is_ok_and(|target| target.file_type().is_dir())
            }
            _ => false,
        }
    }

    /// 执行确定性排序递归扫描（仅 `symlink_metadata`，绝不跟随符号链接）：
    /// - 默认 Fail-Closed 拒绝符号链接/FIFO/套接字/设备节点，`skip_special=true` 时收集并跳过；
    /// - 拒绝顶层基名碰撞、重叠输入目录/文件、非法路径/超限归档与空归档；
    /// - 精确统计文件数、目录数、隐藏文件数、原始明文字节数与准确 tar 字节数。
    pub fn prepare<P: AsRef<Path>>(inputs: &[P], skip_special: bool) -> Result<Self, CryptError> {
        if inputs.is_empty() {
            return Err(CryptError::Format("No input paths provided for archive".into()));
        }

        let mut collector = PlanCollector::new(skip_special);
        let mut single_dir_input = None;

        for (idx, raw) in inputs.iter().enumerate() {
            let raw_path = raw.as_ref();
            let (norm, trailing_dir) = normalize_path_for_nofollow(raw_path);
            let meta = match fs::symlink_metadata(&norm) {
                Ok(m) => m,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    return Err(CryptError::NotFound(format!(
                        "Input path not found: {}",
                        raw_path.display()
                    )));
                }
                Err(e) => return Err(CryptError::Io(e)),
            };
            let ft = meta.file_type();
            if ft.is_dir() {
                if inputs.len() == 1 && idx == 0 {
                    single_dir_input = Some(norm.clone());
                }
                collector.add_top_dir(&norm, &meta)?;
            } else if ft.is_file() {
                if trailing_dir {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "Input path ends with '/' but is not a directory: {}",
                            sanitize_for_terminal(&raw_path.display().to_string())
                        ),
                    )
                    .into());
                }
                collector.add_top_file(&norm, &meta)?;
            } else {
                collector.handle_special(&norm, &meta)?;
            }
        }

        collector.check_file_inside_input_dirs()?;
        collector.finalize(single_dir_input)
    }

    /// 生成默认匿名输出路径（`<16位小写hex>.<ext>`）：
    /// - 单目录输入（且具备目录名，非 `.` / `..`）落于该目录的父目录；
    /// - `.` 或多路径输入落于当前工作目录（CWD）。
    pub fn default_output_path(&self, ext: &str) -> PathBuf {
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let fname = format!("{}.{}", hex::encode(rnd), ext);
        if let Some(ref single_dir) = self.single_dir_input {
            if single_dir.file_name().is_some() {
                return single_dir.with_file_name(fname);
            }
        }
        PathBuf::from(fname)
    }

    /// 前置校验输出路径：
    /// - 检查输出父目录存在且为目录、非符号链接/非普通文件、冲突与 `nlink <= 1`、`extra_protected` 同 inode；
    /// - 严禁输出路径落于任一输入目录内部（含其自身或任意子目录）；
    /// - 若目标已存在（`force=true`），严禁与任何待归档文件共享 Unix `(dev, ino)`。
    pub fn check_output_path(
        &self,
        output: &Path,
        extra_protected: &[&Path],
        force: bool,
    ) -> Result<(), CryptError> {
        preflight_check_output_path_against(extra_protected, output, force)?;

        let parent = match output.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let canon_parent = fs::canonicalize(parent)?;
        for in_dir in &self.input_dirs {
            if canon_parent == *in_dir || canon_parent.starts_with(in_dir) {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "Refusing to write encrypted output '{}' inside input directory '{}' — specify '-o <path>' outside all input directories",
                        sanitize_for_terminal(&output.display().to_string()),
                        sanitize_for_terminal(&in_dir.display().to_string())
                    ),
                )
                .into());
            }
        }

        if let Ok(out_meta) = fs::symlink_metadata(output) {
            let out_id = (out_meta.dev(), out_meta.ino());
            for entry in &self.entries {
                if entry.dev_ino == Some(out_id) {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "Refusing to overwrite input file with output (same file inode): {}",
                            sanitize_for_terminal(&output.display().to_string())
                        ),
                    )
                    .into());
                }
            }
        }
        Ok(())
    }

    pub fn stats(&self) -> &ArchiveStats {
        &self.stats
    }

    pub fn entries(&self) -> &[ArchiveEntry] {
        &self.entries
    }

    /// 构造拉模式、O(1) 内存的 POSIX PAX/USTAR `TarArchiveReader`
    pub fn open_reader(&self) -> TarArchiveReader {
        TarArchiveReader::from_parts(self.entries.clone(), self.top_dir_anchors.clone())
    }
}

struct PlanCollector {
    skip_special: bool,
    entries: Vec<ArchiveEntry>,
    input_dirs: Vec<PathBuf>,
    top_dir_anchors: Vec<TopDirAnchor>,
    top_files: Vec<PathBuf>,
    seen_top_names: HashSet<String>,
    skipped_special: Vec<SkippedSpecialEntry>,
    file_count: usize,
    dir_count: usize,
    hidden_file_count: usize,
    total_file_bytes: u64,
}

impl PlanCollector {
    fn new(skip_special: bool) -> Self {
        Self {
            skip_special,
            entries: Vec::new(),
            input_dirs: Vec::new(),
            top_dir_anchors: Vec::new(),
            top_files: Vec::new(),
            seen_top_names: HashSet::new(),
            skipped_special: Vec::new(),
            file_count: 0,
            dir_count: 0,
            hidden_file_count: 0,
            total_file_bytes: 0,
        }
    }

    fn handle_special(&mut self, path: &Path, meta: &fs::Metadata) -> Result<(), CryptError> {
        let kind = classify_special_file(meta);
        if self.skip_special {
            self.skipped_special.push(SkippedSpecialEntry { path: path.to_path_buf(), kind });
            return Ok(());
        }
        Err(CryptError::Format(format!(
            "Refusing to archive {} '{}': special files are rejected by default (pass --skip-special to skip)",
            kind,
            sanitize_for_terminal(&path.display().to_string())
        )))
    }

    fn reserve_entry_slot(&self) -> Result<(), CryptError> {
        if self.entries.len() >= MAX_ARCHIVE_ENTRIES {
            return Err(CryptError::Format(format!(
                "Archive exceeds maximum allowed entry count ({})",
                MAX_ARCHIVE_ENTRIES
            )));
        }
        Ok(())
    }

    fn register_top_name(&mut self, name: &str) -> Result<(), CryptError> {
        if !self.seen_top_names.insert(name.to_string()) {
            return Err(CryptError::Format(format!(
                "Top-level archive basename collision: '{}' appears more than once in inputs",
                sanitize_for_terminal(name)
            )));
        }
        Ok(())
    }

    fn add_top_file(&mut self, path: &Path, meta: &fs::Metadata) -> Result<(), CryptError> {
        let os_name = path.file_name().ok_or_else(|| {
            CryptError::Format(format!(
                "Cannot determine file basename for '{}'",
                sanitize_for_terminal(&path.display().to_string())
            ))
        })?;
        let name = os_name_to_valid_segment(os_name, path)?;
        self.register_top_name(&name)?;
        validate_archive_rel_path(&name, false)?;
        self.reserve_entry_slot()?;
        let size = meta.len();
        let is_hidden = name.starts_with('.');
        self.total_file_bytes = self
            .total_file_bytes
            .checked_add(size)
            .ok_or_else(|| CryptError::Format("Archive total plaintext size overflow".into()))?;
        self.file_count += 1;
        if is_hidden {
            self.hidden_file_count += 1;
        }
        self.top_files.push(path.to_path_buf());
        self.entries.push(ArchiveEntry {
            source_path: path.to_path_buf(),
            archive_path: name,
            kind: ArchiveEntryKind::File { size },
            is_hidden,
            dev_ino: Some((meta.dev(), meta.ino())),
            open_origin: EntryOpenOrigin::TopFile,
        });
        Ok(())
    }

    fn add_top_dir(&mut self, path: &Path, meta: &fs::Metadata) -> Result<(), CryptError> {
        let canon = fs::canonicalize(path)?;
        if canon.parent().is_none() {
            return Err(CryptError::Format(
                "Refusing to archive filesystem root directory '/'".into(),
            ));
        }
        for existing in &self.input_dirs {
            if canon == *existing || canon.starts_with(existing) || existing.starts_with(&canon) {
                return Err(CryptError::Format(format!(
                    "Overlapping input directories '{}' and '{}'",
                    sanitize_for_terminal(&existing.display().to_string()),
                    sanitize_for_terminal(&canon.display().to_string())
                )));
            }
        }
        let anchor_idx = self.top_dir_anchors.len();
        self.top_dir_anchors
            .push(TopDirAnchor { path: path.to_path_buf(), dev_ino: (meta.dev(), meta.ino()) });
        self.input_dirs.push(canon);

        if let Some(os_name) = path.file_name() {
            let name = os_name_to_valid_segment(os_name, path)?;
            self.register_top_name(&name)?;
            validate_archive_rel_path(&name, true)?;
            self.reserve_entry_slot()?;
            self.dir_count += 1;
            self.entries.push(ArchiveEntry {
                source_path: path.to_path_buf(),
                archive_path: name.clone(),
                kind: ArchiveEntryKind::Dir,
                is_hidden: name.starts_with('.'),
                dev_ino: None,
                open_origin: EntryOpenOrigin::UnderTopDir { anchor_idx, rel_segments: Vec::new() },
            });
            self.walk_dir(path, anchor_idx, &[], Some(&name), 1)
        } else {
            // `.` 或 `..`：直接归档其子项为顶层条目，并对每个直接子项执行顶层碰撞检查
            self.walk_dir(path, anchor_idx, &[], None, 0)
        }
    }

    fn walk_dir(
        &mut self,
        dir: &Path,
        anchor_idx: usize,
        rel_under_root: &[String],
        prefix: Option<&str>,
        depth: usize,
    ) -> Result<(), CryptError> {
        if depth > MAX_ARCHIVE_DEPTH {
            return Err(CryptError::Format(format!(
                "Directory nesting exceeds maximum allowed archive depth ({}): {}",
                MAX_ARCHIVE_DEPTH,
                sanitize_for_terminal(&dir.display().to_string())
            )));
        }
        let mut children: Vec<(String, PathBuf)> = Vec::new();
        for entry_res in fs::read_dir(dir)? {
            let entry = entry_res?;
            let child_path = entry.path();
            let seg = os_name_to_valid_segment(&entry.file_name(), &child_path)?;
            children.push((seg, child_path));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));

        for (seg, child_path) in children {
            let meta = fs::symlink_metadata(&child_path)?;
            let ft = meta.file_type();
            if !ft.is_file() && !ft.is_dir() {
                self.handle_special(&child_path, &meta)?;
                continue;
            }
            if depth >= MAX_ARCHIVE_DEPTH {
                return Err(CryptError::Format(format!(
                    "Directory nesting exceeds maximum allowed archive depth ({}): {}",
                    MAX_ARCHIVE_DEPTH,
                    sanitize_for_terminal(&child_path.display().to_string())
                )));
            }
            if prefix.is_none() {
                self.register_top_name(&seg)?;
            }
            let rel_path = match prefix {
                Some(p) => format!("{}/{}", p, seg),
                None => seg.clone(),
            };
            let mut child_rel_segments = Vec::with_capacity(rel_under_root.len() + 1);
            child_rel_segments.extend_from_slice(rel_under_root);
            child_rel_segments.push(seg);
            let is_dir = ft.is_dir();
            validate_archive_rel_path(&rel_path, is_dir)?;
            self.reserve_entry_slot()?;
            let is_hidden = rel_path.split('/').any(|s| s.starts_with('.'));
            if is_dir {
                self.dir_count += 1;
                self.entries.push(ArchiveEntry {
                    source_path: child_path.clone(),
                    archive_path: rel_path.clone(),
                    kind: ArchiveEntryKind::Dir,
                    is_hidden,
                    dev_ino: None,
                    open_origin: EntryOpenOrigin::UnderTopDir {
                        anchor_idx,
                        rel_segments: child_rel_segments.clone(),
                    },
                });
                self.walk_dir(
                    &child_path,
                    anchor_idx,
                    &child_rel_segments,
                    Some(&rel_path),
                    depth + 1,
                )?;
            } else {
                let size = meta.len();
                self.total_file_bytes =
                    self.total_file_bytes.checked_add(size).ok_or_else(|| {
                        CryptError::Format("Archive total plaintext size overflow".into())
                    })?;
                self.file_count += 1;
                if is_hidden {
                    self.hidden_file_count += 1;
                }
                self.entries.push(ArchiveEntry {
                    source_path: child_path,
                    archive_path: rel_path,
                    kind: ArchiveEntryKind::File { size },
                    is_hidden,
                    dev_ino: Some((meta.dev(), meta.ino())),
                    open_origin: EntryOpenOrigin::UnderTopDir {
                        anchor_idx,
                        rel_segments: child_rel_segments,
                    },
                });
            }
        }
        Ok(())
    }

    fn check_file_inside_input_dirs(&self) -> Result<(), CryptError> {
        if self.input_dirs.is_empty() {
            return Ok(());
        }
        for file_path in &self.top_files {
            let parent = match file_path.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            };
            if let Ok(canon_parent) = fs::canonicalize(parent) {
                for in_dir in &self.input_dirs {
                    if canon_parent == *in_dir || canon_parent.starts_with(in_dir) {
                        return Err(CryptError::Format(format!(
                            "Input file '{}' is already inside input directory '{}'",
                            sanitize_for_terminal(&file_path.display().to_string()),
                            sanitize_for_terminal(&in_dir.display().to_string())
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    fn finalize(mut self, single_dir_input: Option<PathBuf>) -> Result<ArchivePlan, CryptError> {
        if self.file_count == 0 {
            let msg = if self.skipped_special.is_empty() {
                "Archive is empty: no regular files found to encrypt"
            } else {
                "Archive is empty: no regular files remaining after skipping special files"
            };
            return Err(CryptError::Format(msg.into()));
        }

        // 按路径段元组确定性排序，确保父目录恒在其子项之前且同级按字节序稳定排列
        self.entries.sort_by(|a, b| a.archive_path.split('/').cmp(b.archive_path.split('/')));
        self.skipped_special.sort_by(|a, b| a.path.cmp(&b.path));

        let mut total_tar_bytes: u64 = (TAR_BLOCK_SIZE * 2) as u64; // 1024B EOF 零块
        for (idx, entry) in self.entries.iter().enumerate() {
            let is_dir = matches!(entry.kind, ArchiveEntryKind::Dir);
            let file_size = match entry.kind {
                ArchiveEntryKind::Dir => 0,
                ArchiveEntryKind::File { size } => size,
            };
            let hdr_bytes = encoded_entry_header_len(&entry.archive_path, is_dir, file_size, idx)?;
            let padded_data = round_up_512_u64(file_size)?;
            total_tar_bytes = total_tar_bytes
                .checked_add(hdr_bytes as u64)
                .and_then(|v| v.checked_add(padded_data))
                .ok_or_else(|| CryptError::Format("Archive tar byte length overflow".into()))?;
        }

        let stats = ArchiveStats {
            file_count: self.file_count,
            dir_count: self.dir_count,
            hidden_file_count: self.hidden_file_count,
            total_file_bytes: self.total_file_bytes,
            total_tar_bytes,
            skipped_special: self.skipped_special,
        };
        Ok(ArchivePlan {
            entries: self.entries,
            input_dirs: self.input_dirs,
            top_dir_anchors: self.top_dir_anchors,
            single_dir_input,
            stats,
        })
    }
}

fn classify_special_file(meta: &fs::Metadata) -> &'static str {
    let ft = meta.file_type();
    if ft.is_symlink() {
        "symlink"
    } else if ft.is_fifo() {
        "FIFO (named pipe)"
    } else if ft.is_socket() {
        "Unix domain socket"
    } else if ft.is_block_device() {
        "block device"
    } else if ft.is_char_device() {
        "character device"
    } else {
        "special file"
    }
}

fn os_name_to_valid_segment(
    os_name: &std::ffi::OsStr,
    full_path: &Path,
) -> Result<String, CryptError> {
    let s = os_name.to_str().ok_or_else(|| {
        CryptError::Format(format!(
            "Non-UTF-8 path component cannot be archived safely: {}",
            sanitize_for_terminal(&full_path.display().to_string())
        ))
    })?;
    if s.is_empty() || s == "." || s == ".." || s.contains('/') || s.contains('\\') {
        return Err(CryptError::Format(format!(
            "Invalid archive path component '{}'",
            sanitize_for_terminal(s)
        )));
    }
    if s.len() > MAX_SEGMENT_BYTES {
        return Err(CryptError::Format(format!(
            "Path component exceeds {} bytes: {}",
            MAX_SEGMENT_BYTES,
            sanitize_for_terminal(s)
        )));
    }
    if s.chars().any(is_terminal_unsafe_char) {
        return Err(CryptError::Format(format!(
            "Path component contains forbidden control, BiDi, or zero-width characters: {}",
            sanitize_for_terminal(s)
        )));
    }
    Ok(s.to_string())
}

/// 严格校验并切分归档相对路径（打包与解包 Pass 1 共用同一红线规则）
pub fn validate_archive_rel_path(raw: &str, is_dir: bool) -> Result<Vec<String>, CryptError> {
    if raw.is_empty() {
        return Err(CryptError::Format("Archive entry has empty path".into()));
    }
    // 目录在线格式中附加尾随 '/'，预留 1 字节保证打包出的目录路径严格 <= MAX_ARCHIVE_PATH_BYTES
    let max_len = if is_dir && !raw.ends_with('/') {
        MAX_ARCHIVE_PATH_BYTES - 1
    } else {
        MAX_ARCHIVE_PATH_BYTES
    };
    if raw.len() > max_len {
        return Err(CryptError::Format(format!(
            "Archive path exceeds maximum allowed length ({} bytes)",
            MAX_ARCHIVE_PATH_BYTES
        )));
    }
    if raw.starts_with('/') {
        return Err(CryptError::Format(format!(
            "Archive entry uses forbidden absolute path: {}",
            sanitize_for_terminal(raw)
        )));
    }
    if raw.contains('\\') {
        return Err(CryptError::Format(format!(
            "Archive entry contains forbidden backslash separator: {}",
            sanitize_for_terminal(raw)
        )));
    }
    let raw_bytes = raw.as_bytes();
    if raw_bytes.len() >= 2 && raw_bytes[0].is_ascii_alphabetic() && raw_bytes[1] == b':' {
        return Err(CryptError::Format(format!(
            "Archive entry contains forbidden drive prefix: {}",
            sanitize_for_terminal(raw)
        )));
    }
    if raw.chars().any(is_terminal_unsafe_char) {
        return Err(CryptError::Format(format!(
            "Archive path contains forbidden NUL/control/BiDi/zero-width characters: {}",
            sanitize_for_terminal(raw)
        )));
    }

    let trimmed = if is_dir {
        raw.strip_suffix('/').unwrap_or(raw)
    } else if raw.ends_with('/') {
        return Err(CryptError::Format(format!(
            "Regular file tar entry must not end with '/': {}",
            sanitize_for_terminal(raw)
        )));
    } else {
        raw
    };
    if trimmed.is_empty() {
        return Err(CryptError::Format("Archive entry resolves to empty path".into()));
    }

    let mut segments = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(CryptError::Format(format!(
                "Archive path contains forbidden traversal or empty segment: {}",
                sanitize_for_terminal(raw)
            )));
        }
        if seg.len() > MAX_SEGMENT_BYTES {
            return Err(CryptError::Format(format!(
                "Archive path segment exceeds {} bytes: {}",
                MAX_SEGMENT_BYTES,
                sanitize_for_terminal(seg)
            )));
        }
        segments.push(seg.to_string());
    }
    if segments.len() > MAX_ARCHIVE_DEPTH {
        return Err(CryptError::Format(format!(
            "Archive path depth ({}) exceeds maximum allowed depth ({})",
            segments.len(),
            MAX_ARCHIVE_DEPTH
        )));
    }
    Ok(segments)
}

fn round_up_512_u64(n: u64) -> Result<u64, CryptError> {
    let rem = n % (TAR_BLOCK_SIZE as u64);
    if rem == 0 {
        Ok(n)
    } else {
        n.checked_add((TAR_BLOCK_SIZE as u64) - rem)
            .ok_or_else(|| CryptError::Format("Tar block alignment overflow".into()))
    }
}

fn round_up_512_usize(n: usize) -> usize {
    let rem = n % TAR_BLOCK_SIZE;
    if rem == 0 {
        n
    } else {
        n + (TAR_BLOCK_SIZE - rem)
    }
}

/// 编码单条 POSIX.1-2001 PAX 扩展头记录：`<len> <key>=<value>\n`
fn format_pax_record(keyword: &str, value: &str) -> String {
    let rest_len = 1 + keyword.len() + 1 + value.len() + 1;
    let mut total = rest_len + 1;
    loop {
        let digits = total.to_string().len();
        let candidate = digits + rest_len;
        if candidate == total {
            return format!("{} {}={}\n", total, keyword, value);
        }
        total = candidate;
    }
}

fn write_octal_field(dst: &mut [u8], value: u64) -> Result<(), CryptError> {
    let digits = dst.len() - 1;
    let formatted = format!("{:0width$o}", value, width = digits);
    if formatted.len() > digits {
        return Err(CryptError::Format("USTAR octal field overflow".into()));
    }
    dst[..digits].copy_from_slice(formatted.as_bytes());
    dst[digits] = 0;
    Ok(())
}

/// 构造单个 512 字节脱敏 USTAR 头（`uid=0, gid=0, uname="", gname="", mtime=0, devmajor=0, devminor=0`）
fn build_ustar_block(
    wire_name: &str,
    mode: u32,
    size: u64,
    typeflag: u8,
) -> Result<[u8; TAR_BLOCK_SIZE], CryptError> {
    if wire_name.len() > 100 || !wire_name.is_ascii() {
        return Err(CryptError::Format("USTAR header name must be <= 100 ASCII bytes".into()));
    }
    let mut hdr = [0u8; TAR_BLOCK_SIZE];
    hdr[..wire_name.len()].copy_from_slice(wire_name.as_bytes());
    write_octal_field(&mut hdr[100..108], u64::from(mode))?;
    write_octal_field(&mut hdr[108..116], 0)?; // uid = 0
    write_octal_field(&mut hdr[116..124], 0)?; // gid = 0
    write_octal_field(&mut hdr[124..136], size)?;
    write_octal_field(&mut hdr[136..148], 0)?; // mtime = 0
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    // uname[265..297] = "", gname[297..329] = ""
    write_octal_field(&mut hdr[329..337], 0)?; // devmajor = 0
    write_octal_field(&mut hdr[337..345], 0)?; // devminor = 0

    let checksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let chk_str = format!("{:06o}\0 ", checksum);
    hdr[148..156].copy_from_slice(chk_str.as_bytes());
    Ok(hdr)
}

/// 构造单条目的可选 PAX 扩展头（仅按需包含 `path` 与/或 `size`）+ 主 USTAR 头
fn build_entry_headers(
    rel_path: &str,
    is_dir: bool,
    size: u64,
    entry_idx: usize,
) -> Result<Vec<u8>, CryptError> {
    let wire_name = if is_dir { format!("{}/", rel_path) } else { rel_path.to_string() };
    let need_pax_path = wire_name.len() > 100 || !wire_name.is_ascii();
    let need_pax_size = size > USTAR_MAX_OCTAL_SIZE;

    let mut out = Vec::with_capacity(if need_pax_path || need_pax_size { 1536 } else { 512 });
    if need_pax_path || need_pax_size {
        let mut pax_payload = String::new();
        if need_pax_path {
            pax_payload.push_str(&format_pax_record("path", &wire_name));
        }
        if need_pax_size {
            pax_payload.push_str(&format_pax_record("size", &size.to_string()));
        }
        let pax_bytes = pax_payload.as_bytes();
        if pax_bytes.len() > MAX_PAX_HEADER_BYTES {
            return Err(CryptError::Format(format!(
                "Encoded PAX header ({} bytes) exceeds {} byte cap",
                pax_bytes.len(),
                MAX_PAX_HEADER_BYTES
            )));
        }
        let pax_name = format!("PaxHeaders.0/entry_{}", entry_idx);
        let pax_hdr = build_ustar_block(&pax_name, 0o600, pax_bytes.len() as u64, b'x')?;
        out.extend_from_slice(&pax_hdr);
        out.extend_from_slice(pax_bytes);
        let padded = round_up_512_usize(pax_bytes.len());
        out.resize(out.len() + (padded - pax_bytes.len()), 0u8);
    }

    let ustar_name = if need_pax_path {
        format!("pax_entry_{}{}", entry_idx, if is_dir { "/" } else { "" })
    } else {
        wire_name
    };
    let ustar_size = if need_pax_size { 0 } else { size };
    let (mode, typeflag) = if is_dir { (0o700, b'5') } else { (0o600, b'0') };
    let main_hdr = build_ustar_block(&ustar_name, mode, ustar_size, typeflag)?;
    out.extend_from_slice(&main_hdr);
    Ok(out)
}

fn encoded_entry_header_len(
    rel_path: &str,
    is_dir: bool,
    size: u64,
    entry_idx: usize,
) -> Result<usize, CryptError> {
    let wire_len = rel_path.len() + usize::from(is_dir);
    let need_pax_path = wire_len > 100 || !rel_path.is_ascii();
    let need_pax_size = size > USTAR_MAX_OCTAL_SIZE;
    if !need_pax_path && !need_pax_size {
        return Ok(TAR_BLOCK_SIZE);
    }
    let headers = build_entry_headers(rel_path, is_dir, size, entry_idx)?;
    Ok(headers.len())
}

enum TarReaderState {
    NextEntry,
    EmitHeader { buf: Vec<u8>, pos: usize, pending_file: Option<(File, u64, String)> },
    StreamFile { file: File, remaining: u64, pad_len: usize, entry_path: String },
    EmitPadding { remaining: usize },
    EmitEof { remaining: usize },
    Done,
}

/// 拉模式 POSIX.1-2001 PAX/USTAR 归档读取器（`std::io::Read`）：
/// - O(1) 内存、O(1) 并发打开文件描述符，直接喂给 `encrypt_stream_chunks_with_control`；
/// - 目录内文件按 `openat(..., O_NOFOLLOW | O_DIRECTORY)` 逐级穿越打开并核验顶层目录与目标文件 `(dev, ino)`、
///   普通文件类型、精确开时长度与 1 字节 EOF 探测，任一并发目录/符号链接替换或缩水/增长立即报错中止加密流，
///   由外层 RAII 守卫清理半截密文。
pub struct TarArchiveReader {
    entries: Vec<ArchiveEntry>,
    top_dir_anchors: Vec<TopDirAnchor>,
    next_idx: usize,
    state: TarReaderState,
}

#[allow(clippy::unnecessary_cast)]
fn open_dir_nofollow(path: &Path, label: &str) -> io::Result<(OwnedDirFd, (u64, u64))> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "Path contains interior NUL byte"))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `c_path` is a valid NUL-terminated C string.
    let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if fd < 0 {
        let e = io::Error::last_os_error();
        let is_sym = e.raw_os_error() == Some(libc::ELOOP)
            || (e.raw_os_error() == Some(libc::ENOTDIR)
                && fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()));
        if is_sym {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("{} replaced by symlink concurrently", label),
            ));
        }
        return Err(e);
    }
    // SAFETY: `fd` was just returned by `open`.
    let owned = OwnedDirFd(unsafe { OwnedFd::from_raw_fd(fd) });
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `owned` is a valid open fd and `st` is a valid out pointer.
    if unsafe { libc::fstat(owned.as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstat` succeeded.
    let st = unsafe { st.assume_init() };
    Ok((owned, (st.st_dev as u64, st.st_ino as u64)))
}

#[allow(clippy::unnecessary_cast)]
fn is_symlink_at(parent: &OwnedDirFd, c_name: &CString) -> bool {
    fstatat_nofollow_raw(parent, c_name)
        .is_ok_and(|st| ((st.st_mode as u32) & (libc::S_IFMT as u32)) == (libc::S_IFLNK as u32))
}

fn open_child_dir_nofollow(parent: &OwnedDirFd, seg: &str) -> io::Result<OwnedDirFd> {
    let c_seg = CString::new(seg.as_bytes()).map_err(|_| {
        io::Error::new(ErrorKind::InvalidInput, "Path segment contains interior NUL byte")
    })?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `parent` is a valid dir fd and `c_seg` is a valid single-component C string.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), c_seg.as_ptr(), flags) };
    if fd < 0 {
        let e = io::Error::last_os_error();
        let is_sym = e.raw_os_error() == Some(libc::ELOOP)
            || (e.raw_os_error() == Some(libc::ENOTDIR) && is_symlink_at(parent, &c_seg));
        if is_sym {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "Intermediate directory '{}' replaced by symlink concurrently during archive streaming",
                    sanitize_for_terminal(seg)
                ),
            ));
        }
        return Err(e);
    }
    // SAFETY: `fd` was returned by `openat`.
    Ok(OwnedDirFd(unsafe { OwnedFd::from_raw_fd(fd) }))
}

fn open_planned_regular_file(
    entry: &ArchiveEntry,
    top_dir_anchors: &[TopDirAnchor],
) -> io::Result<(File, u64)> {
    let file = match &entry.open_origin {
        EntryOpenOrigin::UnderTopDir { anchor_idx, rel_segments }
            if !rel_segments.is_empty() && *anchor_idx < top_dir_anchors.len() =>
        {
            let anchor = &top_dir_anchors[*anchor_idx];
            let (root_fd, root_id) = open_dir_nofollow(&anchor.path, "Input directory")?;
            if root_id != anchor.dev_ino {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    format!(
                        "Input directory '{}' changed concurrently before archive read (inode mismatch)",
                        sanitize_for_terminal(&anchor.path.display().to_string())
                    ),
                ));
            }
            let mut cur_owned: Option<OwnedDirFd> = None;
            for seg in &rel_segments[..rel_segments.len() - 1] {
                let parent_ref = cur_owned.as_ref().unwrap_or(&root_fd);
                cur_owned = Some(open_child_dir_nofollow(parent_ref, seg)?);
            }
            let parent_ref = cur_owned.as_ref().unwrap_or(&root_fd);
            let leaf = &rel_segments[rel_segments.len() - 1];
            let c_leaf = CString::new(leaf.as_bytes()).map_err(|_| {
                io::Error::new(ErrorKind::InvalidInput, "Filename contains interior NUL byte")
            })?;
            let flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            // SAFETY: `parent_ref` is a valid dir fd and `c_leaf` is a single-component C string.
            let fd = unsafe { libc::openat(parent_ref.as_raw_fd(), c_leaf.as_ptr(), flags) };
            if fd < 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::ELOOP) {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        format!(
                            "Input file '{}' replaced by symlink concurrently during archive streaming",
                            sanitize_for_terminal(&entry.archive_path)
                        ),
                    ));
                }
                return Err(e);
            }
            // SAFETY: `fd` was just returned by `openat`.
            unsafe { File::from_raw_fd(fd) }
        }
        _ => {
            let (f, _) = open_regular_file_nonblocking_nofollow(
                &entry.source_path,
                "Archive input file missing",
            )
            .map_err(|e| io::Error::new(ErrorKind::InvalidData, e.to_string()))?;
            f
        }
    };

    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "Input file '{}' replaced by non-regular file concurrently during archive streaming",
                sanitize_for_terminal(&entry.archive_path)
            ),
        ));
    }
    if let Some(expected_id) = entry.dev_ino {
        if (meta.dev(), meta.ino()) != expected_id {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "Input file '{}' replaced concurrently before archive read (inode mismatch)",
                    sanitize_for_terminal(&entry.archive_path)
                ),
            ));
        }
    }
    Ok((file, meta.len()))
}

impl TarArchiveReader {
    pub fn new(entries: Vec<ArchiveEntry>) -> Self {
        Self { entries, top_dir_anchors: Vec::new(), next_idx: 0, state: TarReaderState::NextEntry }
    }

    fn from_parts(entries: Vec<ArchiveEntry>, top_dir_anchors: Vec<TopDirAnchor>) -> Self {
        Self { entries, top_dir_anchors, next_idx: 0, state: TarReaderState::NextEntry }
    }

    fn advance_next_entry(&mut self) -> io::Result<()> {
        if self.next_idx >= self.entries.len() {
            self.state = TarReaderState::EmitEof { remaining: TAR_BLOCK_SIZE * 2 };
            return Ok(());
        }
        let idx = self.next_idx;
        self.next_idx += 1;
        let entry = &self.entries[idx];
        match entry.kind {
            ArchiveEntryKind::Dir => {
                let hdr = build_entry_headers(&entry.archive_path, true, 0, idx)
                    .map_err(|e| io::Error::new(ErrorKind::InvalidData, e.to_string()))?;
                self.state = TarReaderState::EmitHeader { buf: hdr, pos: 0, pending_file: None };
            }
            ArchiveEntryKind::File { size: expected_len } => {
                let (file, open_len) = open_planned_regular_file(entry, &self.top_dir_anchors)?;
                if open_len != expected_len {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        format!(
                            "Input file changed size concurrently before archive read ('{}': expected {} bytes, got {} bytes)",
                            sanitize_for_terminal(&entry.archive_path),
                            expected_len,
                            open_len
                        ),
                    ));
                }
                let hdr = build_entry_headers(&entry.archive_path, false, open_len, idx)
                    .map_err(|e| io::Error::new(ErrorKind::InvalidData, e.to_string()))?;
                self.state = TarReaderState::EmitHeader {
                    buf: hdr,
                    pos: 0,
                    pending_file: Some((file, open_len, entry.archive_path.clone())),
                };
            }
        }
        Ok(())
    }
}

impl Read for TarArchiveReader {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        loop {
            match &mut self.state {
                TarReaderState::NextEntry => {
                    self.advance_next_entry()?;
                }
                TarReaderState::EmitHeader { buf, pos, pending_file } => {
                    let avail = buf.len() - *pos;
                    let n = avail.min(dst.len());
                    dst[..n].copy_from_slice(&buf[*pos..*pos + n]);
                    *pos += n;
                    if *pos == buf.len() {
                        self.state = match pending_file.take() {
                            Some((file, remaining, entry_path)) => {
                                let pad_len = (TAR_BLOCK_SIZE
                                    - (remaining % TAR_BLOCK_SIZE as u64) as usize)
                                    % TAR_BLOCK_SIZE;
                                TarReaderState::StreamFile { file, remaining, pad_len, entry_path }
                            }
                            None => TarReaderState::NextEntry,
                        };
                    }
                    return Ok(n);
                }
                TarReaderState::StreamFile { file, remaining, pad_len, entry_path } => {
                    if *remaining == 0 {
                        // 探测 1 字节确认精确 EOF，拦截流式读取期间的文件并发增长
                        let mut probe = [0u8; 1];
                        loop {
                            match file.read(&mut probe) {
                                Ok(0) => break,
                                Ok(_) => {
                                    return Err(io::Error::new(
                                        ErrorKind::InvalidData,
                                        format!(
                                            "Input file grew concurrently during archive streaming: {}",
                                            sanitize_for_terminal(entry_path)
                                        ),
                                    ));
                                }
                                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                                Err(e) => return Err(e),
                            }
                        }
                        let pad = *pad_len;
                        self.state = if pad > 0 {
                            TarReaderState::EmitPadding { remaining: pad }
                        } else {
                            TarReaderState::NextEntry
                        };
                        continue;
                    }
                    let want = dst.len().min((*remaining).min(usize::MAX as u64) as usize);
                    match file.read(&mut dst[..want]) {
                        Ok(0) => {
                            return Err(io::Error::new(
                                ErrorKind::UnexpectedEof,
                                format!(
                                    "Input file shrank concurrently during archive streaming: {}",
                                    sanitize_for_terminal(entry_path)
                                ),
                            ));
                        }
                        Ok(n) => {
                            *remaining -= n as u64;
                            return Ok(n);
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                TarReaderState::EmitPadding { remaining } => {
                    let n = (*remaining).min(dst.len());
                    dst[..n].fill(0);
                    *remaining -= n;
                    if *remaining == 0 {
                        self.state = TarReaderState::NextEntry;
                    }
                    return Ok(n);
                }
                TarReaderState::EmitEof { remaining } => {
                    let n = (*remaining).min(dst.len());
                    dst[..n].fill(0);
                    *remaining -= n;
                    if *remaining == 0 {
                        self.state = TarReaderState::Done;
                    }
                    return Ok(n);
                }
                TarReaderState::Done => return Ok(0),
            }
        }
    }
}

/// 收集本地密钥库目录下的全部普通文件路径（仅用于解包同 `(dev, ino)` 保护，绝不跟随符号链接）
pub(crate) fn collect_keystore_protected_paths(keystore_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(keystore_dir) else {
        return out;
    };
    for item in rd.flatten() {
        if item.file_type().is_ok_and(|ft| ft.is_file()) {
            out.push(item.path());
        }
    }
    out
}

/// 在提示口令与 Argon2id 派生之前前置校验解包目标目录：
/// - 若已存在：拒绝符号链接与非目录；
/// - 若不存在：要求其父目录存在且为目录（Pass 2 将以 `0700` 创建该目录）。
pub fn preflight_extract_dir(extract_dir: &Path) -> Result<(), CryptError> {
    if extract_dir.as_os_str().is_empty() {
        return Err(
            io::Error::new(ErrorKind::InvalidInput, "Extract directory path is empty").into()
        );
    }
    let (norm, _) = normalize_path_for_nofollow(extract_dir);
    match fs::symlink_metadata(&norm) {
        Ok(meta) => {
            let ft = meta.file_type();
            if ft.is_symlink() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "Refusing to extract into symlink target directory: {}",
                        sanitize_for_terminal(&extract_dir.display().to_string())
                    ),
                )
                .into());
            }
            if !ft.is_dir() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "Extract target exists and is not a directory: {}",
                        sanitize_for_terminal(&extract_dir.display().to_string())
                    ),
                )
                .into());
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if let Some(parent) = norm.parent().filter(|p| !p.as_os_str().is_empty()) {
                match fs::metadata(parent) {
                    Ok(pm) if pm.is_dir() => Ok(()),
                    Ok(_) => Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "Extract parent path is not a directory: {}",
                            sanitize_for_terminal(&parent.display().to_string())
                        ),
                    )
                    .into()),
                    Err(pe) if pe.kind() == ErrorKind::NotFound => Err(io::Error::new(
                        ErrorKind::NotFound,
                        format!(
                            "Extract parent directory does not exist: {}",
                            sanitize_for_terminal(&parent.display().to_string())
                        ),
                    )
                    .into()),
                    Err(pe) => Err(CryptError::Io(pe)),
                }
            } else {
                Ok(())
            }
        }
        Err(e) => Err(CryptError::Io(e)),
    }
}

/// 已经全部完成密码学认证（STREAM + CTX + 可选 Ed25519 验签）的 Tar 明文来源
pub(crate) enum VerifiedTarSource<'a> {
    Memory(&'a [u8]),
    File { file: File, len: u64 },
}

enum TarSeekStream<'a> {
    Mem(Cursor<&'a [u8]>),
    File(File),
}

impl TarSeekStream<'_> {
    fn read_exact_bytes(&mut self, dst: &mut [u8]) -> Result<(), CryptError> {
        let mut filled = 0usize;
        while filled < dst.len() {
            let res = match self {
                Self::Mem(c) => c.read(&mut dst[filled..]),
                Self::File(f) => f.read(&mut dst[filled..]),
            };
            match res {
                Ok(0) => {
                    return Err(CryptError::Format("Truncated tar archive stream".into()));
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(CryptError::Io(e)),
            }
        }
        Ok(())
    }

    fn seek_to(&mut self, offset: u64) -> Result<(), CryptError> {
        match self {
            Self::Mem(c) => c.seek(SeekFrom::Start(offset))?,
            Self::File(f) => f.seek(SeekFrom::Start(offset))?,
        };
        Ok(())
    }

    fn read_chunk(&mut self, dst: &mut [u8]) -> Result<usize, CryptError> {
        loop {
            let res = match self {
                Self::Mem(c) => c.read(dst),
                Self::File(f) => f.read(dst),
            };
            match res {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(CryptError::Io(e)),
            }
        }
    }
}

#[derive(Default)]
struct PaxOverride {
    path: Option<String>,
    size: Option<u64>,
}

struct ValidatedTarEntry {
    segments: Vec<String>,
    is_dir: bool,
    data_offset: u64,
    size: u64,
}

fn parse_ustar_octal(field: &[u8], field_name: &str) -> Result<u64, CryptError> {
    // 截断至首个 NUL，再去掉前后 ASCII 空格
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let trimmed = field[..end].iter().copied().skip_while(|&b| b == b' ').collect::<Vec<u8>>();
    let end_non_space = trimmed.iter().rposition(|&b| b != b' ').map(|i| i + 1).unwrap_or(0);
    let digits = &trimmed[..end_non_space];
    if digits.is_empty() {
        return Err(CryptError::Format(format!("Missing USTAR {} octal field", field_name)));
    }
    let mut val = 0u64;
    for &b in digits {
        if !(b'0'..=b'7').contains(&b) {
            return Err(CryptError::Format(format!("Invalid octal digit in USTAR {}", field_name)));
        }
        val = val
            .checked_mul(8)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
            .ok_or_else(|| CryptError::Format(format!("USTAR {} octal overflow", field_name)))?;
    }
    Ok(val)
}

fn verify_ustar_header_magic_and_checksum(hdr: &[u8; TAR_BLOCK_SIZE]) -> Result<(), CryptError> {
    let valid_posix = &hdr[257..263] == b"ustar\0" && &hdr[263..265] == b"00";
    let valid_gnu = &hdr[257..263] == b"ustar " && &hdr[263..265] == b" \0";
    if !valid_posix && !valid_gnu {
        return Err(CryptError::Format(
            "Decrypted payload is not a valid POSIX USTAR/PAX tar archive (missing 'ustar' magic)"
                .into(),
        ));
    }
    let claimed = parse_ustar_octal(&hdr[148..156], "checksum")?;
    let mut sum = 0u64;
    for (idx, &b) in hdr.iter().enumerate() {
        if (148..156).contains(&idx) {
            sum += u64::from(b' ');
        } else {
            sum += u64::from(b);
        }
    }
    if sum != claimed {
        return Err(CryptError::Format(format!(
            "Invalid tar header checksum (expected {}, got {})",
            claimed, sum
        )));
    }
    Ok(())
}

fn parse_pax_records(pax_bytes: &[u8]) -> Result<PaxOverride, CryptError> {
    let mut out = PaxOverride::default();
    let mut pos = 0usize;
    if pax_bytes.is_empty() {
        return Err(CryptError::Format("Empty PAX extended header".into()));
    }
    while pos < pax_bytes.len() {
        let rest = &pax_bytes[pos..];
        let sp = rest.iter().position(|&b| b == b' ').ok_or_else(|| {
            CryptError::Format("Malformed PAX record: missing length space".into())
        })?;
        if sp == 0 || (sp > 1 && rest[0] == b'0') || !rest[..sp].iter().all(u8::is_ascii_digit) {
            return Err(CryptError::Format("Malformed PAX record length".into()));
        }
        let rec_len_str = std::str::from_utf8(&rest[..sp])
            .map_err(|_| CryptError::Format("Invalid PAX record length UTF-8".into()))?;
        let rec_len: usize = rec_len_str
            .parse()
            .map_err(|_| CryptError::Format("PAX record length overflow".into()))?;
        if rec_len <= sp + 2 || pos.checked_add(rec_len).is_none_or(|end| end > pax_bytes.len()) {
            return Err(CryptError::Format("PAX record length out of bounds".into()));
        }
        let rec = &pax_bytes[pos..pos + rec_len];
        if rec[rec_len - 1] != b'\n' {
            return Err(CryptError::Format("PAX record missing trailing newline".into()));
        }
        let body = &rec[sp + 1..rec_len - 1];
        let eq = body
            .iter()
            .position(|&b| b == b'=')
            .ok_or_else(|| CryptError::Format("Malformed PAX record: missing '='".into()))?;
        let key = std::str::from_utf8(&body[..eq])
            .map_err(|_| CryptError::Format("Invalid UTF-8 in PAX key".into()))?;
        let val_bytes = &body[eq + 1..];
        if key.is_empty() {
            return Err(CryptError::Format("Empty PAX record keyword".into()));
        }
        if key == "linkpath" || key.starts_with("GNU.sparse") {
            return Err(CryptError::Format(format!(
                "Forbidden PAX extended header keyword '{}'",
                sanitize_for_terminal(key)
            )));
        }
        if key == "hdrcharset" && val_bytes != b"ISO-IR 10646 2000 UTF-8" {
            return Err(CryptError::Format("Unsupported non-UTF-8 PAX hdrcharset".into()));
        }
        if key == "path" {
            if out.path.is_some() {
                return Err(CryptError::Format("Duplicate PAX 'path' record".into()));
            }
            let p = std::str::from_utf8(val_bytes)
                .map_err(|_| CryptError::Format("PAX 'path' is not valid UTF-8".into()))?;
            if p.len() > MAX_ARCHIVE_PATH_BYTES {
                return Err(CryptError::Format(format!(
                    "PAX 'path' exceeds maximum allowed length ({} bytes)",
                    MAX_ARCHIVE_PATH_BYTES
                )));
            }
            out.path = Some(p.to_string());
        } else if key == "size" {
            if out.size.is_some() {
                return Err(CryptError::Format("Duplicate PAX 'size' record".into()));
            }
            if val_bytes.is_empty() || !val_bytes.iter().all(u8::is_ascii_digit) {
                return Err(CryptError::Format("Invalid decimal PAX 'size' record".into()));
            }
            let s = std::str::from_utf8(val_bytes)
                .map_err(|_| CryptError::Format("Invalid PAX 'size' UTF-8".into()))?;
            let parsed: u64 =
                s.parse().map_err(|_| CryptError::Format("PAX 'size' overflow".into()))?;
            out.size = Some(parsed);
        }
        pos += rec_len;
    }
    Ok(out)
}

fn extract_ustar_cstr<'a>(field: &'a [u8], field_name: &str) -> Result<&'a str, CryptError> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    std::str::from_utf8(&field[..end])
        .map_err(|_| CryptError::Format(format!("USTAR {} field is not valid UTF-8", field_name)))
}

fn forbidden_typeflag_desc(tf: u8) -> &'static str {
    match tf {
        b'1' => "hard link (type '1')",
        b'2' => "symbolic link (type '2')",
        b'3' => "character device (type '3')",
        b'4' => "block device (type '4')",
        b'6' => "FIFO named pipe (type '6')",
        b'7' => "contiguous file (type '7')",
        b'g' => "PAX global extended header (type 'g')",
        b'L' => "GNU longname header (type 'L')",
        b'K' => "GNU longlink header (type 'K')",
        _ => "unsupported tar entry type",
    }
}

struct Pass1ScanResult {
    entries: Vec<ValidatedTarEntry>,
    file_count: usize,
    dir_count: usize,
    total_file_bytes: u64,
}

fn verify_remaining_zero_eof(
    stream: &mut TarSeekStream<'_>,
    mut offset: u64,
    total_len: u64,
) -> Result<(), CryptError> {
    if offset >= total_len {
        return Err(CryptError::Format(
            "Truncated tar archive: missing second 512-byte EOF zero block".into(),
        ));
    }
    let mut block = [0u8; TAR_BLOCK_SIZE];
    while offset < total_len {
        stream.read_exact_bytes(&mut block)?;
        if block != [0u8; TAR_BLOCK_SIZE] {
            return Err(CryptError::Format(
                "Invalid tar archive: non-zero trailing data after EOF marker".into(),
            ));
        }
        offset += TAR_BLOCK_SIZE as u64;
    }
    Ok(())
}

fn scan_and_validate_tar_pass1(
    stream: &mut TarSeekStream<'_>,
    total_len: u64,
    ctrl: &OperationControl<'_>,
) -> Result<Pass1ScanResult, CryptError> {
    if total_len < (TAR_BLOCK_SIZE * 2) as u64 || !total_len.is_multiple_of(TAR_BLOCK_SIZE as u64) {
        return Err(CryptError::Format(
            "Decrypted payload is not a valid 512-byte aligned tar archive".into(),
        ));
    }

    let mut entries = Vec::new();
    let mut seen_files: HashSet<String> = HashSet::new();
    let mut seen_dirs: HashSet<String> = HashSet::new();
    let mut implicit_parents: HashSet<String> = HashSet::new();
    let mut pending_pax: Option<PaxOverride> = None;
    let mut file_count = 0usize;
    let mut total_file_bytes = 0u64;
    let mut offset = 0u64;
    let mut saw_eof = false;
    let mut hdr = [0u8; TAR_BLOCK_SIZE];

    while offset < total_len {
        if entries.len().is_multiple_of(128) {
            ctrl.check_cancelled()?;
        }
        stream.read_exact_bytes(&mut hdr)?;
        offset += TAR_BLOCK_SIZE as u64;

        if hdr == [0u8; TAR_BLOCK_SIZE] {
            if pending_pax.is_some() {
                return Err(CryptError::Format(
                    "Invalid tar archive: dangling PAX extended header before EOF".into(),
                ));
            }
            verify_remaining_zero_eof(stream, offset, total_len)?;
            saw_eof = true;
            break;
        }

        verify_ustar_header_magic_and_checksum(&hdr)?;
        let typeflag = hdr[156];

        if typeflag == b'x' {
            if pending_pax.is_some() {
                return Err(CryptError::Format(
                    "Invalid tar archive: consecutive PAX extended headers".into(),
                ));
            }
            let pax_len = parse_ustar_octal(&hdr[124..136], "PAX size")?;
            if pax_len == 0 || pax_len > MAX_PAX_HEADER_BYTES as u64 {
                return Err(CryptError::Format(format!(
                    "PAX extended header size ({} bytes) out of allowed bounds (1..={})",
                    pax_len, MAX_PAX_HEADER_BYTES
                )));
            }
            let padded_pax = round_up_512_u64(pax_len)?;
            let next_off =
                offset.checked_add(padded_pax).filter(|&end| end <= total_len).ok_or_else(
                    || CryptError::Format("Truncated PAX extended header payload".into()),
                )?;
            let mut pax_buf = vec![0u8; pax_len as usize];
            stream.read_exact_bytes(&mut pax_buf)?;
            if padded_pax > pax_len {
                stream.seek_to(next_off)?;
            }
            offset = next_off;
            pending_pax = Some(parse_pax_records(&pax_buf)?);
            continue;
        }

        let is_dir = match typeflag {
            b'0' | 0 => false,
            b'5' => true,
            other => {
                return Err(CryptError::Format(format!(
                    "Refusing forbidden tar entry: {} (0x{:02x}) — only regular files and directories are allowed",
                    forbidden_typeflag_desc(other),
                    other
                )));
            }
        };

        if hdr[157..257].iter().any(|&b| b != 0) {
            return Err(CryptError::Format(
                "Refusing tar entry with non-empty linkname field".into(),
            ));
        }

        let pax = pending_pax.take();
        let entry_size = match pax.as_ref().and_then(|p| p.size) {
            Some(s) => s,
            None => parse_ustar_octal(&hdr[124..136], "size")?,
        };
        if is_dir && entry_size != 0 {
            return Err(CryptError::Format(
                "Refusing directory tar entry with non-zero payload size".into(),
            ));
        }

        let raw_path = match pax.and_then(|p| p.path) {
            Some(p) => p,
            None => {
                let name = extract_ustar_cstr(&hdr[0..100], "name")?;
                let prefix = extract_ustar_cstr(&hdr[345..500], "prefix")?;
                if prefix.is_empty() {
                    name.to_string()
                } else {
                    format!("{}/{}", prefix, name)
                }
            }
        };
        let segments = validate_archive_rel_path(&raw_path, is_dir)?;
        if entries.len() >= MAX_ARCHIVE_ENTRIES {
            return Err(CryptError::Format(format!(
                "Archive exceeds maximum allowed entry count ({})",
                MAX_ARCHIVE_ENTRIES
            )));
        }

        register_validated_path(
            &segments,
            is_dir,
            &mut seen_files,
            &mut seen_dirs,
            &mut implicit_parents,
        )?;

        let data_offset = offset;
        let padded_data = round_up_512_u64(entry_size)?;
        let next_off = data_offset
            .checked_add(padded_data)
            .filter(|&end| end <= total_len)
            .ok_or_else(|| CryptError::Format("Truncated tar entry payload".into()))?;
        if padded_data > 0 {
            stream.seek_to(next_off)?;
        }
        offset = next_off;

        if !is_dir {
            file_count += 1;
            total_file_bytes = total_file_bytes.checked_add(entry_size).ok_or_else(|| {
                CryptError::Format("Archive total extracted size overflow".into())
            })?;
        }
        entries.push(ValidatedTarEntry { segments, is_dir, data_offset, size: entry_size });
    }

    if !saw_eof {
        return Err(CryptError::Format(
            "Truncated tar archive: missing end-of-archive zero blocks".into(),
        ));
    }
    if entries.is_empty() {
        return Err(CryptError::Format("Refusing to extract empty tar archive".into()));
    }
    let dir_count = seen_dirs.union(&implicit_parents).count();
    Ok(Pass1ScanResult { entries, file_count, dir_count, total_file_bytes })
}

fn register_validated_path(
    segments: &[String],
    is_dir: bool,
    seen_files: &mut HashSet<String>,
    seen_dirs: &mut HashSet<String>,
    implicit_parents: &mut HashSet<String>,
) -> Result<(), CryptError> {
    let mut prefix = String::new();
    for seg in &segments[..segments.len() - 1] {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        if seen_files.contains(&prefix) {
            return Err(CryptError::Format(format!(
                "Tar archive file-vs-directory collision at '{}'",
                sanitize_for_terminal(&prefix)
            )));
        }
        implicit_parents.insert(prefix.clone());
    }

    let key = segments.join("/");
    if is_dir {
        if seen_dirs.contains(&key) {
            return Err(CryptError::Format(format!(
                "Duplicate directory entry in tar archive: '{}'",
                sanitize_for_terminal(&key)
            )));
        }
        if seen_files.contains(&key) {
            return Err(CryptError::Format(format!(
                "Tar archive file-vs-directory collision at '{}'",
                sanitize_for_terminal(&key)
            )));
        }
        seen_dirs.insert(key);
    } else {
        if seen_files.contains(&key) {
            return Err(CryptError::Format(format!(
                "Duplicate file entry in tar archive: '{}'",
                sanitize_for_terminal(&key)
            )));
        }
        if seen_dirs.contains(&key) || implicit_parents.contains(&key) {
            return Err(CryptError::Format(format!(
                "Tar archive directory-vs-file collision at '{}'",
                sanitize_for_terminal(&key)
            )));
        }
        seen_files.insert(key);
    }
    Ok(())
}

fn collect_protected_inodes(protected_paths: &[&Path]) -> HashSet<(u64, u64)> {
    let mut inodes = HashSet::new();
    for p in protected_paths {
        if let Ok(m) = fs::metadata(p) {
            inodes.insert((m.dev(), m.ino()));
        }
    }
    inodes
}

fn preflight_extract_targets(
    extract_dir: &Path,
    entries: &[ValidatedTarEntry],
    protected_inodes: &HashSet<(u64, u64)>,
    force: bool,
) -> Result<(), CryptError> {
    preflight_extract_dir(extract_dir)?;

    // 若目标目录尚不存在，则内部无既有文件冲突，Pass 2 将直接新建 0700 目录并落盘
    if fs::symlink_metadata(extract_dir).is_err() {
        return Ok(());
    }

    let mut checked_ancestors: HashMap<PathBuf, bool> = HashMap::new();
    for entry in entries {
        let mut cur = extract_dir.to_path_buf();
        for seg in &entry.segments[..entry.segments.len() - 1] {
            cur.push(seg);
            if let Some(&exists) = checked_ancestors.get(&cur) {
                if !exists {
                    break;
                }
                continue;
            }
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    let ft = meta.file_type();
                    if ft.is_symlink() {
                        return Err(io::Error::new(
                            ErrorKind::InvalidInput,
                            format!(
                                "Refusing to traverse existing symlink during extraction: {}",
                                sanitize_for_terminal(&cur.display().to_string())
                            ),
                        )
                        .into());
                    }
                    if !ft.is_dir() {
                        return Err(io::Error::new(
                            ErrorKind::InvalidInput,
                            format!(
                                "Existing non-directory conflicts with archive directory: {}",
                                sanitize_for_terminal(&cur.display().to_string())
                            ),
                        )
                        .into());
                    }
                    checked_ancestors.insert(cur.clone(), true);
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    checked_ancestors.insert(cur.clone(), false);
                    break;
                }
                Err(e) => return Err(CryptError::Io(e)),
            }
        }

        // 若某祖先不存在，则叶子也必定不存在，无需进一步检查
        if entry.segments.len() > 1 {
            let mut parent_path = extract_dir.to_path_buf();
            let mut missing_parent = false;
            for seg in &entry.segments[..entry.segments.len() - 1] {
                parent_path.push(seg);
                if checked_ancestors.get(&parent_path) == Some(&false) {
                    missing_parent = true;
                    break;
                }
            }
            if missing_parent {
                continue;
            }
        }

        let target = entry.segments.iter().fold(extract_dir.to_path_buf(), |acc, s| acc.join(s));
        let meta = match fs::symlink_metadata(&target) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(CryptError::Io(e)),
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "Refusing to extract over symlink: {}",
                    sanitize_for_terminal(&target.display().to_string())
                ),
            )
            .into());
        }
        if entry.is_dir {
            if !ft.is_dir() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "Existing non-directory conflicts with archive directory: {}",
                        sanitize_for_terminal(&target.display().to_string())
                    ),
                )
                .into());
            }
        } else {
            if !ft.is_file() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "Existing non-regular file conflicts with archive file: {}",
                        sanitize_for_terminal(&target.display().to_string())
                    ),
                )
                .into());
            }
            if protected_inodes.contains(&(meta.dev(), meta.ino())) {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "Refusing to overwrite protected input/keystore file (same file inode): {}",
                        sanitize_for_terminal(&target.display().to_string())
                    ),
                )
                .into());
            }
            if !force {
                return Err(io::Error::new(
                    ErrorKind::AlreadyExists,
                    format!(
                        "Extraction target already exists: {} (use --force to overwrite)",
                        sanitize_for_terminal(&target.display().to_string())
                    ),
                )
                .into());
            }
            if meta.nlink() > 1 {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "Refusing to overwrite file with multiple hard links (nlink={}): {}",
                        meta.nlink(),
                        sanitize_for_terminal(&target.display().to_string())
                    ),
                )
                .into());
            }
        }
    }
    Ok(())
}

// ============================================================================
// Pass 2: Unix `openat(..., O_NOFOLLOW | O_DIRECTORY)` 严格解包与逆序回滚
// ============================================================================

struct OwnedDirFd(OwnedFd);

impl OwnedDirFd {
    fn as_raw_fd(&self) -> libc::c_int {
        self.0.as_raw_fd()
    }

    fn sync_best_effort(&self) {
        // SAFETY: `self.0` holds a valid open directory fd.
        unsafe {
            let _ = libc::fsync(self.as_raw_fd());
        }
    }
}

fn cstring_for_path(path: &Path) -> Result<CString, CryptError> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        CryptError::Io(io::Error::new(ErrorKind::InvalidInput, "Path contains interior NUL byte"))
    })
}

fn cstring_for_segment(seg: &str) -> Result<CString, CryptError> {
    CString::new(seg.as_bytes())
        .map_err(|_| CryptError::Format("Archive path segment contains interior NUL byte".into()))
}

fn open_or_create_root_dir(extract_dir: &Path) -> Result<(OwnedDirFd, bool), CryptError> {
    let (norm, _) = normalize_path_for_nofollow(extract_dir);
    let c_path = cstring_for_path(&norm)?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `c_path` is a valid NUL-terminated C string.
    let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if fd >= 0 {
        // SAFETY: `fd` was just returned by `open`.
        return Ok((OwnedDirFd(unsafe { OwnedFd::from_raw_fd(fd) }), false));
    }
    let err = io::Error::last_os_error();
    if err.kind() != ErrorKind::NotFound {
        let is_sym = err.raw_os_error() == Some(libc::ELOOP)
            || (err.raw_os_error() == Some(libc::ENOTDIR)
                && fs::symlink_metadata(&norm).is_ok_and(|m| m.file_type().is_symlink()));
        if is_sym {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "Refusing to extract into symlink directory: {}",
                    sanitize_for_terminal(&extract_dir.display().to_string())
                ),
            )
            .into());
        }
        return Err(CryptError::Io(err));
    }

    // SAFETY: `c_path` is a valid NUL-terminated C string; `0o700` creates owner-only dir.
    if unsafe { libc::mkdir(c_path.as_ptr(), 0o700 as libc::mode_t) } != 0 {
        return Err(CryptError::Io(io::Error::last_os_error()));
    }
    // SAFETY: open newly created dir with O_DIRECTORY | O_NOFOLLOW.
    let new_fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if new_fd < 0 {
        let open_err = io::Error::last_os_error();
        let _ = fs::remove_dir(&norm);
        return Err(CryptError::Io(open_err));
    }
    // SAFETY: `new_fd` is valid and owned.
    let owned = OwnedDirFd(unsafe { OwnedFd::from_raw_fd(new_fd) });
    // SAFETY: tighten newly created root directory to strict 0700 regardless of process umask.
    if unsafe { libc::fchmod(owned.as_raw_fd(), 0o700 as libc::mode_t) } != 0 {
        let ch_err = io::Error::last_os_error();
        drop(owned);
        let _ = fs::remove_dir(&norm);
        return Err(CryptError::Io(ch_err));
    }
    Ok((owned, true))
}

fn ensure_child_dir_at(parent: &OwnedDirFd, name: &str) -> Result<(OwnedDirFd, bool), CryptError> {
    let c_name = cstring_for_segment(name)?;
    // SAFETY: `parent` is a valid dir fd and `c_name` is a valid single-component C string.
    let mk_rc =
        unsafe { libc::mkdirat(parent.as_raw_fd(), c_name.as_ptr(), 0o700 as libc::mode_t) };
    let created = if mk_rc == 0 {
        true
    } else {
        let e = io::Error::last_os_error();
        if e.kind() == ErrorKind::AlreadyExists {
            false
        } else {
            return Err(CryptError::Io(e));
        }
    };

    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `parent` is a valid dir fd and `c_name` is a valid single-component C string.
    let child_fd = unsafe { libc::openat(parent.as_raw_fd(), c_name.as_ptr(), flags) };
    if child_fd < 0 {
        let e = io::Error::last_os_error();
        if created {
            // SAFETY: clean up newly created dir that failed to open before returning error.
            unsafe {
                let _ = libc::unlinkat(parent.as_raw_fd(), c_name.as_ptr(), libc::AT_REMOVEDIR);
            }
        }
        let is_sym = e.raw_os_error() == Some(libc::ELOOP)
            || (e.raw_os_error() == Some(libc::ENOTDIR) && is_symlink_at(parent, &c_name));
        if is_sym {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "Refusing to traverse symlink '{}' during extraction",
                    sanitize_for_terminal(name)
                ),
            )
            .into());
        }
        return Err(CryptError::Io(e));
    }
    // SAFETY: `child_fd` is newly opened and owned.
    let owned = OwnedDirFd(unsafe { OwnedFd::from_raw_fd(child_fd) });
    if created {
        // SAFETY: enforce strict 0700 on newly created subdirectory regardless of umask.
        if unsafe { libc::fchmod(owned.as_raw_fd(), 0o700 as libc::mode_t) } != 0 {
            let ch_err = io::Error::last_os_error();
            drop(owned);
            // SAFETY: clean up newly created dir that failed fchmod before returning error.
            unsafe {
                let _ = libc::unlinkat(parent.as_raw_fd(), c_name.as_ptr(), libc::AT_REMOVEDIR);
            }
            return Err(CryptError::Io(ch_err));
        }
    }
    Ok((owned, created))
}

fn open_existing_child_dir_at(parent: &OwnedDirFd, name: &str) -> Option<OwnedDirFd> {
    let c_name = CString::new(name.as_bytes()).ok()?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `parent` is valid and `c_name` is valid NUL-terminated.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), c_name.as_ptr(), flags) };
    if fd < 0 {
        None
    } else {
        // SAFETY: `fd` was returned by `openat`.
        Some(OwnedDirFd(unsafe { OwnedFd::from_raw_fd(fd) }))
    }
}

#[allow(clippy::unnecessary_cast)]
fn fstatat_nofollow_raw(parent: &OwnedDirFd, c_name: &CString) -> io::Result<libc::stat> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `parent` is a valid dir fd, `c_name` is valid C string, `st` is valid out pointer.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            c_name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstatat` succeeded.
    Ok(unsafe { st.assume_init() })
}

#[allow(clippy::unnecessary_cast)]
fn check_existing_file_at_for_force(
    parent: &OwnedDirFd,
    c_name: &CString,
    display_name: &str,
    protected_inodes: &HashSet<(u64, u64)>,
    created_file_inodes: &HashSet<(u64, u64)>,
) -> Result<(), CryptError> {
    let st = fstatat_nofollow_raw(parent, c_name)?;
    let dev_ino = (st.st_dev as u64, st.st_ino as u64);
    if created_file_inodes.contains(&dev_ino) {
        return Err(CryptError::Format(format!(
            "Archive entry '{}' collides with another file extracted in this archive (case-insensitive or Unicode-normalized filename collision)",
            sanitize_for_terminal(display_name)
        )));
    }
    let mode_type = (st.st_mode as u32) & (libc::S_IFMT as u32);
    if mode_type == (libc::S_IFLNK as u32) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "Refusing to overwrite symlink during extraction: {}",
                sanitize_for_terminal(display_name)
            ),
        )
        .into());
    }
    if mode_type != (libc::S_IFREG as u32) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "Refusing to overwrite non-regular file during extraction: {}",
                sanitize_for_terminal(display_name)
            ),
        )
        .into());
    }
    if (st.st_nlink as u64) > 1 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "Refusing to overwrite file with multiple hard links (nlink={}): {}",
                st.st_nlink,
                sanitize_for_terminal(display_name)
            ),
        )
        .into());
    }
    if protected_inodes.contains(&dev_ino) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "Refusing to overwrite protected input/keystore file (same file inode): {}",
                sanitize_for_terminal(display_name)
            ),
        )
        .into());
    }
    Ok(())
}

struct DirTempUnlinkGuard<'a> {
    parent: &'a OwnedDirFd,
    c_name: CString,
    armed: bool,
}

impl Drop for DirTempUnlinkGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            // SAFETY: `parent` is open for `'a` and `c_name` is NUL-terminated.
            unsafe {
                let _ = libc::unlinkat(self.parent.as_raw_fd(), self.c_name.as_ptr(), 0);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn stream_copy_exact_to_file(
    stream: &mut TarSeekStream<'_>,
    dst: &mut File,
    mut remaining: u64,
    copy_buf: &mut Zeroizing<Vec<u8>>,
    extracted_bytes: &mut u64,
    total_file_bytes: u64,
    ctrl: &mut OperationControl<'_>,
) -> Result<(), CryptError> {
    while remaining > 0 {
        ctrl.check_cancelled()?;
        let want = copy_buf.len().min(remaining.min(usize::MAX as u64) as usize);
        let n = stream.read_chunk(&mut copy_buf[..want])?;
        if n == 0 {
            return Err(CryptError::Format("Unexpected EOF while extracting tar entry".into()));
        }
        dst.write_all(&copy_buf[..n])?;
        remaining -= n as u64;
        *extracted_bytes = extracted_bytes.saturating_add(n as u64);
        ctrl.report(ProgressStage::Extracting, *extracted_bytes, total_file_bytes);
    }
    copy_buf.as_mut_slice().zeroize();
    Ok(())
}

struct ExtractionRollback {
    created_root: bool,
    created_files: Vec<Vec<String>>,
    created_dirs: Vec<Vec<String>>,
    recorded_dirs: HashSet<Vec<String>>,
    created_file_inodes: HashSet<(u64, u64)>,
}

impl ExtractionRollback {
    fn new(created_root: bool) -> Self {
        Self {
            created_root,
            created_files: Vec::new(),
            created_dirs: Vec::new(),
            recorded_dirs: HashSet::new(),
            created_file_inodes: HashSet::new(),
        }
    }

    fn record_dir(&mut self, segments: Vec<String>) {
        if self.recorded_dirs.insert(segments.clone()) {
            self.created_dirs.push(segments);
        }
    }

    fn record_file(&mut self, segments: Vec<String>) {
        self.created_files.push(segments);
    }

    fn record_file_inode(&mut self, dev_ino: (u64, u64)) {
        self.created_file_inodes.insert(dev_ino);
    }

    /// 逆序安全回滚所有本轮新创建的文件与子目录（全链路 `openat(..., O_NOFOLLOW | O_DIRECTORY)` + `unlinkat`）
    fn rollback(self, root_fd: OwnedDirFd, extract_dir: &Path) {
        for file_segs in self.created_files.into_iter().rev() {
            Self::unlink_rel_at(&root_fd, &file_segs, 0);
        }
        for dir_segs in self.created_dirs.into_iter().rev() {
            Self::unlink_rel_at(&root_fd, &dir_segs, libc::AT_REMOVEDIR);
        }
        drop(root_fd);
        if self.created_root {
            let _ = fs::remove_dir(extract_dir);
        }
    }

    fn unlink_rel_at(root_fd: &OwnedDirFd, segs: &[String], unlink_flags: libc::c_int) {
        if segs.is_empty() {
            return;
        }
        let mut cur_owned: Option<OwnedDirFd> = None;
        for seg in &segs[..segs.len() - 1] {
            let parent_ref = cur_owned.as_ref().unwrap_or(root_fd);
            match open_existing_child_dir_at(parent_ref, seg) {
                Some(next) => cur_owned = Some(next),
                None => return,
            }
        }
        let leaf_parent = cur_owned.as_ref().unwrap_or(root_fd);
        if let Ok(c_leaf) = CString::new(segs[segs.len() - 1].as_bytes()) {
            // SAFETY: `leaf_parent` is a valid dir fd and `c_leaf` is a single-component C string.
            unsafe {
                let _ = libc::unlinkat(leaf_parent.as_raw_fd(), c_leaf.as_ptr(), unlink_flags);
            }
        }
    }
}

fn traverse_parent_dirs(
    root_fd: &OwnedDirFd,
    parent_segs: &[String],
    rollback: &mut ExtractionRollback,
) -> Result<Option<OwnedDirFd>, CryptError> {
    let mut cur_owned: Option<OwnedDirFd> = None;
    let mut path_so_far: Vec<String> = Vec::with_capacity(parent_segs.len());
    for seg in parent_segs {
        path_so_far.push(seg.clone());
        let parent_ref = cur_owned.as_ref().unwrap_or(root_fd);
        let (next, created) = ensure_child_dir_at(parent_ref, seg)?;
        if created {
            rollback.record_dir(path_so_far.clone());
        }
        cur_owned = Some(next);
    }
    Ok(cur_owned)
}

#[allow(clippy::too_many_arguments)]
fn extract_single_file_at(
    parent_fd: &OwnedDirFd,
    entry: &ValidatedTarEntry,
    force: bool,
    protected_inodes: &HashSet<(u64, u64)>,
    stream: &mut TarSeekStream<'_>,
    copy_buf: &mut Zeroizing<Vec<u8>>,
    extracted_bytes: &mut u64,
    total_file_bytes: u64,
    rollback: &mut ExtractionRollback,
    ctrl: &mut OperationControl<'_>,
) -> Result<(), CryptError> {
    let leaf = &entry.segments[entry.segments.len() - 1];
    let c_leaf = cstring_for_segment(leaf)?;
    let create_flags = libc::O_WRONLY
        | libc::O_CREAT
        | libc::O_EXCL
        | libc::O_NOFOLLOW
        | libc::O_NONBLOCK
        | libc::O_CLOEXEC;

    // 优先独占创建全新 0600 文件
    // SAFETY: variadic `openat` passes mode as `libc::c_uint` (ABI-safe on macOS arm64 & Linux).
    let fd = unsafe {
        libc::openat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), create_flags, 0o600 as libc::c_uint)
    };
    if fd >= 0 {
        // SAFETY: `fd` was just returned by `openat`.
        let mut file = unsafe { File::from_raw_fd(fd) };
        rollback.record_file(entry.segments.clone());
        let fmeta = file.metadata()?;
        rollback.record_file_inode((fmeta.dev(), fmeta.ino()));
        // SAFETY: enforce strict 0600 regardless of process umask.
        if unsafe { libc::fchmod(file.as_raw_fd(), 0o600 as libc::mode_t) } != 0 {
            return Err(CryptError::Io(io::Error::last_os_error()));
        }
        stream.seek_to(entry.data_offset)?;
        stream_copy_exact_to_file(
            stream,
            &mut file,
            entry.size,
            copy_buf,
            extracted_bytes,
            total_file_bytes,
            ctrl,
        )?;
        file.sync_all()?;
        parent_fd.sync_best_effort();
        return Ok(());
    }

    let open_err = io::Error::last_os_error();
    let display_rel = entry.segments.join("/");
    if open_err.kind() == ErrorKind::AlreadyExists {
        // 拦截大小写不敏感 / Unicode NFC-NFD 规范化文件系统上的同归档内碰撞（无论是否开启 --force 均禁止静默覆写）
        #[allow(clippy::unnecessary_cast)]
        if let Ok(st) = fstatat_nofollow_raw(parent_fd, &c_leaf) {
            let dev_ino = (st.st_dev as u64, st.st_ino as u64);
            if rollback.created_file_inodes.contains(&dev_ino) {
                return Err(CryptError::Format(format!(
                    "Archive entry '{}' collides with another file extracted in this archive (case-insensitive or Unicode-normalized filename collision)",
                    sanitize_for_terminal(&display_rel)
                )));
            }
        }
    }
    if open_err.kind() != ErrorKind::AlreadyExists || !force {
        return Err(CryptError::Io(open_err));
    }

    // `--force` 覆盖既有文件：严格复核非符号链接/普通文件/nlink<=1/非受保护 inode/非本轮新建文件后，经同目录 0600 临时文件原子 renameat 替换
    check_existing_file_at_for_force(
        parent_fd,
        &c_leaf,
        &display_rel,
        protected_inodes,
        &rollback.created_file_inodes,
    )?;

    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    let tmp_name = format!(".yacrypt_ext_{}", hex::encode(rnd));
    let c_tmp = cstring_for_segment(&tmp_name)?;
    // SAFETY: variadic `openat` passes mode as `libc::c_uint`.
    let tmp_fd = unsafe {
        libc::openat(parent_fd.as_raw_fd(), c_tmp.as_ptr(), create_flags, 0o600 as libc::c_uint)
    };
    if tmp_fd < 0 {
        return Err(CryptError::Io(io::Error::last_os_error()));
    }
    let mut tmp_guard = DirTempUnlinkGuard { parent: parent_fd, c_name: c_tmp, armed: true };
    // SAFETY: `tmp_fd` was returned by `openat`.
    let mut tmp_file = unsafe { File::from_raw_fd(tmp_fd) };
    let tmp_meta = tmp_file.metadata()?;
    let tmp_dev_ino = (tmp_meta.dev(), tmp_meta.ino());
    // SAFETY: enforce strict 0600 regardless of umask.
    if unsafe { libc::fchmod(tmp_file.as_raw_fd(), 0o600 as libc::mode_t) } != 0 {
        return Err(CryptError::Io(io::Error::last_os_error()));
    }
    stream.seek_to(entry.data_offset)?;
    stream_copy_exact_to_file(
        stream,
        &mut tmp_file,
        entry.size,
        copy_buf,
        extracted_bytes,
        total_file_bytes,
        ctrl,
    )?;
    tmp_file.sync_all()?;
    drop(tmp_file);

    // 替换前再次复核目标未被竞态替换为符号链接或硬链接
    check_existing_file_at_for_force(
        parent_fd,
        &c_leaf,
        &display_rel,
        protected_inodes,
        &rollback.created_file_inodes,
    )?;
    // SAFETY: both `parent_fd` and C strings are valid.
    if unsafe {
        libc::renameat(
            parent_fd.as_raw_fd(),
            tmp_guard.c_name.as_ptr(),
            parent_fd.as_raw_fd(),
            c_leaf.as_ptr(),
        )
    } != 0
    {
        return Err(CryptError::Io(io::Error::last_os_error()));
    }
    tmp_guard.armed = false;
    rollback.record_file_inode(tmp_dev_ino);
    parent_fd.sync_best_effort();
    Ok(())
}

/// 两阶段 Verify-Before-Visible 安全解包入口（仅在密文全部通过 STREAM + CTX + 可选 Ed25519 验签后调用）：
/// - Pass 1（零落盘）：全量 USTAR/PAX/校验和/类型白名单/路径清洗/硬上限/冲突与目标预检；
/// - Pass 2（严格 `openat` 写入与逆序回滚）：逐级 `O_NOFOLLOW | O_DIRECTORY` 创建 `0700` 目录与 `0600` 文件。
pub(crate) fn extract_verified_tar_archive(
    source: VerifiedTarSource<'_>,
    extract_dir: &Path,
    protected_paths: &[&Path],
    force: bool,
    ctrl: &mut OperationControl<'_>,
) -> Result<ExtractOutcome, CryptError> {
    ctrl.check_cancelled()?;

    let (norm_extract_dir, _) = normalize_path_for_nofollow(extract_dir);

    let (mut stream, total_len) = match source {
        VerifiedTarSource::Memory(bytes) => {
            (TarSeekStream::Mem(Cursor::new(bytes)), bytes.len() as u64)
        }
        VerifiedTarSource::File { mut file, len } => {
            file.seek(SeekFrom::Start(0))?;
            (TarSeekStream::File(file), len)
        }
    };

    // Pass 1: 零落盘全量结构、安全边界与目标冲突校验
    let scan = scan_and_validate_tar_pass1(&mut stream, total_len, ctrl)?;
    let protected_inodes = collect_protected_inodes(protected_paths);
    preflight_extract_targets(&norm_extract_dir, &scan.entries, &protected_inodes, force)?;

    ctrl.check_cancelled()?;
    ctrl.report(ProgressStage::Extracting, 0, scan.total_file_bytes);

    // Pass 2: 严格 `openat` 落盘，失败或协作取消时逆序回滚所有新建文件与目录
    let (root_fd, created_root) = open_or_create_root_dir(&norm_extract_dir)?;
    let mut rollback = ExtractionRollback::new(created_root);
    let mut copy_buf = Zeroizing::new(vec![0u8; COPY_BUF_BYTES]);
    let mut extracted_bytes = 0u64;

    let pass2_res: Result<(), CryptError> = (|| {
        for entry in &scan.entries {
            ctrl.check_cancelled()?;
            let parent_owned = traverse_parent_dirs(
                &root_fd,
                &entry.segments[..entry.segments.len() - 1],
                &mut rollback,
            )?;
            let parent_ref = parent_owned.as_ref().unwrap_or(&root_fd);
            if entry.is_dir {
                let leaf = &entry.segments[entry.segments.len() - 1];
                let (_child, created) = ensure_child_dir_at(parent_ref, leaf)?;
                if created {
                    rollback.record_dir(entry.segments.clone());
                }
            } else {
                extract_single_file_at(
                    parent_ref,
                    entry,
                    force,
                    &protected_inodes,
                    &mut stream,
                    &mut copy_buf,
                    &mut extracted_bytes,
                    scan.total_file_bytes,
                    &mut rollback,
                    ctrl,
                )?;
            }
        }
        Ok(())
    })();

    if let Err(err) = pass2_res {
        rollback.rollback(root_fd, &norm_extract_dir);
        return Err(err);
    }

    root_fd.sync_best_effort();
    ctrl.report(ProgressStage::Extracting, scan.total_file_bytes, scan.total_file_bytes);
    Ok(ExtractOutcome {
        extract_dir: norm_extract_dir,
        file_count: scan.file_count,
        dir_count: scan.dir_count,
        total_bytes: scan.total_file_bytes,
        verified_signer_fingerprint: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "yacrypt_archive_{}_{}_{}",
            tag,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct RawTarSpec<'a> {
        name: &'a str,
        typeflag: u8,
        data: &'a [u8],
        linkname: Option<&'a str>,
        pax: Option<Vec<u8>>,
    }

    fn build_raw_tar(entries: Vec<RawTarSpec<'_>>) -> Vec<u8> {
        let mut out = Vec::new();
        for (idx, spec) in entries.into_iter().enumerate() {
            let RawTarSpec { name, typeflag, data, linkname, pax } = spec;
            if let Some(pax_bytes) = pax {
                let pax_hdr = build_ustar_block(
                    &format!("PaxHeaders.0/t_{}", idx),
                    0o600,
                    pax_bytes.len() as u64,
                    b'x',
                )
                .unwrap();
                out.extend_from_slice(&pax_hdr);
                out.extend_from_slice(&pax_bytes);
                let pad = round_up_512_usize(pax_bytes.len()) - pax_bytes.len();
                out.resize(out.len() + pad, 0);
            }
            let mut hdr = [0u8; TAR_BLOCK_SIZE];
            let name_bytes = name.as_bytes();
            let copy_len = name_bytes.len().min(100);
            hdr[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
            write_octal_field(&mut hdr[100..108], if typeflag == b'5' { 0o700 } else { 0o600 })
                .unwrap();
            write_octal_field(&mut hdr[108..116], 0).unwrap();
            write_octal_field(&mut hdr[116..124], 0).unwrap();
            write_octal_field(&mut hdr[124..136], data.len() as u64).unwrap();
            write_octal_field(&mut hdr[136..148], 0).unwrap();
            hdr[148..156].fill(b' ');
            hdr[156] = typeflag;
            if let Some(link) = linkname {
                let lb = link.as_bytes();
                hdr[157..157 + lb.len().min(100)].copy_from_slice(&lb[..lb.len().min(100)]);
            }
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            write_octal_field(&mut hdr[329..337], 0).unwrap();
            write_octal_field(&mut hdr[337..345], 0).unwrap();
            let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
            let chk = format!("{:06o}\0 ", sum);
            hdr[148..156].copy_from_slice(chk.as_bytes());
            out.extend_from_slice(&hdr);
            out.extend_from_slice(data);
            let pad = round_up_512_usize(data.len()) - data.len();
            out.resize(out.len() + pad, 0);
        }
        out.resize(out.len() + TAR_BLOCK_SIZE * 2, 0);
        out
    }

    #[test]
    fn archive_roundtrip_unicode_long_paths_hidden_empty_dir_and_sanitized_headers() {
        let root = temp_dir("roundtrip");
        let src = root.join("project");
        let nested = src.join("子目录_日本語").join("a".repeat(80));
        let empty_sub = src.join("empty_sub");
        fs::create_dir_all(&nested).unwrap();
        fs::create_dir_all(&empty_sub).unwrap();
        fs::write(src.join(".env"), b"SECRET=1\n").unwrap();
        fs::write(src.join("empty.bin"), b"").unwrap();
        let long_file = nested.join(format!("{}_报表.txt", "x".repeat(60)));
        let big_payload: Vec<u8> = (0..150_000).map(|i| ((i * 31) % 251) as u8).collect();
        fs::write(&long_file, &big_payload).unwrap();

        let plan = ArchivePlan::prepare(&[&src], false).unwrap();
        assert_eq!(plan.stats().file_count, 3);
        assert_eq!(plan.stats().hidden_file_count, 1);
        assert_eq!(plan.stats().dir_count, 4); // project, empty_sub, 子目录_日本語, a*80
        assert!(plan.stats().skipped_special.is_empty());

        // Stream via TarArchiveReader in small odd-sized chunks to exercise every state transition
        let mut reader = plan.open_reader();
        let mut tar_bytes = Vec::new();
        let mut chunk = [0u8; 777];
        loop {
            let n = reader.read(&mut chunk).unwrap();
            if n == 0 {
                break;
            }
            tar_bytes.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(tar_bytes.len() as u64, plan.stats().total_tar_bytes);

        // Verify USTAR header metadata sanitization on first header (`project/`)
        assert_ustar_sanitized_dir_header(&tar_bytes);

        // Extract from Memory source & File-backed source (>128 MiB path)
        let out_mem = root.join("extracted_mem");
        let mut ctrl = OperationControl::none();
        let res = extract_verified_tar_archive(
            VerifiedTarSource::Memory(&tar_bytes),
            &out_mem,
            &[],
            false,
            &mut ctrl,
        )
        .unwrap();
        assert_eq!(res.file_count, 3);
        assert_eq!(res.dir_count, 4);
        assert_eq!(res.total_bytes, (big_payload.len() + 9) as u64);
        assert_extracted_project_tree(&out_mem, &big_payload);

        let staged_path = root.join("staged.tar");
        fs::write(&staged_path, &tar_bytes).unwrap();
        let staged_file = File::open(&staged_path).unwrap();
        let out_file = root.join("extracted_file");
        let res_file = extract_verified_tar_archive(
            VerifiedTarSource::File { file: staged_file, len: tar_bytes.len() as u64 },
            &out_file,
            &[],
            false,
            &mut ctrl,
        )
        .unwrap();
        assert_eq!(res_file.file_count, 3);
        assert_extracted_project_tree(&out_file, &big_payload);

        assert_system_tar_lists_entries(&tar_bytes);

        let _ = fs::remove_dir_all(&root);
    }

    fn assert_ustar_sanitized_dir_header(tar_bytes: &[u8]) {
        assert_eq!(&tar_bytes[100..108], b"0000700\0");
        assert_eq!(&tar_bytes[108..116], b"0000000\0");
        assert_eq!(&tar_bytes[116..124], b"0000000\0");
        assert_eq!(&tar_bytes[136..148], b"00000000000\0");
        assert_eq!(&tar_bytes[265..297], &[0u8; 32]);
        assert_eq!(&tar_bytes[297..329], &[0u8; 32]);
    }

    fn assert_extracted_project_tree(out_root: &Path, big_payload: &[u8]) {
        assert_eq!(fs::metadata(out_root).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(
            fs::metadata(out_root.join("project/empty_sub")).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let restored_env = out_root.join("project/.env");
        assert_eq!(fs::read(&restored_env).unwrap(), b"SECRET=1\n");
        assert_eq!(fs::metadata(&restored_env).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(out_root.join("project/empty.bin")).unwrap(), b"");
        let restored_long = out_root
            .join("project")
            .join("子目录_日本語")
            .join("a".repeat(80))
            .join(format!("{}_报表.txt", "x".repeat(60)));
        assert_eq!(fs::read(&restored_long).unwrap(), big_payload);
        assert_eq!(fs::metadata(&restored_long).unwrap().permissions().mode() & 0o777, 0o600);
    }

    fn assert_system_tar_lists_entries(tar_bytes: &[u8]) {
        if !Path::new("/usr/bin/tar").exists() {
            return;
        }
        let mut child = std::process::Command::new("/usr/bin/tar")
            .args(["-tf", "-"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(tar_bytes).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "system tar failed to list our PAX/USTAR stream: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let listing = String::from_utf8_lossy(&output.stdout);
        assert!(listing.contains("project/.env"), "tar listing:\n{}", listing);
        assert!(listing.contains("empty_sub"), "tar listing:\n{}", listing);
    }

    #[test]
    fn pax_size_header_supports_over_8_gib_files() {
        let nine_gib: u64 = 9 * 1024 * 1024 * 1024 + 123;
        let hdr_bytes = build_entry_headers("huge.bin", false, nine_gib, 0).unwrap();
        assert!(hdr_bytes.len() >= 1536); // PAX hdr + PAX body(512) + USTAR hdr(512)
                                          // First block must be PAX 'x'
        assert_eq!(hdr_bytes[156], b'x');
        let pax_len = parse_ustar_octal(&hdr_bytes[124..136], "pax").unwrap() as usize;
        let pax = parse_pax_records(&hdr_bytes[512..512 + pax_len]).unwrap();
        assert_eq!(pax.size, Some(nine_gib));
        assert_eq!(pax.path, None); // ASCII <= 100 bytes needs only size in PAX
    }

    #[test]
    fn special_files_fail_closed_by_default_and_skip_when_opted_in() {
        let root = temp_dir("special");
        let dir = root.join("src");
        fs::create_dir_all(&dir).unwrap();
        let regular = dir.join("ok.txt");
        fs::write(&regular, b"hello").unwrap();
        let link = dir.join("bad_link");
        std::os::unix::fs::symlink(&regular, &link).unwrap();

        let fifo = dir.join("pipe.fifo");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        // Fail-Closed by default
        let err = ArchivePlan::prepare(&[&dir], false).unwrap_err();
        assert!(err.to_string().contains("--skip-special"), "err: {}", err);

        // Opt-in skip_special records both symlink and FIFO and archives ok.txt
        let plan = ArchivePlan::prepare(&[&dir], true).unwrap();
        assert_eq!(plan.stats().file_count, 1);
        assert_eq!(plan.stats().skipped_special.len(), 2);
        assert!(plan.stats().skipped_special.iter().any(|s| s.kind == "symlink"));
        assert!(plan.stats().skipped_special.iter().any(|s| s.kind.contains("FIFO")));

        // Directory with ONLY special files is still rejected as empty archive under skip_special
        let only_special = root.join("only_special");
        fs::create_dir_all(&only_special).unwrap();
        std::os::unix::fs::symlink(&regular, only_special.join("only_link")).unwrap();
        assert!(ArchivePlan::prepare(&[&only_special], true)
            .unwrap_err()
            .to_string()
            .contains("empty"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn plan_rejects_basename_collisions_empty_dir_and_output_inside_input() {
        let root = temp_dir("plan_guards");
        let d1 = root.join("d1");
        let d2 = root.join("d2");
        let empty = root.join("empty");
        fs::create_dir_all(&d1).unwrap();
        fs::create_dir_all(&d2).unwrap();
        fs::create_dir_all(&empty).unwrap();
        fs::write(d1.join("dup.txt"), b"1").unwrap();
        fs::write(d2.join("dup.txt"), b"2").unwrap();

        // Top-level basename collision
        let err_dup =
            ArchivePlan::prepare(&[d1.join("dup.txt"), d2.join("dup.txt")], false).unwrap_err();
        assert!(err_dup.to_string().contains("collision"), "err: {}", err_dup);

        // Empty directory
        let err_empty = ArchivePlan::prepare(&[&empty], false).unwrap_err();
        assert!(err_empty.to_string().contains("empty"), "err: {}", err_empty);

        // Output inside input directory
        let plan = ArchivePlan::prepare(&[&d1], false).unwrap();
        let nested_out = d1.join("out.pubenc");
        let err_inside = plan.check_output_path(&nested_out, &[], false).unwrap_err();
        assert!(err_inside.to_string().contains("inside input directory"), "err: {}", err_inside);

        // Default output path for single dir is in parent dir (outside d1)
        let def_out = plan.default_output_path("pubenc");
        assert_eq!(def_out.parent(), Some(root.as_path()));
        plan.check_output_path(&def_out, &[], false).unwrap();

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn tar_reader_aborts_on_concurrent_size_mutation() {
        let root = temp_dir("toctou_size");
        let src = root.join("dir");
        fs::create_dir_all(&src).unwrap();
        let f = src.join("mutating.bin");
        fs::write(&f, b"1234567890").unwrap();

        // 1. Mutate before TarArchiveReader opens file
        let plan = ArchivePlan::prepare(&[&src], false).unwrap();
        fs::write(&f, b"1234567890_GROWN").unwrap();
        let mut reader = plan.open_reader();
        let mut sink = Vec::new();
        let err = reader.read_to_end(&mut sink).unwrap_err();
        assert!(err.to_string().contains("changed size"), "err: {}", err);

        // 2. Mutate after TarArchiveReader opens file (shrink via truncate mid-stream)
        fs::write(&f, vec![b'A'; 4096]).unwrap();
        let plan2 = ArchivePlan::prepare(&[&src], false).unwrap();
        let mut reader2 = plan2.open_reader();
        let mut buf = [0u8; 1024]; // reads dir header(512) + file header(512)
        reader2.read_exact(&mut buf).unwrap();
        let mut part = [0u8; 512];
        reader2.read_exact(&mut part).unwrap(); // file is now open & partially read
        fs::OpenOptions::new().write(true).open(&f).unwrap().set_len(600).unwrap();
        let mut rest = Vec::new();
        let err2 = reader2.read_to_end(&mut rest).unwrap_err();
        assert!(err2.to_string().contains("shrank"), "err: {}", err2);

        // 3. Mutate after TarArchiveReader opens file (grow mid-stream)
        fs::write(&f, vec![b'B'; 1024]).unwrap();
        let plan3 = ArchivePlan::prepare(&[&src], false).unwrap();
        let mut reader3 = plan3.open_reader();
        reader3.read_exact(&mut buf).unwrap();
        reader3.read_exact(&mut part).unwrap();
        fs::OpenOptions::new().append(true).open(&f).unwrap().write_all(b"EXTRA").unwrap();
        let mut rest3 = Vec::new();
        let err3 = reader3.read_to_end(&mut rest3).unwrap_err();
        assert!(err3.to_string().contains("grew"), "err: {}", err3);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pass1_rejects_traversal_symlinks_hardlinks_devices_collisions_and_caps_with_zero_writes() {
        let root = temp_dir("pass1_attacks");
        let mut ctrl = OperationControl::none();

        let s =
            |name, typeflag, data| RawTarSpec { name, typeflag, data, linkname: None, pax: None };
        let bad_cases: Vec<(&str, Vec<u8>)> = vec![
            ("abs path", build_raw_tar(vec![s("/etc/passwd", b'0', b"x")])),
            ("dotdot", build_raw_tar(vec![s("a/../b.txt", b'0', b"x")])),
            ("dot seg", build_raw_tar(vec![s("./b.txt", b'0', b"x")])),
            ("backslash", build_raw_tar(vec![s("a\\b.txt", b'0', b"x")])),
            ("drive prefix", build_raw_tar(vec![s("C:evil.txt", b'0', b"x")])),
            (
                "bidi pax",
                build_raw_tar(vec![RawTarSpec {
                    name: "fallback",
                    typeflag: b'0',
                    data: b"x",
                    linkname: None,
                    pax: Some(format_pax_record("path", "evil_\u{202E}txt.sh").into_bytes()),
                }]),
            ),
            (
                "symlink entry",
                build_raw_tar(vec![RawTarSpec {
                    name: "lnk",
                    typeflag: b'2',
                    data: b"",
                    linkname: Some("/etc/passwd"),
                    pax: None,
                }]),
            ),
            (
                "hardlink entry",
                build_raw_tar(vec![RawTarSpec {
                    name: "hlnk",
                    typeflag: b'1',
                    data: b"",
                    linkname: Some("a.txt"),
                    pax: None,
                }]),
            ),
            ("fifo entry", build_raw_tar(vec![s("pipe", b'6', b"")])),
            ("char device", build_raw_tar(vec![s("devc", b'3', b"")])),
            ("block device", build_raw_tar(vec![s("devb", b'4', b"")])),
            ("global pax", build_raw_tar(vec![s("g", b'g', b"10 a=b\n")])),
            ("gnu longname", build_raw_tar(vec![s("././@LongLink", b'L', b"foo\0")])),
            ("dup file", build_raw_tar(vec![s("a.txt", b'0', b"1"), s("a.txt", b'0', b"2")])),
            ("file vs dir", build_raw_tar(vec![s("a", b'0', b"1"), s("a/b.txt", b'0', b"2")])),
            ("dir vs file", build_raw_tar(vec![s("a/", b'5', b""), s("a", b'0', b"2")])),
            (
                "depth > 64",
                build_raw_tar(vec![RawTarSpec {
                    name: "fallback",
                    typeflag: b'0',
                    data: b"x",
                    linkname: None,
                    pax: Some(
                        format_pax_record("path", &format!("{}f", "d/".repeat(65))).into_bytes(),
                    ),
                }]),
            ),
            ("non-tar bytes", vec![b'X'; 2048]),
        ];

        for (label, tar_data) in bad_cases {
            let target =
                root.join(format!("out_{}", label.replace(|c: char| !c.is_alphanumeric(), "_")));
            let res = extract_verified_tar_archive(
                VerifiedTarSource::Memory(&tar_data),
                &target,
                &[],
                false,
                &mut ctrl,
            );
            assert!(res.is_err(), "attack case '{}' MUST be rejected", label);
            assert!(
                !target.exists(),
                "Pass 1 failure for '{}' must leave zero disk writes (dir {:?} created!)",
                label,
                target
            );
        }

        // Corrupted checksum & truncated EOF & non-zero trailing garbage
        let valid_tar = build_raw_tar(vec![s("good.txt", b'0', b"hello")]);
        let mut bad_chk = valid_tar.clone();
        bad_chk[0] = b'z';
        let t_chk = root.join("t_chk");
        assert!(extract_verified_tar_archive(
            VerifiedTarSource::Memory(&bad_chk),
            &t_chk,
            &[],
            false,
            &mut ctrl,
        )
        .is_err());
        assert!(!t_chk.exists());

        let trunc = valid_tar[..valid_tar.len() - 512].to_vec();
        let t_trunc = root.join("t_trunc");
        assert!(extract_verified_tar_archive(
            VerifiedTarSource::Memory(&trunc),
            &t_trunc,
            &[],
            false,
            &mut ctrl,
        )
        .is_err());
        assert!(!t_trunc.exists());

        let mut trailing = valid_tar.clone();
        trailing.extend_from_slice(&[0xFFu8; 512]);
        let t_trail = root.join("t_trail");
        assert!(extract_verified_tar_archive(
            VerifiedTarSource::Memory(&trailing),
            &t_trail,
            &[],
            false,
            &mut ctrl,
        )
        .is_err());
        assert!(!t_trail.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn extract_rejects_symlink_target_protected_inode_and_multi_hardlink_force_and_rolls_back_on_cancel(
    ) {
        let root = temp_dir("pass2_guards");
        let b1 = vec![b'1'; 128 * 1024];
        let b2 = vec![b'2'; 128 * 1024];
        let tar = build_raw_tar(vec![
            RawTarSpec { name: "dir/", typeflag: b'5', data: b"", linkname: None, pax: None },
            RawTarSpec {
                name: "dir/first.txt",
                typeflag: b'0',
                data: &b1,
                linkname: None,
                pax: None,
            },
            RawTarSpec {
                name: "dir/second.txt",
                typeflag: b'0',
                data: &b2,
                linkname: None,
                pax: None,
            },
        ]);
        let mut ctrl = OperationControl::none();

        // 1. Refuse symlink target directory
        let real_dir = root.join("real_dir");
        fs::create_dir_all(&real_dir).unwrap();
        let sym_dir = root.join("sym_dir");
        std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
        assert!(extract_verified_tar_archive(
            VerifiedTarSource::Memory(&tar),
            &sym_dir,
            &[],
            false,
            &mut ctrl,
        )
        .is_err());
        assert!(!real_dir.join("dir").exists());

        // 2. Refuse overwriting protected file inode even under force=true
        let prot_dir = root.join("prot_dir");
        fs::create_dir_all(prot_dir.join("dir")).unwrap();
        let protected_file = prot_dir.join("dir/first.txt");
        fs::write(&protected_file, b"KEEP_ME_KEYSTORE").unwrap();
        let err_prot = extract_verified_tar_archive(
            VerifiedTarSource::Memory(&tar),
            &prot_dir,
            &[protected_file.as_path()],
            true,
            &mut ctrl,
        )
        .unwrap_err();
        assert!(err_prot.to_string().contains("same file inode"), "err: {}", err_prot);
        assert_eq!(fs::read(&protected_file).unwrap(), b"KEEP_ME_KEYSTORE");

        // 3. Refuse overwriting multi-hardlink file under force=true
        let hl_dir = root.join("hl_dir");
        fs::create_dir_all(hl_dir.join("dir")).unwrap();
        let hl_a = hl_dir.join("dir/first.txt");
        let hl_b = root.join("other_link.txt");
        fs::write(&hl_a, b"HARDLINKED").unwrap();
        fs::hard_link(&hl_a, &hl_b).unwrap();
        let err_hl = extract_verified_tar_archive(
            VerifiedTarSource::Memory(&tar),
            &hl_dir,
            &[],
            true,
            &mut ctrl,
        )
        .unwrap_err();
        assert!(err_hl.to_string().contains("hard links"), "err: {}", err_hl);
        assert_eq!(fs::read(&hl_a).unwrap(), b"HARDLINKED");

        // 4. Cooperative cancel mid-extraction triggers full reverse rollback of created files & root dir
        let cancel = AtomicBool::new(false);
        let cancel_target = root.join("cancel_extract");
        let mut on_prog = |ev: crate::progress::ProgressUpdate| {
            if ev.stage == ProgressStage::Extracting && ev.processed_bytes >= 64 * 1024 {
                cancel.store(true, Ordering::SeqCst);
            }
        };
        let mut cancel_ctrl = OperationControl::new(Some(&cancel), Some(&mut on_prog));
        let err_cancel = extract_verified_tar_archive(
            VerifiedTarSource::Memory(&tar),
            &cancel_target,
            &[],
            false,
            &mut cancel_ctrl,
        )
        .unwrap_err();
        assert!(matches!(err_cancel, CryptError::Cancelled(_)));
        assert!(
            !cancel_target.exists(),
            "mid-extraction cancel must roll back created files and newly created extract dir"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn extra_security_edges_pax_caps_intermediate_symlink_and_swap_to_symlink_toctou() {
        let root = temp_dir("extra_edges");
        let mut ctrl = OperationControl::none();

        // 1. PAX header > 64 KiB and path > 4096 B MUST be rejected in Pass 1 with zero writes
        let huge_pax_payload = vec![b'a'; MAX_PAX_HEADER_BYTES + 16];
        let huge_pax_tar = build_raw_tar(vec![RawTarSpec {
            name: "fallback",
            typeflag: b'0',
            data: b"x",
            linkname: None,
            pax: Some(huge_pax_payload),
        }]);
        let t_huge_pax = root.join("t_huge_pax");
        assert!(extract_verified_tar_archive(
            VerifiedTarSource::Memory(&huge_pax_tar),
            &t_huge_pax,
            &[],
            false,
            &mut ctrl,
        )
        .is_err());
        assert!(!t_huge_pax.exists());

        let long_path = format!("{}f", "seg/".repeat(1025)); // 4101 bytes > 4096
        let long_path_tar = build_raw_tar(vec![RawTarSpec {
            name: "fallback",
            typeflag: b'0',
            data: b"x",
            linkname: None,
            pax: Some(format_pax_record("path", &long_path).into_bytes()),
        }]);
        let t_long_path = root.join("t_long_path");
        assert!(extract_verified_tar_archive(
            VerifiedTarSource::Memory(&long_path_tar),
            &t_long_path,
            &[],
            false,
            &mut ctrl,
        )
        .is_err());
        assert!(!t_long_path.exists());

        // 2. Existing intermediate symlink directory inside extract_dir MUST be rejected even under force=true
        let outside = root.join("outside_victim");
        fs::create_dir_all(&outside).unwrap();
        let ext_base = root.join("ext_with_inter_link");
        fs::create_dir_all(&ext_base).unwrap();
        std::os::unix::fs::symlink(&outside, ext_base.join("sub")).unwrap();
        let nested_tar = build_raw_tar(vec![
            RawTarSpec { name: "sub/", typeflag: b'5', data: b"", linkname: None, pax: None },
            RawTarSpec {
                name: "sub/escape.txt",
                typeflag: b'0',
                data: b"pwned",
                linkname: None,
                pax: None,
            },
        ]);
        assert!(extract_verified_tar_archive(
            VerifiedTarSource::Memory(&nested_tar),
            &ext_base,
            &[],
            true,
            &mut ctrl,
        )
        .is_err());
        assert!(!outside.join("escape.txt").exists());

        // 3. Swapping planned regular file to a symlink before TarArchiveReader opens it aborts via O_NOFOLLOW
        let src = root.join("swap_src");
        fs::create_dir_all(&src).unwrap();
        let target_f = src.join("victim.txt");
        let other_f = root.join("secret_outside.txt");
        fs::write(&target_f, b"original").unwrap();
        fs::write(&other_f, b"outside!").unwrap();
        let plan = ArchivePlan::prepare(&[&src], false).unwrap();
        fs::remove_file(&target_f).unwrap();
        std::os::unix::fs::symlink(&other_f, &target_f).unwrap();
        let mut reader = plan.open_reader();
        let mut sink = Vec::new();
        assert!(reader.read_to_end(&mut sink).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn trailing_slash_and_dot_on_symlink_inputs_and_extract_dir_are_rejected() {
        let root = temp_dir("trailing_slash_symlink");
        let victim_dir = root.join("victim_dir");
        fs::create_dir_all(&victim_dir).unwrap();
        fs::write(victim_dir.join("secret.txt"), b"TOP_SECRET").unwrap();

        let sym_dir = root.join("sym_dir");
        std::os::unix::fs::symlink(&victim_dir, &sym_dir).unwrap();
        let dangling_sym = root.join("dangling_sym");
        std::os::unix::fs::symlink(root.join("missing_target"), &dangling_sym).unwrap();

        // 1. ArchivePlan::is_archive_inputs & prepare MUST reject sym_dir/, sym_dir/., sym_dir///, dangling_sym/
        for suffix in ["", "/", "///", "/.", "/./"] {
            let p = PathBuf::from(format!("{}{}", sym_dir.display(), suffix));
            assert!(
                ArchivePlan::is_archive_inputs(&[&p]),
                "sym_dir with suffix '{}' must route to archive fail-closed check",
                suffix
            );
            let err = ArchivePlan::prepare(&[&p], false).unwrap_err();
            assert!(
                err.to_string().contains("symlink"),
                "expected symlink error for '{}', got: {}",
                p.display(),
                err
            );
        }
        let dangling_slash = PathBuf::from(format!("{}/", dangling_sym.display()));
        assert!(ArchivePlan::is_archive_inputs(&[&dangling_slash]));
        assert!(ArchivePlan::prepare(&[&dangling_slash], false)
            .unwrap_err()
            .to_string()
            .contains("symlink"));

        // Regular file with trailing slash in multi-input must fail instead of silently archiving
        let reg_file = root.join("plain.txt");
        let other_file = root.join("other.txt");
        fs::write(&reg_file, b"ok").unwrap();
        fs::write(&other_file, b"ok2").unwrap();
        let reg_slash = PathBuf::from(format!("{}/", reg_file.display()));
        assert!(ArchivePlan::prepare(&[&reg_slash, &other_file], false)
            .unwrap_err()
            .to_string()
            .contains("not a directory"));

        // 2. preflight_extract_dir & extract_verified_tar_archive MUST reject sym_extract/, sym_extract/., dangling_sym/
        let ext_victim = root.join("ext_victim");
        fs::create_dir_all(&ext_victim).unwrap();
        let sym_ext = root.join("sym_ext");
        std::os::unix::fs::symlink(&ext_victim, &sym_ext).unwrap();
        let tar = build_raw_tar(vec![RawTarSpec {
            name: "pwn.txt",
            typeflag: b'0',
            data: b"escaped",
            linkname: None,
            pax: None,
        }]);
        let mut ctrl = OperationControl::none();
        for suffix in ["", "/", "///", "/.", "/./"] {
            let target = PathBuf::from(format!("{}{}", sym_ext.display(), suffix));
            let err_pre = preflight_extract_dir(&target).unwrap_err();
            assert!(
                err_pre.to_string().contains("symlink"),
                "preflight must reject '{}' as symlink, got: {}",
                target.display(),
                err_pre
            );
            let err_ext = extract_verified_tar_archive(
                VerifiedTarSource::Memory(&tar),
                &target,
                &[],
                true,
                &mut ctrl,
            )
            .unwrap_err();
            assert!(
                err_ext.to_string().contains("symlink"),
                "extract must reject '{}' as symlink, got: {}",
                target.display(),
                err_ext
            );
        }
        assert!(
            !ext_victim.join("pwn.txt").exists(),
            "zero bytes may be written through symlink target with trailing slash"
        );
        assert!(preflight_extract_dir(&dangling_slash)
            .unwrap_err()
            .to_string()
            .contains("symlink"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn tar_reader_blocks_intermediate_dir_symlink_swap_and_same_size_inode_swap() {
        let root = temp_dir("toctou_openat");
        let src = root.join("src");
        let sub = src.join("sub");
        let outside = root.join("outside_secret");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(sub.join("data.txt"), b"ORIGINAL_16BYTES").unwrap();
        fs::write(outside.join("data.txt"), b"EXFILTRATED_DATA").unwrap();

        // 1. Intermediate directory swapped for symlink pointing to same-size file -> blocked via openat(O_NOFOLLOW|O_DIRECTORY)
        let plan = ArchivePlan::prepare(&[&src], false).unwrap();
        fs::rename(&sub, root.join("sub_backup")).unwrap();
        std::os::unix::fs::symlink(&outside, &sub).unwrap();
        let mut reader = plan.open_reader();
        let mut buf = Vec::new();
        let err = reader.read_to_end(&mut buf).unwrap_err();
        assert!(
            err.to_string().contains("symlink"),
            "expected intermediate symlink swap error, got: {}",
            err
        );

        // Restore real sub dir and verify same-size regular file inode swap is also caught
        fs::remove_file(&sub).unwrap();
        fs::rename(root.join("sub_backup"), &sub).unwrap();
        let plan2 = ArchivePlan::prepare(&[&src], false).unwrap();
        let replacement = root.join("replacement.txt");
        fs::write(&replacement, b"REPLACED_16BYTES").unwrap();
        fs::rename(&replacement, sub.join("data.txt")).unwrap();
        let mut reader2 = plan2.open_reader();
        let mut buf2 = Vec::new();
        let err2 = reader2.read_to_end(&mut buf2).unwrap_err();
        assert!(
            err2.to_string().contains("inode mismatch"),
            "expected inode mismatch on same-size file swap, got: {}",
            err2
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn extract_rejects_same_archive_case_collision_under_force_and_preserves_preexisting_dir_on_cancel(
    ) {
        let root = temp_dir("case_and_preexisting");
        let mut ctrl = OperationControl::none();

        // Detect whether temp filesystem is case-insensitive (e.g. default macOS APFS)
        let probe_a = root.join("CaseProbe.tmp");
        let probe_b = root.join("caseprobe.tmp");
        fs::write(&probe_a, b"x").unwrap();
        let is_case_insensitive = match (fs::metadata(&probe_a), fs::metadata(&probe_b)) {
            (Ok(ma), Ok(mb)) => (ma.dev(), ma.ino()) == (mb.dev(), mb.ino()),
            _ => false,
        };

        if is_case_insensitive {
            let tar_case = build_raw_tar(vec![
                RawTarSpec {
                    name: "Note.txt",
                    typeflag: b'0',
                    data: b"FIRST_CONTENT",
                    linkname: None,
                    pax: None,
                },
                RawTarSpec {
                    name: "note.txt",
                    typeflag: b'0',
                    data: b"SECOND_CLOBBER",
                    linkname: None,
                    pax: None,
                },
            ]);
            let ext_case = root.join("ext_case");
            let err = extract_verified_tar_archive(
                VerifiedTarSource::Memory(&tar_case),
                &ext_case,
                &[],
                true, // even with --force, same-archive collision MUST NOT clobber!
                &mut ctrl,
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("collides with another file extracted in this archive"),
                "expected same-archive collision error, got: {}",
                err
            );
            assert!(
                !ext_case.exists(),
                "failed case-collision extraction must roll back newly created extract dir"
            );
        }

        // Pre-existing extract dir with pre-existing files & subdirs must be preserved on mid-extraction cancel
        let pre_dir = root.join("preexisting");
        fs::create_dir_all(pre_dir.join("shared")).unwrap();
        fs::write(pre_dir.join("keep.txt"), b"KEEP").unwrap();
        fs::write(pre_dir.join("shared/old.txt"), b"OLD").unwrap();
        let b1 = vec![b'A'; 128 * 1024];
        let b2 = vec![b'B'; 128 * 1024];
        let tar_pre = build_raw_tar(vec![
            RawTarSpec { name: "shared/", typeflag: b'5', data: b"", linkname: None, pax: None },
            RawTarSpec {
                name: "shared/new1.bin",
                typeflag: b'0',
                data: &b1,
                linkname: None,
                pax: None,
            },
            RawTarSpec {
                name: "brand_new_dir/",
                typeflag: b'5',
                data: b"",
                linkname: None,
                pax: None,
            },
            RawTarSpec {
                name: "brand_new_dir/new2.bin",
                typeflag: b'0',
                data: &b2,
                linkname: None,
                pax: None,
            },
        ]);
        let cancel = AtomicBool::new(false);
        let mut on_prog = |ev: crate::progress::ProgressUpdate| {
            if ev.stage == ProgressStage::Extracting && ev.processed_bytes >= 64 * 1024 {
                cancel.store(true, Ordering::SeqCst);
            }
        };
        let mut cancel_ctrl = OperationControl::new(Some(&cancel), Some(&mut on_prog));
        let err_cancel = extract_verified_tar_archive(
            VerifiedTarSource::Memory(&tar_pre),
            &pre_dir,
            &[],
            false,
            &mut cancel_ctrl,
        )
        .unwrap_err();
        assert!(matches!(err_cancel, CryptError::Cancelled(_)));
        assert_eq!(fs::read(pre_dir.join("keep.txt")).unwrap(), b"KEEP");
        assert_eq!(fs::read(pre_dir.join("shared/old.txt")).unwrap(), b"OLD");
        assert!(!pre_dir.join("shared/new1.bin").exists());
        assert!(!pre_dir.join("brand_new_dir").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn depth_64_empty_dir_4096_dir_wire_boundary_and_non_utf8_segment() {
        let root = temp_dir("depth_and_utf8");

        // 1. Empty directory at exact depth 64 succeeds; adding child at depth 65 fails
        let base = root.join("d01");
        let mut cur = base.clone();
        fs::create_dir_all(&cur).unwrap();
        fs::write(cur.join("anchor.txt"), b"ok").unwrap();
        for i in 2..=64 {
            cur = cur.join(format!("d{:02}", i));
            fs::create_dir(&cur).unwrap();
        }
        let plan64 = ArchivePlan::prepare(&[&base], false).unwrap();
        assert_eq!(plan64.stats().dir_count, 64);
        assert_eq!(plan64.stats().file_count, 1);

        // Round-trip depth-64 archive via TarArchiveReader + extract_verified_tar_archive
        let mut tar_bytes = Vec::new();
        plan64.open_reader().read_to_end(&mut tar_bytes).unwrap();
        let out64 = root.join("out64");
        let mut ctrl = OperationControl::none();
        let res64 = extract_verified_tar_archive(
            VerifiedTarSource::Memory(&tar_bytes),
            &out64,
            &[],
            false,
            &mut ctrl,
        )
        .unwrap();
        assert_eq!(res64.dir_count, 64);
        assert_eq!(res64.file_count, 1);

        // Adding a file inside the 64th dir creates depth 65 -> MUST fail
        fs::write(cur.join("too_deep.txt"), b"no").unwrap();
        assert!(ArchivePlan::prepare(&[&base], false)
            .unwrap_err()
            .to_string()
            .contains("depth (64)"));

        // 2. 4096-byte dir path (without trailing '/') rejected so wire name never exceeds 4096;
        //    4095-byte dir path (wire name 4096 with '/') accepted by both prepare-validator & Pass 1
        let seg200 = "a".repeat(200);
        let prefix_4019 = vec![seg200.as_str(); 20].join("/"); // 20*200 + 19 = 4019
        let dir_4096 = format!("{}/{}", prefix_4019, "b".repeat(76)); // 4019 + 1 + 76 = 4096
        assert_eq!(dir_4096.len(), MAX_ARCHIVE_PATH_BYTES);
        assert!(validate_archive_rel_path(&dir_4096, true).is_err());

        let dir_4095 = format!("{}/{}", prefix_4019, "b".repeat(75)); // 4095 -> wire 4096 with '/'
        assert_eq!(dir_4095.len(), MAX_ARCHIVE_PATH_BYTES - 1);
        assert!(validate_archive_rel_path(&dir_4095, true).is_ok());
        let hdrs = build_entry_headers(&dir_4095, true, 0, 0).unwrap();
        let mut tar_4095 = hdrs;
        tar_4095.resize(tar_4095.len() + TAR_BLOCK_SIZE * 2, 0);
        let mut scan_stream = TarSeekStream::Mem(Cursor::new(&tar_4095));
        let scan =
            scan_and_validate_tar_pass1(&mut scan_stream, tar_4095.len() as u64, &ctrl).unwrap();
        assert_eq!(scan.dir_count, 21);

        // 3. Non-UTF-8 Unix filename segment is rejected Fail-Closed
        let bad_os = std::ffi::OsStr::from_bytes(b"bad_\xff_name");
        let err_utf8 = os_name_to_valid_segment(bad_os, Path::new("bad")).unwrap_err();
        assert!(err_utf8.to_string().contains("Non-UTF-8"), "err: {}", err_utf8);

        let _ = fs::remove_dir_all(&root);
    }
}
