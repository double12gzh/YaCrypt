# 存储与密钥环

## 来源与边界

[keystore/](../../crates/yacrypt-core/src/keystore/mod.rs)（按 `labels`/`ops`/`bundle`/`verify` 拆分子模块）的 `generate_and_store_keys_in_dir` /
`generate_and_store_keys_with_label` 生成 Ed25519 / X25519 密钥（新生成与导入落盘的 `public_<FP>.asc` / `x25519_public_<FP>.asc` 统一采用 [pubkey.rs](../../crates/yacrypt-core/src/pubkey.rs) 的 BIP-350 Bech32m 自描述编码 `ycedpub1...` / `ycxpub1...`，同时兼容只读解析存量 32 字节 Base64 `.asc`），`scan_keystore` 列出配对、完备状态与本地别名，`read_keyring_entry_public_keys` 统一读取并规范化展示 `ycxpub1...`/`ycedpub1...`；
`PreparedKeyBundleExport`（支持文件写入与 `prepare_to_stdout` 面向 `-o -` 的内存签发及口令失败重试） / `export_public_key_bundle` / `import_public_key_bundle` 导出与验证导入附带 Ed25519 对 X25519 公钥自签名绑定的合并公钥包
（`--force` 导入时若本地存在任一私钥备份，强制以非阻塞有界方式读取并校验既有 `x25519_public_<FP>.asc`，若缺失、不可读、编码损坏或公钥字节不一致均 Fail-Closed 拒绝覆盖）；
`PreparedKeyVerify` 提供全程只读的备份完好性与口令演练自检（审计目录 `mode & !0o700 == 0` 含只读 `0500` 与私钥 `mode & !0o600 == 0` 权限基线、拒绝 `.yacrypt`/密钥目录与备份符号链接，并在锁页内存中解锁验证 Ed25519 + X25519 双私钥与公钥/指纹一致性，零明文落盘、支持协作取消与用毕立即 `zeroize`）；
`PreparedKeyPasswordChange` / `change_keypair_password` / `generate_and_store_keys_*` / `PreparedKeyBundleExport` 在验证旧口令与落盘前先经 `symlink_metadata` 拒绝符号链接与非普通私钥备份文件，支持 `_with_control` 在各次 Argon2id 之间与落盘前响应协作取消（避免取消后仍落盘或留下无口令孤儿密钥对），支持先验证旧口令再提示输入新口令（免除旧口令重复 Argon2id），随后使用新随机 salt/nonce、RFC 9106 默认成本 (`m=64 MiB, t=3, p=4`) 与规范化封闭 AAD 同步原子轮换两把私钥备份口令，并核验解锁密钥与指纹/公钥匹配。
`scan_keystore` 仅索引普通文件条目（经 `DirEntry::file_type().is_file()` 绝不跟随 keystore 目录内符号链接），`load_key_labels` 经 `O_NONBLOCK | O_NOFOLLOW` 拒绝符号链接 `labels.tsv`；`recovery_instructions_<FP>.txt` 仅记录相对文件名而非宿主绝对路径，避免泄露本机用户名与目录结构。
`resolve_keystore_dir` 按 `--keystore-dir` > `YACRYPT_KEYSTORE` >
`$HOME/.yacrypt/keystore`（`0700`）解析生效密钥环目录（仅无 `HOME` 时兜底 `keystore`，绝不隐式优先读取当前工作目录 `./keystore` 防信任锚投毒）；`ensure_keystore_dir` 拒绝符号链接目录并以 `0700` 创建/收紧 `.yacrypt` 与 `keystore`。
裸密钥选择器（不含路径分隔符且不带 `.asc`/`.enc` 后缀）仅在本地密钥环按别名或 `>=16` 位指纹前缀匹配（内联 `ycxpub1...` / `ycedpub1...` 通过 Bech32m 路径直接解析），不受工作目录同名文件或目录干扰；`validate_key_label` 额外禁止控制字符、Unicode BiDi 欺骗符、零宽不可见字符、`.`、`..`、前导 `-`、`.asc`/`.enc` 后缀及 `ycxpub1`/`ycedpub1` 前缀；`set_key_label` 清除最后一个别名时直接删除 `labels.tsv`（含悬空符号链接），仅忽略 `NotFound` 并向上传播其余 I/O 错误。
本地密钥别名仅保存在 `keystore/labels.tsv`（`0600`，自动过滤已删除密钥的孤立条目），严守 M-3 绝不写入密文、AAD 或导出的公钥包。
[utils.rs](../../crates/yacrypt-core/src/utils.rs) 的 `open_regular_file_nonblocking`、`read_regular_bytes_bounded` / `read_regular_string_bounded`、
`preflight_check_output_path`、`write_file_strict_with_options` 与 `write_file_atomic_strict_with_options` 统一检查有界普通文件输入与敏感输出；调用者负责决定路径与 `force`。

## 当前写入语义

`preflight_check_output_path` / `preflight_check_output_path_against` 在提示口令与 Argon2id 派生前检查输出父目录必须存在且为目录（区分 `NotFound` 与权限/访问错误）、拒绝符号链接/非普通文件、无条件拒绝
全部只读输入/密钥路径（源明文、密文、接收方公钥、签名私钥、`--signer` 公钥、公钥包导出源密钥及伴生 `.decrypt.txt` 目标）与输出相同 Unix `(dev, ino)`（含硬链接，即使 `force=true` 亦拒绝）、在 `force=true` 遇多硬链接目标（`nlink > 1`）时拒绝原地覆盖以防连带篡改其他硬链接路径，并在 `!force`
时提前拦截既有目标文件。
普通流式加密输出通过 `write_file_strict_stream`（以及单次小写入通过 `write_file_slices_strict_with_options`）优先以 `create_new` 独占创建（对本轮新建文件绑定 RAII 清理守卫，权限设置/写入/`sync_all` 中途失败或协作取消自动删除半截文件；`force=true` 覆盖既有普通文件时打开 fd 后复核普通文件与 `nlink <= 1`，统一经同目录全新 `0600` 临时文件写入、`sync_all` 后原子 `rename` 替换，既阻断宽松权限旧 FD 窥探新密文，又确保流式加密中途取消或出错时完整保留既有目标文件）；
大文件解密（`> 128 MiB`，详见 [密码学与工作流](crypto-workflows.md)）经 `StagedTempFile`（以 `.read(true).write(true)` 创建）在目标同目录创建隐藏 `0600` `.yacrypt_dec_<16hex>`（绑定 RAII 清理守卫），仅在全部 STREAM 分块、32B CTX 承诺、EOF 及 Ed25519 `verify_strict()` + 信任锚全部通过后，普通解密经 `sync_all` + `rename`（`force=true`）或 `hard_link` + 删临时链接（`force=false`，不支持硬链接的文件系统流式回退 `O_CREAT|O_EXCL|O_NOFOLLOW`）原子发布并同步父目录，而安全解包模式直接在原 fd 上 `seek(Start(0))` 完成 Pass 1 + Pass 2 解包并在 `StagedTempFile` 析构时删除暂存文件（绝不按路径重开以防 TOCTOU）；`<= 128 MiB` 解密全程驻留 `Zeroizing<Vec<u8>>`，零未验证字节触盘；
归档安全解包（[archive.rs](../../crates/yacrypt-core/src/archive.rs)）在全部验真与 Pass 1 零落盘校验通过后，先剥离目标路径尾随 `/` 与 `/.` 防 POSIX 跟随符号链接，由 `open_or_create_root_dir` 拒绝符号链接目标根目录并以 `0700` 创建/打开根目录 `OwnedDirFd`，随后全程经 Unix `openat(..., O_NOFOLLOW | O_DIRECTORY)` 逐级遍历、`mkdirat` + `fchmod(0o700)` 建目录、`openat(..., O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)` 建文件（同时追踪本轮已落盘文件 `(dev, ino)` 拦截大小写不敏感或 Unicode 规范化文件系统上的同归档内碰撞；`force=true` 覆盖既有文件前经 `fstatat(AT_SYMLINK_NOFOLLOW)` 拒绝符号链接、非普通文件、`nlink > 1` 硬链接、本轮新建文件及受保护的输入密文/密钥库 `(dev, ino)`，经同目录临时 `0600` 文件 `sync_all` + `renameat` 原子替换），任意中途错误或协作取消均按逆序经 `unlinkat` 回滚本轮新建的文件、子目录及新建的目标根目录；
密钥环内部状态更新（`labels.tsv`、`ui_lang`、`import_public_key_bundle`、`change_keypair_password`）统一使用 `write_file_atomic_strict_with_options` 在同目录创建 `0600` 随机临时文件并 `sync_all`，随后按 `force=true` 原子 `rename` 或 `force=false` 内核级原子 `hard_link` + 删除临时链接并同步父目录（若底层文件系统如 exFAT/FAT32/部分 FUSE 或 SMB 不支持硬链接，则回退至 `O_CREAT|O_EXCL|O_NOFOLLOW` 独占创建），异常路径由 RAII 守卫清理临时文件，防止中断损坏或并发覆写既有密钥环文件。

密钥目录（含新建的 `~/.yacrypt`）设置 0700，敏感输出与 `labels.tsv` 设置 0600。内存秘密通过
[secret.rs](../../crates/yacrypt-core/src/secret.rs) 的页隔离按对象锁页容器 `LockedBytes` / `LockedArray<N>`（独立 `mmap` 匿名页 + `mlock` + Linux `MADV_DONTDUMP`，Linux 与 macOS 均直接生效，析构先 `zeroize` 再 `munlock`/`munmap`）及
Zeroizing / Zeroize（含 Argon2id 64~256 MiB `Block` 工作内存、Poly1305 MAC 状态、KDF/AEAD 返回值、STREAM 64 KiB 复用分块缓冲、SCFv3 154B 签名转录本与末尾帧签名缓冲、口令生成 `Vec` 以及预分配 `MAX_PASSWORD_LENGTH` 容量的 TUI 口令缓冲与原地 `Zeroize` 退格）以及 `RLIMIT_CORE=0` 防核心转储处理。上游依赖客观边界：`hkdf 0.12.4`、`hmac 0.12.1`、`sha2 0.10.9`、`blake2 0.10.6` 无上游 `zeroize` 特性（`Hkdf::<Sha256>` 内部 PRK/HMAC 状态不会在 drop 时自动清零），CLI `dialoguer::Password` 动态扩容时的旧堆块无法擦除，且 release `panic = "abort"` 下不会运行 `Drop` 展开；仅凭磁盘权限测试不能证明内存已完全清零。

## 失败与回滚

[workflow.rs](../../crates/yacrypt-core/src/workflow.rs) 的 `encrypt_workflow_with_new_keys_opts`
在密钥生成成功而步骤 2 文件加密失败时尽力删除本轮生成的 5 个密钥文件并移除本轮写入的本地别名；
`change_keypair_password` 与 `import_public_key_bundle` 在双文件更新的第二步失败时尽力恢复首个文件旧内容。
伴生 `.decrypt.txt` 默认跳过（`instructions_skipped=true`）；仅显式开启写入时若写入失败才通过 `instructions_written=false`（区别于 `instructions_skipped=true`）
表达，不能把它描述成整笔事务失败；CLI/TUI 均显式展示告警。既有文件与其他任务的密钥不属于本轮清理范围。

## 验证

utils / keystore / archive 单测覆盖拒绝覆盖、同 inode 拦截、force 权限、符号链接、FIFO、多硬链接拒绝、并发 TOCTOU、解包中途取消回滚、公钥包自签名绑定与口令轮换；
CLI E2E 覆盖前置冲突拦截与步骤 2 新密钥/别名回滚。
修改写入行为时补充失败后的文件内容/存在性验证，并在目标 Unix 平台运行。
Windows 不是当前文件 I/O 实现的支持承诺。完整入口见 [验证](../verification.md)。
