# 密码学与工作流

## 职责和入口

[crypto.rs](../../crates/yacrypt-core/src/crypto.rs) 提供 Argon2id KDF、XChaCha20-Poly1305 AEAD、HKDF、Padmé 长度对齐与 `SGPGv1` 私钥备份打包/零拷贝解包；
[stream.rs](../../crates/yacrypt-core/src/stream.rs) 提供 `SCFv3` / `SGPGv3` STREAM 64 KiB 分块认证加密、32B CTX (CMT-4) 密钥与头部承诺及 `128 MiB` RAM/隐藏暂存文件双模先验后显引擎（支持经 [progress.rs](../../crates/yacrypt-core/src/progress.rs) 的 `OperationControl` 在每 64 KiB 分块边界上报 `ProgressStage` + 已处理/总字节并响应 `AtomicBool` 协作取消）；
[archive.rs](../../crates/yacrypt-core/src/archive.rs) 提供零明文中间文件的未压缩 POSIX.1-2001 PAX/USTAR 流式归档器（`ArchivePlan` / `TarArchiveReader`）与两阶段先验后显安全解包引擎（`extract_verified_tar_archive`）；
[pubkey.rs](../../crates/yacrypt-core/src/pubkey.rs) 提供 BIP-350 Bech32m 自描述公钥编解码（`ycxpub1...` / `ycedpub1...`）及遗留 32 字节 Base64 `.asc` 只读兼容层；
[secret.rs](../../crates/yacrypt-core/src/secret.rs) 提供按对象页隔离内存锁定原语（`LockedBytes` / `LockedArray<N>`，`mmap` + `mlock` + Linux `MADV_DONTDUMP`，析构时先 `zeroize` 再 `munlock`/`munmap`）；
[constants.rs](../../crates/yacrypt-core/src/constants.rs) 是格式及参数边界的来源。
[file_ops.rs](../../crates/yacrypt-core/src/file_ops.rs) 处理流式单文件与目录/多路径归档加密、对称解密/安全直解及两阶段预检句柄（`PreparedSymmetricEncrypt` / `PreparedSymmetricArchiveEncrypt` / `PreparedSymmetricDecrypt` 含 `prepare_extract_in_dir`，支持 `_with_control` 进度/取消与单 fd 偏移复位重试）；
[workflow.rs](../../crates/yacrypt-core/src/workflow.rs) 组合密钥、信任锚、验签、结构化配置（`EncryptOptions` / `DecryptOptions`）、归档加密工作流与两阶段预检句柄（`PreparedPubencDecrypt` 含 `prepare_extract`，支持 `_with_control` 与单 fd 重试）。
[error.rs](../../crates/yacrypt-core/src/error.rs) 提供结构化 `CryptError` 变体（含 `NotFound`、`AuthenticationFailed`、`PrivateKeyUnlockFailed`、`SignatureFailed`、`InvalidLabel`、`Cancelled`），消除调用方对英文错误文案的子串匹配。
终端交互由 CLI/TUI 负责，core API 接收数据和路径。

## 运行路径与约束

- `SGPGv3`（纯口令对称文件唯一格式，O(1) 流式加密无 512 MiB 上限）与 `SGPGv1`（私钥备份专用）：
  - Argon2id 统一采用 RFC 9106 默认参数 `m=64 MiB, t=3, p=4`（ADR-3：**严禁**暴露按敏感度分级的可选 KDF 档位参数以防密文外层头泄露文件重要程度）；解析与派生严格校验成本参数边界。
  - `SGPGv3`：经 HKDF-SHA256 扩展 64B 页隔离流密钥（`K_enc || K_cmt`），外层封闭 AAD 为 `type=file|v=3`，完整外层头部哈希 `header_hash = SHA256(outer_header)` 作为全部 64 KiB 分块 AEAD AAD；数据分块 (`0x01`) + 随机抖动/Padmé 填充块 (`0x02`) + 末尾帧 (`0x03`，校验 `total_plaintext_len` 与 `total_data_chunks` 并附加 32B CTX 密钥承诺标签 `SHA256("yacrypt-ctx-v3:" || K_cmt || final_nonce || header_hash || poly1305_tag)` 与 1B EOF 探测）。
  - `PreparedSymmetricDecrypt` / `decrypt_file_symmetric` 仅接受 `SGPGv3`（`<= 128 MiB` 纯内存零触盘，`> 128 MiB` 写入同目录隐藏 `0600` `.yacrypt_dec_<16hex>` 并在全部 CTX 与末尾帧认证通过后原子发布），明确拒绝已退役的 `SGPGv1 type=file`、`SGPGv2`、多出未知 AAD 字段的容器与私钥备份；私钥备份维持 `SGPGv1`（强制封闭 AAD `fp=<64hex>|type=ed25519|x25519` 并在解锁后核验指纹一致性）。对称 `SGPGv3` 无内嵌签名，若调用方开启签名要求（`--require-signature`）或指定 `--signer` 则在提示口令前立即拒绝。
- `SCFv3`（公钥混合加密文件唯一格式，已彻底下线 `SCFv1` 与 `SCFv2`，O(1) 流式加密无 512 MiB 上限）：
  - 每文件临时 X25519 密钥 → 共享秘密（校验贡献性 L-1）→ HKDF-SHA256（绑定 `recipient_pub`）派生 64B 页隔离流密钥 (`K_enc || K_cmt`) → STREAM 64 KiB 分块 AEAD + 32B CTX 密钥承诺；
  - 外层仅含 `MAGIC("SCFv3") + flags(1B=0x00) + ephemeral_pub(32B) + nonce_prefix(15B) + AAD("v=3|ephemeral_pub=...")`（不暴露 `sig_vk`、签名者指纹或是否签名），`header_hash` 绑定全部外层头字段；
  - Ed25519 签名默认开启且移入末尾 `0x03` 加密帧（Sign-then-Encrypt），签名为 154B 固定长度转录本 `b"yacrypt-scfv3-sig:" || ephemeral_pub || recipient_pub || header_hash || total_plaintext_len || SHA256(plaintext)`（流式增量计算哈希零额外内存，防跨协议重放、外层头篡改与跨接收者移植），配合 `0x02` 填充块 + 末尾帧尾填充（Padmé + 随机抖动）彻底阻止离线原文比对与精确字节数泄露；
  - 默认加密输出统一为输入文件同目录下的随机匿名文件名（`<16位小写hex>.pubenc` / `<16位小写hex>.enc`），绝不沿用原文件名或扩展名；显式传入 `--output` 时按调用方路径落盘；解密 `default_decrypt_output_path` 剥离 `.pubenc` / `.enc`（非匹配后缀追加 `.decrypted`）。
  - `preflight_validate_recipient_pubkey` 与 `pubkey::decode_x25519_pubkey_str` 在编码层凭 Bech32m HRP (`ycxpub1...` vs `ycedpub1...`) 确定性拦截误传 Ed25519 公钥（即便跨机重命名且无同目录/密钥环参照亦可拦截）、单字符拼写错误、未导入的合并公钥包与 L-1 低阶点，同时兼容读取历史纯 Base64 `.asc` 公钥并保留启发式拦截。
  - `PreparedPubencDecrypt` / `decrypt_workflow_with_password_in_dir` 仅接受 `SCFv3`（前置拒绝已退役的 `SCFv1` 与 `SCFv2`）：单句柄打开密文完成流式头部与封闭 AAD 校验，解锁并核验 X25519 私钥备份（释放 Argon2id 工作块）后按 `128 MiB` 双模阈值（`<= 128 MiB` 纯内存 `Zeroizing<Vec<u8>>`，`> 128 MiB` 同目录隐藏 `0600` `.yacrypt_dec_<16hex>` 绑定 RAII 清理守卫）执行流式解密，仅在全部 STREAM 分块、32B CTX 承诺、长度/EOF 与 Ed25519 `verify_strict()` + 信任锚全部通过后才发布目标文件。
  - `parse_aad_map` 强制拒绝任何控制字符（含 ANSI/OSC 终端转义序列）、BiDi 欺骗符、零宽不可见字符与重复键，所有容器均执行精确封闭 AAD 键集校验；`inspect_file` 对 `SGPG` 容器同步前置校验 Argon2 成本上下限。
- 签名信任锚优先使用显式 `signer`（支持完整 64 位 hex 指纹、内联 Bech32m Ed25519 公钥 `ycedpub1...`、当前有效且经读取核验 `public_<FP>.asc` 公钥内容与弱公钥检查的本地密钥环别名，或显式 `public_<FP>.asc` 路径；
  拒绝短 hex 前缀、内联或文件中的 X25519 公钥 `ycxpub1...`、缺失/被篡改公钥的孤儿别名、未导入公钥包、`x25519_public_*.asc` 及工作目录同名裸文件遮蔽），否则取私钥备份身份指纹。
  有签名时校验签名及信任锚；无签名时仅在未要求签名时接受。
- `inspect_file` 与 `inspect_pubenc_file` 通过 `O_NONBLOCK` 仅打开普通文件，流式只读容器头部与 `aad_len`，
  支持 `SCFv3`（`.pubenc`）、`SGPGv3`（`type=file` `.enc`）与 `SGPGv1`（`type=ed25519|x25519` `.asc.enc` 私钥备份），明确拒绝已下线的 `SCFv1`、`SCFv2`、`SGPGv1 type=file` 与 `SGPGv2`：校验头部与 AAD 一致性（含 `SCFv3` `flags=0x00`/禁用外层签名字段检测）及最小末尾帧下界，不读取密文体亦不验证内容真实性。
- 伴生 `.decrypt.txt` 默认**不生成**（`write_instructions = false`）；仅当显式开启 `write_instructions = true` 时才追加在密文输出路径后（`<output>.decrypt.txt`），且内容仅含 `file_name()`（归档模式下同步校验伴生输出路径不落入任何源目录或冲突）。
- **流式未压缩目录/多路径归档与显式安全解包（零外层协议变动）**：
  - 单文件输入沿用既有单文件直传通道；单个目录或多路径输入（`inputs.len() > 1`）先规范化剥离尾随 `/` 与 `/.`（防止 `sym_dir/` 绕过 `lstat`）并经 `ArchivePlan::prepare(inputs, skip_special)` 递归扫描（仅调用 `symlink_metadata`，绝不跟随符号链接）：默认 Fail-Closed 拒绝符号链接、FIFO、套接字与设备节点（开启 `skip_special` 时跳过并记录跳过列表），同时拒绝空归档、顶层同名冲突以及输出路径落入任一源目录内；
  - `TarArchiveReader` 以 O(1) 内存按字典序流式输出未压缩 POSIX.1-2001 PAX/USTAR 字节流（无压缩以消除压缩侧信道与解压炸弹）直馈 `SCFv3`/`SGPGv3` STREAM 加密器（零明文临时 `.tar`）：全部头字段清零（`uid=0`, `gid=0`, `uname=""`, `gname=""`, `mtime=0`, `devmajor=0`, `devminor=0`；目录 `0700`、文件 `0600`），仅当路径 `> 100 B`/非 ASCII 或文件 `> 8 GiB` 时生成仅含 `path`/`size` 的 PAX 扩展头（`typeflag = b'x'`）；目录内普通文件经顶层目录 `(dev, ino)` 核验与逐级 `openat(..., O_NOFOLLOW | O_DIRECTORY)` 穿越后以 `O_NONBLOCK | O_NOFOLLOW` 打开，复核仍为普通文件、`(dev, ino)` 未变、精确字节数与 EOF，遇并发替换或增删立即中止并由 RAII 清理半截密文；
  - 解密默认绝不自动解压普通 `.tar`；仅在显式调用 `--extract <DIR>` / `prepare_extract*` 时，待 `DecryptSink` 完成全部 STREAM 分块、32B CTX 承诺、EOF 及（`.pubenc`）Ed25519 `verify_strict()` + 信任锚验证后（支持 `<= 128 MiB` 纯内存 `Zeroizing<Vec<u8>>` 与 `> 128 MiB` 可读写 `StagedTempFile` 原句柄复位，零按路径重开 TOCTOU），在 `extract_verified_tar_archive` 中执行两阶段解包：Pass 1 零落盘校验 USTAR/PAX 头、校验和、类型白名单（仅普通文件 `'0'`/`'\0'` 与目录 `'5'`）、严格相对路径（拒绝前导 `/`、`..`、`.`、`\`、盘符、控制符/BiDi/零宽）、硬上限（PAX `<= 64 KiB`、路径 `<= 4096 B`、深度 `<= 64`、条目 `<= 100_000`）、重名/文件目录冲突及目标路径/受保护 `(dev, ino)` 冲突；Pass 2 经 Unix `openat(..., O_NOFOLLOW | O_DIRECTORY)` 逐级创建 `0700` 目录与 `0600` 文件，失败或取消时逆序回滚本轮新建项。
- 错误密码、算法类型误传、同文件 `(dev, ino)` 冲突、CTX 承诺失败、分块篡改/重排/截断/尾随字节、签名/信任锚失败或用户协作取消（`CryptError::Cancelled`）必须在目标文件可见之前返回错误、保留既有 `--force` 目标完好并彻底清理任何暂存文件（新密钥加密步骤 2 被取消时同步回滚本轮新密钥与别名）。

## 兼容性与验证

- **格式边界与抗降级（ADR-1）**：已彻底下线 `SCFv1`、`SCFv2`、`SGPGv1 type=file` 与 `SGPGv2` 业务文件容器（前置报错拒绝且零落盘，遇 `v2` 魔数提示使用 `v2.1` 解密后以 `v3` 重加密）；本地私钥备份 (`ed25519`/`x25519`) 维持 `SGPGv1` 兼容读取，老用户无需重建密钥对。
- **密文隐私特性**：`.pubenc` 统一使用 `SCFv3`，对称 `.enc` 统一使用 `SGPGv3`，默认隐藏签名存在性/指纹/可验证签名数据、文件敏感度层级（统一 RFC 9106 Argon2id 成本）与原文件精确字节数。
- **验证覆盖**：stream / crypto 单测覆盖 64 KiB 边界与多块流式加解密、32B CTX 篡改、头字段篡改、分块重排/截断/尾随字节、双模暂存文件原子发布与失败清理、Padmé/随机长度混淆填充及参数边界；workflow / file_ops / keystore / security_invariants 测试覆盖算法防呆、Bech32m 跨机拦截、内层签名防移植/信任锚、退役 `v1`/`v2` 拒绝与域隔离；[CLI E2E](../../tests/cli_e2e.rs) 检查端到端 PTY 与攻击回归。完整命令见 [验证](../verification.md)。
- 这些测试不是密码学安全证明；变更加密格式或信任规则需要明确授权与独立审查。
