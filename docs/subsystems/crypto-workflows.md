# 密码学与工作流

## 职责和入口

[crypto.rs](../../crates/yacrypt-core/src/crypto.rs) 提供 KDF、AEAD 和容器打包/解析；
[pubkey.rs](../../crates/yacrypt-core/src/pubkey.rs) 提供 BIP-350 Bech32m 自描述公钥编解码（`ycxpub1...` / `ycedpub1...`）及遗留 32 字节 Base64 `.asc` 只读兼容层；
[secret.rs](../../crates/yacrypt-core/src/secret.rs) 提供按对象页隔离内存锁定原语（`LockedBytes` / `LockedArray<N>`，`mmap` + `mlock` + Linux `MADV_DONTDUMP`，析构时先 `zeroize` 再 `munlock`/`munmap`）；
[constants.rs](../../crates/yacrypt-core/src/constants.rs) 是格式及参数边界的来源。
[file_ops.rs](../../crates/yacrypt-core/src/file_ops.rs) 处理文件加密、对称解密及两阶段预检句柄（`PreparedSymmetricEncrypt` / `PreparedSymmetricDecrypt`）；
[workflow.rs](../../crates/yacrypt-core/src/workflow.rs) 组合密钥、信任锚、验签、结构化配置（`EncryptOptions` / `DecryptOptions`）与两阶段预检句柄（`PreparedPubencDecrypt`）。
[error.rs](../../crates/yacrypt-core/src/error.rs) 提供结构化 `CryptError` 变体（含 `NotFound`、`AuthenticationFailed`、`PrivateKeyUnlockFailed`、`SignatureFailed`、`InvalidLabel`），消除调用方对英文错误文案的子串匹配。
终端交互由 CLI/TUI 负责，core API 接收数据和路径。

## 运行路径与约束

- SGPGv2（纯口令对称文件唯一格式）与 SGPGv1（私钥备份专用）：Argon2id 派生密钥（统一采用 RFC 9106 默认参数 `m=64 MiB, t=3, p=4`，**严禁**暴露按敏感度分级的可选 KDF 档位参数以防密文外层头泄露文件重要程度），再用 XChaCha20-Poly1305；解析与派生检查参数边界。
  - 纯口令对称文件加密唯一输出与解密 `SGPGv2`：AAD 为 `type=file|v=2`，并在 AEAD 加密前套用长度混淆填充（`inner_version(1B=0x02) + plaintext_len(8B BE) + raw_plaintext + OsRng 随机填充`，结合最小底线 1024B、随机抖动与 Padmé 对齐），隐藏原文件精确字节数；
  - `decrypt_file_symmetric` 仅接受 `SGPGv2`（流式解析头部并先完成 Argon2id 派生释放工作块，再通过 `read_exact_ciphertext_and_check_eof` 按精确密文长度一次性分配单份 `Zeroizing<Vec<u8>>` 并以 1 字节栈缓冲探测尾随字节，彻底避免 `read_to_end` 的 2× 重分配，经 `decrypt_in_place_with_aad` 原地认证解密后解填充），明确拒绝已退役的无填充 `SGPGv1 type=file`、多出未知 AAD 字段的容器与私钥备份；私钥备份维持 `SGPGv1`（强制封闭 AAD `fp=<64hex>|type=ed25519|x25519` 并在解锁后核验指纹一致性）。对称 `SGPGv2` 无内嵌签名，若调用方开启签名要求（`--require-signature`）或指定 `--signer` 则在提示口令前立即拒绝。
- SCFv2（公钥混合加密文件唯一格式，已下线 `SCFv1`）：每文件临时 X25519 密钥 → 共享秘密 → HKDF → AEAD；
  - `.pubenc` 唯一采用 `SCFv2`：外层仅含 `MAGIC("SCFv2") + flags(1B=0x00) + ephemeral_pub(32B) + nonce(24B) + AAD("v=2|ephemeral_pub=...") + ct_len + ciphertext`（不暴露 `sig_vk`、签名者指纹或是否签名）；HKDF 绑定接收方公钥 `recipient_pub`；
  - Ed25519 签名默认开启且转移至 AEAD 密文内层（Sign-then-Encrypt），签名为绑定 `b"yacrypt-scfv2-sig:" || ephemeral_pub || recipient_pub || SHA256(plaintext)` 的固定长度转录本（防跨协议重放与跨接收者移植），内层载荷同步执行随机抖动 + Padmé 长度混淆填充，彻底阻止无接收者私钥的已知完整原文件离线签名比对并隐藏精确字节数；
  - 默认加密输出统一为输入文件同目录下的随机匿名文件名（`<16位小写hex>.pubenc` / `<16位小写hex>.enc`），绝不沿用原文件名或扩展名；显式传入 `--output` 时按调用方路径落盘；解密 `default_decrypt_output_path` 剥离 `.pubenc` / `.enc`（非匹配后缀追加 `.decrypted`）。
  - `preflight_validate_recipient_pubkey` 与 `pubkey::decode_x25519_pubkey_str` 在编码层凭 Bech32m HRP (`ycxpub1...` vs `ycedpub1...`) 确定性拦截误传 Ed25519 公钥（即便跨机重命名且无同目录/密钥环参照亦可拦截）、单字符拼写错误、未导入的合并公钥包与 L-1 低阶点，同时兼容读取历史纯 Base64 `.asc` 公钥并保留启发式拦截。
  - `decrypt_workflow_with_password_in_dir` 仅接受 `SCFv2`（前置拒绝已退役的 `SCFv1`）：单句柄打开密文完成流式头部与封闭 AAD 校验及单次内存体积上限（明文 `512 MiB` / 容器 `576 MiB`）预检，解锁并核验 X25519 私钥备份（释放 Argon2id 工作块）后直接从密文体首字节读入单份 `Zeroizing<Vec<u8>>` 并经 `decrypt_in_place_with_aad` 原地认证解密（加解密全程单份大缓冲），最后通过 `verify_pubenc_v2_signature` 校验 Ed25519 签名与信任锚后才写明文；共享秘密必须具有贡献性。
  - `parse_aad_map` 强制拒绝任何控制字符（含 ANSI/OSC 终端转义序列）、BiDi 欺骗符、零宽不可见字符与重复键，所有三种容器均执行精确封闭 AAD 键集校验；`inspect_file` 对 `SGPG` 容器同步前置校验 Argon2 成本上下限。
- 签名信任锚优先使用显式 `signer`（支持完整 64 位 hex 指纹、内联 Bech32m Ed25519 公钥 `ycedpub1...`、当前有效且经读取核验 `public_<FP>.asc` 公钥内容与弱公钥检查的本地密钥环别名，或显式 `public_<FP>.asc` 路径；
  拒绝短 hex 前缀、内联或文件中的 X25519 公钥 `ycxpub1...`、缺失/被篡改公钥的孤儿别名、未导入公钥包、`x25519_public_*.asc` 及工作目录同名裸文件遮蔽），否则取私钥备份身份指纹。
  有签名时校验签名及信任锚；无签名时仅在未要求签名时接受。
- `inspect_file` 与 `inspect_pubenc_file` 通过 `O_NONBLOCK` 仅打开普通文件，复用 [crypto.rs](../../crates/yacrypt-core/src/crypto.rs) 的统一流式头解析原语（`read_sgpg_header_after_magic` / `read_pubenc_v2_header_after_magic`，与内存零拷贝 `unpack_*_ref` 共享唯一二进制线协议实现），流式只读容器头部与 `aad_len`，
  支持 `SCFv2`（`.pubenc`）、`SGPGv2`（`type=file` `.enc`）与 `SGPGv1`（`type=ed25519|x25519` `.asc.enc` 私钥备份），明确拒绝已下线的 `SCFv1` 与 `SGPGv1 type=file`：校验头部与 AAD 一致性（含 `SCFv2` `flags=0x00`/禁用外层签名字段检测），结合文件长度核算 `ciphertext_len` 并校验截断/尾随字节，
  不读取密文体亦不验证内容真实性；对于 `SCFv2`，外层透视显示签名已随密文内层隐藏。
- 伴生 `.decrypt.txt` 默认**不生成**（`write_instructions = false`，防止误随密文发出导致密钥指纹与文件名关联泄露）；仅当显式开启 `write_instructions = true`（CLI `--instructions` 或 TUI 取消勾选跳过）时才追加在密文输出路径后（`<output>.decrypt.txt`），且内容仅含 `file_name()`。
- 错误密码、算法类型误传、同文件 `(dev, ino)` 冲突、篡改、签名/信任锚失败必须在明文写入之前返回错误。

## 兼容性与验证

- **格式边界与抗降级**：已彻底下线 `SCFv1` 与无填充 `SGPGv1 type=file` 业务文件容器（前置报错拒绝且零落盘）；私钥备份 (`ed25519`/`x25519`) 专用 `SGPGv1` 且严禁与 `SGPGv2` (`type=file|v=2`) 混用。
- **密文隐私特性**：`.pubenc` 统一使用 `SCFv2`，对称 `.enc` 统一使用 `SGPGv2`，默认隐藏签名存在性/指纹/可验证签名数据与原文件精确字节数。
- **验证覆盖**：crypto 单测覆盖 Padmé/随机长度混淆填充、参数边界、截断、尾随字节、篡改、`SCFv2`/`SGPGv2` 打包解包及退役 `SCFv1` 拒绝；workflow / file_ops / keystore 测试覆盖算法防呆、内层签名防移植/信任锚、退役 `v1` 拒绝、流式透视与域隔离；[CLI E2E](../../tests/cli_e2e.rs) 检查端到端 PTY 与攻击回归。完整命令见 [验证](../verification.md)。
- 这些测试不是密码学安全证明；变更加密格式或信任规则需要明确授权与独立审查。
