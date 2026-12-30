# YaCrypt

[ZH](README.md)|[EN](README_EN.md)

## 简介

`YaCrypt` 是一个安全的文件加密/解密命令行工具与交互式终端工作台（TUI），基于现代密码学原语构建，采用 `yacrypt-core`（纯数据驱动核心库）+ `yacrypt`（CLI & Ratatui TUI 双前端）架构。

**技术栈：**
- **密钥派生**: Argon2id (RFC 9106 统一默认 `m=64 MiB, t=3, p=4`，抗 GPU/ASIC)
- **对称加密**: XChaCha20-Poly1305 STREAM (64 KiB 分块 AEAD + 32B CTX CMT-4 密钥承诺)
- **密钥交换**: X25519 ECDH + HKDF-SHA256
- **数字签名**: Ed25519
- **公钥编码**: BIP-350 Bech32m 自描述公钥（`ycxpub1...` / `ycedpub1...`，兼容只读历史 Base64 `.asc`）
- **交互前端**: Clap CLI + Ratatui / Crossterm TUI
- **内存保护**: 页隔离 `mlock` (`LockedBytes` / `LockedArray<N>`) + `zeroize` + `RLIMIT_CORE=0`

## 系统要求

- Rust 1.88+ (Edition 2021)
- Linux / macOS
- **流式大文件与目录归档支持**：`SCFv3` / `SGPGv3` 全程 64 KiB STREAM 分块 O(1) 内存流式加密（无 512 MiB 上限）；目录与多文件自动走无明文临时文件的流式未压缩 POSIX PAX/USTAR 归档通道（默认 Fail-Closed 拒绝符号链接/FIFO/套接字/设备节点，可选 `--skip-special` 显式跳过，所有 tar 头元数据清零）；解密以 `128 MiB` 为阈值自动切换纯内存缓冲（`<= 128 MiB`，零未验证字节触盘）或同目录隐藏 `0600` 暂存文件原子发布（`> 128 MiB`，全部 CTX 与签名验证通过后才可见，配合 `--extract <DIR>` / `-x` 两阶段安全直解）

## 安装

### 从源码构建

```bash
git clone https://github.com/double12gzh/YaCrypt.git
cd YaCrypt
cargo build --release

# 二进制文件位于
target/release/yacrypt
```

### 安装到系统路径（可选）

```bash
cargo install --path .
```

---

## 交互式 TUI 工作台（4 合 1）

直接运行无参数 `yacrypt`（或 `yacrypt tui`）即可进入全屏交互式终端工作台：

```bash
yacrypt
# 或
yacrypt tui
```

包含 4 个核心工作视图与全局快捷键（支持数字键 `1`-`4` 或 `Tab` / `Shift+Tab` 切换，按 `?` / `F1` 打开内置文件作用、受众、保密等级与跨电脑说明手册，按 `Shift+L` / `F2` 实时切换 **中文 / English** 并自动记住偏好，`q` / `Ctrl+C` 安全退出并擦除口令缓冲，`Esc` 关闭弹窗、退出编辑态或安全取消进行中的后台运算）：
- **`[1] Keyring`**：自动扫描 `keystore/` 目录，展示所有密钥对指纹、本地别名、规范 Bech32m 公钥（`ycxpub1...` / `ycedpub1...`）及 5 类关联文件的**用途与保密级别标注**（窄屏/tmux 分屏右侧详情栏支持 `PgUp`/`PgDn`/`J`/`K`/`[`/`]` 滚动）；非空密钥环按 `Enter` 设为加密接收方并切往 `[2] Encrypt`，按 `d` 将自有密钥直接设为 `[3] Decrypt` 解密私钥，按 `s` 将对端/自有公钥固定为 `[3] Decrypt` 的 `Expected Signer`，按 `n` 生成新密钥对，按 `y` 打开**无边框纯文本公钥复制视图**，按 `v` 执行**只读备份完好性与口令演练自检**，按 `e`/`i` 导出/导入公钥包，`l` 设别名，`p` 改密，`r` 刷新。
- **`[2] Encrypt`**：采用双栏布局（左侧表单 + 右侧实时预检栏，实时展示文件体积或目录文件/子目录/隐藏文件计数与 `PAX/USTAR` 流式归档状态、`SCFv3`/`SGPGv3` 容器协议、输出冲突/输出位于源目录内预警及粘贴 `ycxpub1...` 后的即时 Bech32m 校验和与算法校验），支持单文件或目录输入（文件浏览器按 `[Space]` 直接选定目录，目录模式下自动启用 `Skip special files` 跳过符号链接/FIFO 等特殊文件选项，普通文件自动灰显跳过），支持新建密钥、已有公钥与纯口令对称加密（对称模式自动跳过并灰显 N/A 字段 4/5/6；新建/对称/改密口令弹窗均带实时字符数指示与默认隐藏的 `Ctrl+R` 显隐切换）；所有路径/别名框支持 `←`/`→`/`Home`/`End`/`Delete`/`Ctrl+W` 光标编辑；加密完成摘要弹窗支持按 `[d]` 一键预填到 `[3] Decrypt`（绝不预填口令、不改动信任锚）；文件浏览器支持 `PgUp`/`PgDn`/`Home`/`End`、`/` 实时过滤、`~` 跳主目录、后缀高亮与会话目录记忆。
- **`[3] Decrypt & Verify`**：输入路径时编辑态对尚未匹配的路径降噪为温和灰色提示，命中普通文件或结束编辑后完整展示免口令密文头透视（透视出对称 `.enc` 自动跳过并灰显 N/A 字段 3/4/5），固定预期签名者信任锚并对 `.pubenc` 默认先验签后发布；内置 `Extract archive (-x)` 开关可将加密目录/多文件归档直解至目标目录（无中间明文 `.tar`，验签与 CTX 全部通过后两阶段校验再严格按 `0700`/`0600` 释放，支持后台进度与 `Esc` 取消回滚）；解密无扩展名匿名密文后在结果摘要中附轻量文件类型识别提示。
- **`[4] Password Gen`**：实时调节口令长度（`12..=1024`，`←` / `→` 步进 1，`[` / `]` 或 `PgDn` / `PgUp` 步进 16），按 `Enter` / `g` 基于拒绝采样生成无模偏差的高熵随机口令（`v` 切换遮蔽/明文，`p` 打开无边框纯文本复制视图，`c` 擦除内存）。
- **实时后台进度与安全取消**：耗时密码学、大文件加解密与安全解包在后台工作线程执行，实时展示阶段流水线（Argon2id → 流式加解密 → 校验 CTX/签名 → 安全解包/原子发布）、进度条与吞吐率；期间按 `Esc` 可安全触发协作取消（退栈清理暂存文件/回滚半途新建目录与文件，并擦除敏感内存）。

---

## 快速开始：加密 → 解密 完整流程

以下是最常见的端到端使用流程。

### Step 1: 加密文件

```bash
yacrypt encrypt secret.txt --label alice
```

输出示例（默认生成匿名随机文件名以隐藏原文件名，默认不写 `.decrypt.txt`，并默认推荐自动生成高熵备份口令）：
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

### Step 2: 解密文件

直接使用本地别名（或私钥备份路径/`>=16` 位指纹前缀）解密并指定输出文件名还原 `secret.txt`：

```bash
yacrypt decrypt 8f3a1c90e4b27d15.pubenc --private-key alice -o secret.txt
```

输入加密时设置的私钥备份密码，即可在落盘前自动强制校验 Ed25519 签名与签名者公钥指纹，并还原 `secret.txt`。

---

## 所有命令

> 支持全局 `--keystore-dir <DIR>` 与环境变量 `YACRYPT_KEYSTORE`（默认使用 `0700` 权限的 `~/.yacrypt/keystore`，不会隐式读取当前工作目录下的 `./keystore` 以防不受信任目录劫持信任锚）。
> 自动化脚本场景可通过 `--passphrase-fd <FD>`（严禁命令行明文传密；`change-key-password` 另支持 `--new-passphrase-fd <FD>`）安全传入非交互口令，并支持 `inspect --json` / `key-list --json` 结构化输出；`encrypt` 原生支持单文件、目录与多路径流式加密（无明文 `.tar` 暂存，配合 `decrypt --extract <DIR>` / `-x` 安全直解）；匿名密文解密落盘后对无扩展名文件提供轻量魔数类型提示（不改动协议与文件名）。
> 在交互式 TTY 下，大文件流式加解密、安全解包与 Argon2id 耗时操作会自动在 `stderr` 绘制单行进度条与阶段提示，按 `Ctrl+C`（`SIGINT`）可触发安全协作取消（退栈清理暂存文件、回滚未完成解包并擦除敏感内存，以状态码 `130` 退出）；交互式口令输入出错时支持最多 **3 次即刻重试**（非 TTY / `--passphrase-fd` 或选错私钥/密文篡改立即失败不误导重输）。

### 1. `tui`（或无参数运行）— 启动交互式终端工作台

```bash
yacrypt
# 或
yacrypt tui
```

### 2. `encrypt` — 加密文件、目录或多路径归档（推荐）

一键加密（支持单个文件、整个目录或多个文件/目录路径；单文件直出原流，目录或多路径自动以无明文临时文件的未压缩 POSIX PAX/USTAR 流直接加密进标准 `SCFv3` / `SGPGv3` 容器，所有 tar 头元数据清零、默认 Fail-Closed 拒绝符号链接/FIFO/套接字/设备节点，传入 `--skip-special` 可显式跳过并汇总上报；默认输出匿名 `<16hex>.pubenc`，且默认不生成 `.decrypt.txt`）；交互式 TTY 下若本地 `keystore/` 已有密钥且未指定 `--new-key` / `--label`，会主动提示选择「复用已有密钥 / 新建密钥对 / 纯口令对称加密」，避免重复建钥（传入 `--new-key` 或非 TTY 保持确定性新建密钥对）：

```bash
yacrypt encrypt <file|dir>... [--skip-special] [--new-key] [--label <alias>] [--output <out>] [--instructions] [--force]
```

使用已有接收方公钥/内联 `ycxpub1...`/本地别名加密（交互式 TTY 下省略 `--key` 或 `--sign-key` 的参数值时可列表选钥；可选传入自有 `--sign-key` 进行签名）：

```bash
yacrypt encrypt <file|dir>... --key [ycxpub1... | x25519_public.asc | label | fp_prefix] [--sign-key [private.asc.enc | label | fp_prefix]] [--skip-special] [--output <out>] [--instructions] [--force]
```

使用纯口令对称加密（`-c` / `--symmetric`，`SGPGv3` STREAM + CTX 格式，带长度混淆填充，无需公私钥，默认输出匿名 `<16hex>.enc`；支持 `--auto-password` 或交互空回车确认一键生成 64 字符高熵强口令）：

```bash
yacrypt encrypt <file|dir>... -c [--skip-special] [--auto-password] [--output <out.enc>] [--force]
```

### 3. `decrypt` — 解密文件或安全直解归档（推荐）

解密公钥混合加密文件（`.pubenc`：采用 `SCFv3` STREAM + CTX 格式；默认要求有效 Ed25519 签名，无签名文件需显式传 `--allow-unsigned`；交互式 TTY 下省略 `--private-key` 时可从本地密钥环列表选钥；`--require-signature` 为 `.pubenc` 默认行为，并可显式拒绝无签名的 `.enc` 对称文件；传入 `--extract <DIR>` / `-x <DIR>` 可在不产生中间明文 `.tar` 的前提下两阶段安全直解目录/多文件归档，与 `-o` 互斥）：

```bash
yacrypt decrypt <file.pubenc> \
    [--private-key <x25519_private_*.asc.enc | label | fp_prefix>] \
    [--signer <ycedpub1... | 64-hex-fingerprint | label | public_<fp>.asc>] \
    [--require-signature] \
    [--allow-unsigned] \
    [--output <out> | --extract <dir>] \
    [--force]
```

解密纯口令对称加密文件（`.enc`：自动检测 `SGPGv3` 头部，无需 `--private-key`；同样支持 `--extract <DIR>` / `-x <DIR>` 安全直解归档；若传入 `--require-signature` 将拒绝解密无签名的 `.enc` 文件）：

```bash
yacrypt decrypt <file.enc> [-c] [-o <out> | -x <dir>] [--force]
```

### 4. `inspect` — 免口令透视加密文件或密钥备份

免口令解析 `.pubenc`（`SCFv3`）、`.enc`（`SGPGv3`）或密钥备份 `.asc.enc`（`SGPGv1`）头部元数据、算法套件、长度填充开关及 Argon2id 参数（`SCFv3` 签名隐藏于末尾 AEAD 密文帧，外层不暴露），并自动比对本地 `keystore/`（支持 `--json` 输出机器可读 JSON）：

```bash
yacrypt inspect <file.pubenc | file.enc | keystore/private_*.asc.enc> [--json]
```

### 5. `key-list`（别名 `keys`）— 列出本地密钥环

扫描并展示本地 `keystore/` 目录下所有密钥对指纹、本地别名及 Ed25519 / X25519 公私钥文件状态（支持 `--json` 输出公开指纹/公钥与索引元数据，绝不含私钥材料）：

```bash
yacrypt key-list [--json]
# 或
yacrypt keys --json
```

### 6. `key-show`（别名 `show-key`）— 展示或管道输出 Bech32m 公钥

展示指定密钥对的规范 Bech32m 公钥（`ycxpub1...` / `ycedpub1...`）与 SHA-256 指纹（本地仅存 1 组密钥时可省略 `[key]` 自动选中，多组密钥时在交互式 TTY 下可列表选钥）；支持 `--x25519-only` / `--ed25519-only` 仅向 `stdout` 输出单行原始公钥，便于管道复制到剪贴板（如 `| pbcopy`）：

```bash
yacrypt key-show [key] [--x25519-only | --ed25519-only]
# 或
yacrypt show-key [key] --x25519-only
```

### 7. `key-verify`（别名 `verify-key`）— 只读备份完好性与口令演练自检

全程只读检查 `keystore/` 目录与私钥备份权限是否符合 `0700`/`0600` 最小权限基线，并在内存中演练解锁 Ed25519 与 X25519 双私钥核验公钥与指纹一致性（零明文落盘，用毕即 `zeroize`；仅存 1 组自有密钥时可省略 `[key]` 自动选中，支持交互式口令错误最多 3 次重试）：

```bash
yacrypt key-verify [key]
# 或
yacrypt verify-key [key]
```

### 8. `gen-keypair` — 生成密钥对

```bash
yacrypt gen-keypair [--label <alias>]
```

生成的文件：

| 文件 | 说明 |
|------|------|
| `keystore/public_<fp>.asc` | Ed25519 公钥（签名验证用） |
| `keystore/x25519_public_<fp>.asc` | X25519 公钥（加密用） |
| `keystore/private_<fp>.asc.enc` | 加密的 Ed25519 私钥 |
| `keystore/x25519_private_<fp>.asc.enc` | 加密的 X25519 私钥 |
| `keystore/recovery_instructions_<fp>.txt` | 恢复说明（含解密命令） |
| `keystore/labels.tsv` | 本地密钥别名索引（指定 `--label` 时写入，`0600` 权限，绝不写入密文） |

### 9. `key-label` — 设置或清除本地密钥别名

设置或清除仅存于本地 `keystore/labels.tsv`（`0600` 权限，绝不写入密文或导出公钥包）的密钥别名（`<key>` 支持现有别名、`>=16` 位指纹前缀或密钥文件路径）：

```bash
yacrypt key-label <key> [label] [--clear]
```

### 10. `key-export`（别名 `export-key`）— 导出自签名合并公钥包

使用本地 Ed25519 私钥对 Ed25519 + X25519 公钥生成自签名绑定包（默认输出 `yacrypt_pubkey_<FP16>.asc`；传入 `-o -` 可直接输出至 `stdout` 供管道复制分享且零落盘；`[key]` 支持本地别名、`>=16` 位指纹前缀或密钥文件路径，交互式 TTY 下省略时可列表选钥）：

```bash
yacrypt key-export [key] [-o <bundle.asc | ->] [--force]
# 或
yacrypt export-key [key] -o -
```

### 11. `key-import`（别名 `import-key`）— 验证并导入对端公钥包

校验 Ed25519 自签名绑定与 X25519 低阶点后，将对端公钥导入本地 `keystore/`（可选通过 `--label` 绑定本地别名）：

```bash
yacrypt key-import <bundle.asc> [--label <alias>] [--force]
# 或
yacrypt import-key <bundle.asc> [--label <alias>] [--force]
```

### 12. `change-key-password` — 轮换本地私钥备份口令

先验证当前旧口令（交互式 TTY 支持最多 3 次重试），通过后再提示输入两遍新口令，并使用全新随机 salt 与 nonce 同步轮换本地 Ed25519 与 X25519 加密私钥备份的保护口令（`[key]` 支持本地别名、`>=16` 位指纹前缀或密钥文件路径，交互式 TTY 下省略时可列表选钥）：

```bash
yacrypt change-key-password [key]
```

### 13. `gen-password` — 生成强密码

```bash
yacrypt gen-password [--length 32]
```

生成指定长度（`12..=1024`，默认 32 字符）的随机密码，使用拒绝采样消除模偏差。

### 14. `encrypt-file-with-key` — 使用已有公钥直接加密

`--public-key` 支持传入内联 Bech32m 公钥 (`ycxpub1...`)、密钥文件路径、本地别名或 `>=16` 位指纹前缀；`--sign-key` 支持私钥路径、别名或指纹前缀；在交互式 TTY 下省略 `--public-key`（或省略 `--sign-key` 的参数值）均可从本地密钥环列表选钥（默认在输入文件同目录输出匿名随机 `<16hex>.pubenc`，采用 `SCFv3` STREAM + CTX 容器）：

```bash
yacrypt encrypt-file-with-key \
    --input document.txt \
    [--public-key <ycxpub1... | x25519_public_*.asc | label | fp_prefix>] \
    [--sign-key [private_*.asc.enc | label | fp_prefix]] \
    [--output <out.pubenc>] \
    [--force]
```

### 15. `decrypt-private-key` — 导出原始 Ed25519 私钥

解密本地 Ed25519 私钥备份并导出 PKCS#8 DER 文件（支持传入 `.asc.enc` 路径、本地别名或 `>=16` 位指纹前缀，交互式 TTY 下省略时可列表选钥；省略 `-o` 时默认在输入私钥备份所在目录生成 `<stem>.der`，通常位于 `0700` 权限的 keystore 目录而非当前工作目录）：

```bash
yacrypt decrypt-private-key [keystore/private_<fp>.asc.enc | label | fp_prefix] [-o output.der] [--force]
```

### 16. `completions` — 生成 Shell 自动补全脚本

向标准输出生成对应 Shell 的自动补全脚本（`powershell` 亦支持别名 `pwsh`）：

```bash
yacrypt completions <bash|zsh|fish|powershell>
```

---

## 安全设计

- 加密文件（`.pubenc`：`SCFv3`；`.enc`：`SGPGv3`）与私钥备份容器（`.asc.enc`：`SGPGv1`）均包含独立 magic header + 版本号，并通过 AAD `type` 字段（`type=file`、`type=ed25519`、`type=x25519`）严格做密码学域分离，防止格式或用途混淆；已彻底下线 `SCFv1` / `SCFv2` / `SGPGv1 type=file` / `SGPGv2` 数据容器，杜绝协议降级攻击面
- **STREAM 分块 + 32B CTX 密钥与头部承诺（CMT-4）**：`SCFv3` 与 `SGPGv3` 采用 64 KiB STREAM 分块加密（每块独立 24B XNonce 编码 `nonce_prefix || chunk_index || is_final`，完整外层头摘要 `header_hash` 绑定全部块 AAD），末尾 `0x03` 帧附带 32B CTX 密钥承诺标签与 `total_plaintext_len` / `total_data_chunks` 校验及 EOF 探测，免疫多密钥碰撞（Invisible Salamanders）、分块重排/截断与尾随注入
- **防已知明文离线比对（`SCFv3`）**：新建 `.pubenc` 默认保留 Ed25519 数字签名，但将签名数据与签名者公钥整体移入末尾 `0x03` 加密帧（Sign-then-Encrypt，转录本绑定 `ephemeral_pub || recipient_pub || header_hash || total_plaintext_len || SHA256(plaintext)`），外层 `flags` 恒为 `0x00`、不暴露任何可验证签名或签名者指纹
- **默认隐藏精确字节数与敏感度层级**：`SCFv3` 与 `SGPGv3` 默认通过 `0x02` 随机填充块与末尾帧施加最小底线 + `OsRng` 随机抖动 + Padmé 对齐的长度混淆填充；Argon2id 统一采用 RFC 9106 默认成本 (`m=64 MiB, t=3, p=4`) 且不暴露分级档位开关，避免外层头泄露文件重要程度
- **Bech32m 自描述公钥防误用**：新生成与导入的公钥默认编码为 `ycxpub1...`（X25519）与 `ycedpub1...`（Ed25519），在编码层通过 BIP-350 强校验和与独立 HRP 跨机确定性拦截算法误传与拼写错误（兼容读取存量 Base64 `.asc`）
- **Verify-Before-Visible 双模解密**：`<= 128 MiB` 纯内存缓冲零未验证字节触盘；`> 128 MiB` 流式写入同目录隐藏 `0600` `.yacrypt_dec_<16hex>`（绑定 RAII 清理守卫），仅在全部 CTX 承诺、Ed25519 `verify_strict()` 与信任锚核验通过后原子发布
- 所有敏感密钥材料使用按对象页隔离内存锁定（`LockedBytes` / `LockedArray<N>`）并在使用后立即通过 `zeroize` 清零（含 TUI 预分配口令缓冲）
- **零明文中间文件的目录/多文件安全归档与两阶段解包**：目录或多路径输入按字典序流式封装为未压缩 POSIX PAX/USTAR 字节流直入 `SCFv3` / `SGPGv3`（不压缩以规避压缩侧信道与解压炸弹，所有 tar 头元数据清零 `uid=0`/`gid=0`/`mtime=0`/`0700`/`0600`，默认 Fail-Closed 拒绝符号链接/FIFO/设备节点，打开各普通文件时校验 `O_NONBLOCK | O_NOFOLLOW` 及字节长度/EOF 防并发 TOCTOU）；`--extract <DIR>` / `-x` 永不自动解压普通 `.tar`，仅在全部 STREAM 分块、32B CTX 承诺与 Ed25519 签名 + 信任锚验真之后先执行零落盘 Pass 1（校验头/校验和/类型白名单仅普通文件与目录/严格相对路径与控制字符及 BiDi/深度与条目硬上限/去重与冲突预检），再通过 Unix `openat(..., O_NOFOLLOW | O_DIRECTORY)` 逐级以 `0700`/`0600` 写入，失败或取消时逆序回滚本轮新建项
- 输出与私钥文件默认使用 `create_new` + `O_NOFOLLOW` + `0o600` 权限写入，拒绝跟随符号链接、非普通文件与静默覆盖既有文件；`--force` 覆盖宽松权限旧文件时自动原子替换全新 `0600` inode
- `.pubenc` 解密默认强制验证 Ed25519 数字签名（处理不可信来源输入时切勿传入 `--allow-unsigned`）；跨不可信渠道接收文件时，建议使用 `--signer <ycedpub1... | 64-hex-fingerprint | label | public_<fp>.asc>` 固定预期签名者信任锚，当密文容器类型同样不可信时，可额外传入 `--require-signature` 明确拒绝无签名的纯口令对称 `.enc` 文件
