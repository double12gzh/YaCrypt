# CLI 与 TUI

[main.rs](../../src/main.rs) 启动时先调用 `disable_core_dumps`（设置 `RLIMIT_CORE=0` 及 Linux `PR_SET_DUMPABLE=0`）与零终端 I/O 的 `try_mlockall`（仅在非 TUI 模式向 `stderr` 输出失败告警，避免污染 Alternate Screen），解析全局 `--keystore-dir` 并通过 Clap 分发，
顶层错误与 CLI/TUI 输出统一经 `sanitize_for_terminal` 转义控制字符、Unicode BiDi 欺骗符及零宽不可见字符。无参数运行在交互式 TTY 进入 [tui/mod.rs](../../src/tui/mod.rs)，
在非 TTY 环境自动输出帮助信息并以状态码 `0` 退出；显式 `yacrypt tui` 在非 TTY 返回可读错误。
其他子命令进入 [cli/](../../src/cli/mod.rs)（按 `args`/`helpers`/`key_cmds`/`crypto_cmds`/`completions` 拆分子模块，含 `key-export`、`key-import`、`change-key-password`、
`key-label`、`completions`，其中 4 种 Shell 补全均支持 `help <TAB>` 子命令补全，Bash 正确处理含空格路径与 `--keystore-dir=` 分词，PowerShell 遵循 `$cursorPosition` 与 `--keystore-dir=` 目录补全），通过 `yacrypt-core` 的两阶段预检事务句柄（`PreparedPubencDecrypt`、`PreparedSymmetricEncrypt`、`PreparedSymmetricDecrypt`、`PreparedKeyBundleExport`）与 `inspect_file` 在选钥与提示口令前一次性完成有界普通文件单句柄打开、输出路径冲突/父目录/`(dev, ino)`、公钥算法类型、密钥角色及签名要求预检，且口令确认交互在首次输入后即校验长度（`12..=1024`，与 `gen-password` 边界一致）；交互式 TTY 下省略选钥时通过
`dialoguer::Select` 列表选钥，`encrypt --sign-key` 显式依赖 `--key`，冲突参数通过 Clap `conflicts_with` 前置拒绝。CLI `gen-keypair` 已移除易留存 Shell 历史的 `name`/`email` 位置参数，且新建私钥备份口令交互默认首选自动生成 48 字节高熵随机口令；CLI `encrypt` 默认输出匿名 `<16hex>.pubenc`/`.enc` 并默认跳过 `.decrypt.txt`（需显式 `--instructions` 才写入）；CLI `decrypt-private-key` 未指定 `--out` 时默认在输入密钥同目录（通常为 `0700` keystore）生成 `<stem>.der`（避免裸私钥落入当前工作目录）并显式打印明文私钥风险告警；CLI `decrypt` 对 `.pubenc` 默认要求有效 Ed25519 签名（与 TUI 对齐，无签名 `.pubenc` 需显式 `--allow-unsigned` 放行），对 `.enc` 对称容器仅在显式传入 `--require-signature` 或 `--signer` 时拒绝。

TUI 的 [app/](../../src/tui/app/mod.rs)（按 `types`/`keyring`/`browser`/`encrypt`/`decrypt`/`modals` 拆分子模块）管理 4 个标签页、弹窗、口令缓冲（`Drop` 兜底清零）与操作状态；
[i18n.rs](../../src/tui/i18n.rs) 提供双语（`UiLang::{En, Zh}`）支持与内置文件指南：`TuiApp::new` 固定默认 `En` 保证测试确定性，
真实终端入口通过 `detect_initial` 按 `<keystore_dir>/ui_lang`（非阻塞普通文件校验）>`YACRYPT_LANG`>`LC_ALL`/`LC_MESSAGES`/`LANG` 识别语言，
运行中可通过 `Shift+L` 或 `F2` 实时切换中英文，并在 `keystore_dir` 已存在时按 `0600` 写入 `<keystore_dir>/ui_lang`（绝不擅自建空目录）；
[ui/](../../src/tui/ui/mod.rs)（按 `tabs`/`modals` 拆分子模块）负责无副作用绘制，TestBackend 测试覆盖无头渲染：
- 字符输入过滤 `CONTROL` / `ALT` / `SUPER` / `META` 修饰键，支持 `Ctrl+U` 清空/清零、`Ctrl+H` 退格，口令长度校验与掩码统一按 `.chars().count()` 计数；
- 对称加密采用 `SymmetricPassword` 双框确认；自动生成 64 字符备份口令采用已保存复选确认锁、最小宽度保障单行展示、展示用途说明及本次加密输出路径提示、提供 `[p]` 无边框自动换行复制视图，确认关闭并清零秘密缓冲后自动衔接展示 `OperationSummary`；
- 加解密完成后均展示居中 `OperationSummary` 结果摘要弹窗（含自动口令新密钥加密关闭备份弹窗后的自动衔接），直观展示模式、产物路径、签名/指纹与跨电脑注意事项，并可直接按 `?` 进入说明指南；
- `[1] Keyring` 详情面板内联展示 5 类密钥文件的用途与保密级别；非空密钥环按 `Enter` 直接选中当前高亮密钥并切往 `[2] Encrypt`（仅空密钥环按 `Enter` 或任意时刻按 `'n'` 打开新建密钥对弹窗，支持可选本机 `0600` 别名输入并在关窗前预检别名格式与重名冲突），按 `'e'` 前置校验 Ed25519 私钥类型后可解锁导出自签名合并公钥包（支持 `Ctrl+O` 文件浏览器，输出冲突聚焦路径栏、口令失败聚焦口令栏），按 `'i'` 可验证自签名并导入对端合并公钥包（可选本机别名与 `Ctrl+O` 浏览，按别名/覆盖/文件错误精准聚焦对应字段），按 `'p'` 前置校验双私钥备份类型后可轮换口令，`?` / `F1` 在任意页面（含摘要弹窗内）呼出可滚动的 `HelpGuide` 文件作用、受众、保密与跨电脑使用指南；
- `[2] Encrypt` 启动时若本地已有完整自有密钥对则默认选中首组自有密钥（避免重复生成新密钥对），默认勾选跳过生成伴生 `.decrypt.txt`（`enc_no_instructions = true`），输出路径留空时生成匿名随机名 `<16hex>.pubenc`/`.enc`（`pending_encrypt_output` 在前置校验时单次锁定，确保预检与落盘路径一致），新建密钥对弹窗默认启用自动生成 48 字节高熵备份口令（`auto_generate = true`）；同时支持接收方公钥（含导入的对端公钥、外部 `.asc` 及直接粘贴的内联 Bech32m `ycxpub1...`）与自有签名私钥（仅列含 `ed25519_enc_path` 条目或无签名，弹窗前预检 `type=ed25519` 且仅在口令/AEAD 解锁失败时保留口令弹窗重试）解耦选择，密钥环刷新按指纹保持已选项；
- `[3] Decrypt` 在输入路径变更时立即清空 `dec_last_verified_fp`，私钥仅列自有 `x25519_enc_path` 并在弹出口令前预检 `type=x25519`，`Expected Signer` 默认锚定解密密钥所有者（支持本地密钥环可验签条目 `verifiable_signer_keys()`、内联 Bech32m `ycedpub1...`、64 位指纹或 `public_<FP>.asc` 路径，并在预检与执行阶段强制读取核验 `public_<FP>.asc` 存在性、弱公钥与指纹一致性，编辑或清空手动签名者栏时同步重置下拉选择为默认，绝不从密文头自动预填），对无签名对称容器 (`SGPGv3`) 显式指定签名者时标黄预警并拦截；`SCFv3` 因签名隐藏于末尾 AEAD 密文帧，透视栏显示“已随密文内层加密”、STREAM+CTX 与长度填充状态，不前置误报无签名，而在解密阶段严格执行 `128 MiB` 双模先验后显（已下线的 `SCFv1`、`SCFv2`、`SGPGv1 type=file` 与 `SGPGv2` 在透视阶段即报错拒绝）；
- `[1] Keyring` 与文件浏览器均按视口实际高度切片滚动，保证选中项始终可见，`HelpGuide` 亦随终端真实视口与 `Resize`/语言切换动态计算精确折行滚动上限（杜绝触底空滚与回滚空按），文件浏览器 `format_selected_path` 仅规范化父目录而不对叶节点调用 `canonicalize()`，显式标注符号链接并在输出路径浏览器（`EncryptOutput` / `DecryptOutput` / `KeyExportOutput`）中拒绝选中符号链接文件（维护 `O_NOFOLLOW` 保护），同时支持按空格选定目录前缀；导出/导入公钥包弹窗默认路径提示与后端 `yacrypt_pubkey_<FP16>.asc` 一致；耗时密码学与大文件加解密前先绘制进度遮罩并在返回后排空积压按键；输错口令立即清零旧缓冲并保留弹窗供重试；路径栏未进入编辑态时防单次误触 `'q'` 直接闪退。
[tui_viewport.rs](../../tests/tui_viewport.rs) 固化 80×12 等窄小窗口与长 Unicode 路径/名称测试。

[tui/mod.rs](../../src/tui/mod.rs) 开启 `EnableBracketedPaste`（流式剥离控制符、BiDi 欺骗符及零宽字符写入口令与路径框，无未清零中间堆副本，并在事件分发与排空丢弃时经 RAII/`Zeroize` 立即擦除粘贴缓冲）、支持 `KeyEventKind::Repeat` 并采用事件驱动重绘，弹窗分发经 `std::mem::replace` 零克隆移动（避免 `FileBrowser` 每键深拷贝条目列表）且渲染口令视图直接借用 `Zeroizing<String>` 切片（不产生未清零临时堆副本），使用 `TerminalSessionGuard`（正常退出与提前返回经 RAII `Drop`、release `panic = "abort"` 下由同序 Panic Hook）按已成功进入的状态逆序恢复
Bracketed Paste、Alternate Screen、光标可见性、Raw Mode 与 Panic Hook，并通过注入式 `TerminalLifecycleOps` 单测验证初始化半途失败回滚。

验收：单测验证状态、恢复守卫与无头绘制，[cli_e2e.rs](../../tests/cli_e2e.rs) 使用 PTY 驱动口令交互与补全语法校验。
渲染测试不代替真实终端的输入、取消与退出检查；UI 变更报告需注明两种证据及未执行项。
完整门禁见 [验证](../verification.md)。
