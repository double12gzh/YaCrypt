# 开发教训

修改前阅读；条目记录规则、事件证据和验证。可自动判定的规则优先固化为检查。
一般经验重复出现时合并到工程规范；严重安全问题不等重复发生。

## YC-001：完整门禁只维护一个入口

旧 CI/hook 的默认 Cargo 包选择与 check 技能的 --workspace 范围不同。
有根 package 的 workspace 默认测试可能漏掉成员 crate 的单元测试。
使用统一入口并让故障成员测试阻断它；工具缺失或审计失败仍须报告，不能绕过。
本轮事实和结果见 [任务](docs/tasks/YC-001.md) 与 [复盘](docs/tasks/YC-001-retrospective.md)。

## YC-001：Git 测试隔离配置与环境，不只隔离目录

首轮独立验收用临时模拟的全局 hooksPath 证明测试会写到 fixture 仓库外；
Git hook 还可能传入 GIT_DIR/GIT_INDEX_FILE。测试清理 GIT_*、隔离 HOME/全局与系统 Git 配置，
并用外部 hook 内容不变的断言防复发。另验证同内容 hook 的执行位，而不只比较字节。
证据见 [独立验收](docs/tasks/YC-001-acceptance.md)。Seen：2026-11-01（一次）。

## YC-002：按协议处理路径，验证绑定干净 checkout

独立验收发现 `.strip()` 会把 Git diff 首个路径的前导空格删除，从而绕过允许目录判断；
finish 仅核对目标 ref 时也会接受脏工作区。路径保留原始分隔内容，验收同时核对目标 checkout、
分支、SHA 和干净状态；不要用 `.git` 字符串前缀误禁 .github 等合法治理路径。
三个问题均已加入 scripts/test_agentctl.py 的回归。Seen：2026-11-01（一次）。
证据：[YC-002 独立验收](docs/tasks/YC-002-acceptance.md)。

## YC-005：真实进程与 CLI 路径也必须进入验收

仅导入模块的测试漏掉了 CLI 作为 __main__ 加载的 Error 类身份差异；独立 Claude 审查后增加真实 CLI 回归。
执行快照必须在提交前后稳定，包括删除和重命名。正常退出也需停止本次进程组，之后才保存快照。
不能用服务 SUCCESS、手工工具标签或格式不合规的 PASS 代替有效产物；原始回执与提交 SHA 必须可追溯。
证据：[真实 agy 复盘](docs/tasks/YC-005-retrospective.md)。Seen：2026-11-01（一次）。

## EV-fc87a9cc433a：自动探针的已验证记录

探针 snapshot_directory_replacement 在 e423762366a47a2a422e58f7edf168f42c637d7a 失败，在 9a27ea19ef03f1993871e5bc98e37a2ab4877555 通过。
这是一条事实记录，尚未自动晋升为工程规范。证据见 [复盘](docs/tasks/EV-fc87a9cc433a-retrospective.md)。

## YC-007：协议、审查与恢复都要绑定可复现事实

真实 pi 完成事件可带 agent_settled；只凭退出码或单一末事件判断会丢弃合法产物。显式 responseModel 冲突应拒绝，不能用工具标签证明模型。审查的阻塞意见须核对源码与复现，非阻塞建议不等于失败；保留原结论并显式复核，不能改写成 PASS。恢复前先检查租约能覆盖验证时间，过期不先消耗门禁/模型资源。上述协议、失败不重派、worktree 隔离与租约边界已有回归。见 [复盘](docs/tasks/YC-007-retrospective.md)。Seen：2026-11-01（一次）。

## YC-008：验证实际入口解释器，不能仅核对 Python 版本

同机 Homebrew Python 提供 waitid/WNOWAIT，Apple Python 3.9.6 没有。完整门禁在前者通过并不能证明用户终端的后者可启动。CLI 在台账副作用前做能力检查，必要时选择已安装兼容解释器；子进程 PATH 用绝对目录以跨 worktree cwd 保持有效，不降级 PID 保留和进程组清理。加入真实 Apple Python 单轮 watch 和无候选失败检查。见 [任务](docs/tasks/YC-008.md)。

## EV-265392763f90：任务的已验证记录

经显式批准的任务 QP-f9cdaa40e2b1456a 在 ce73ae9efb7f17d6dc278e92d836743f688a87d8 完成回归与独立验收；源诊断状态见复盘，不推断原完整门禁失败。
这是一条事实记录，尚未自动晋升为工程规范。证据见 [复盘](docs/tasks/EV-265392763f90-retrospective.md)。

## YC-009：质量门禁通过不等于覆盖了产品验收

原门禁通过，但 80×12 文件浏览器会隐藏选中项；原测试只断言不崩溃。新增可见性回归在旧实现失败、修复后通过，并验证导航、缩放和路径保留。列表容量从实际视口推导，不用固定最少行数；显示裁剪不改变底层文件路径。测试覆盖缺口可经独立复现与显式批准成为任务，不把通过的诊断改写成失败。模型超时/上游断流不是代码验收结论；保留原回执，显式恢复或选择已授权的独立验收服务。见 [复盘](docs/tasks/YC-009-retrospective.md)。

## YC-010：默认最高保密、长度混淆与元信息防泄密红线

对密文（尤其是 `.tar` 归档）的侧信道与元信息审计表明，即便攻击者没有解密密钥，仍可能通过外层文件名、精确字节数、外层明文签名公钥/标志位、已知完整原文件比对、伴生明文指引或 Shell 参数历史推断文件内容。为此已确立以下不可逆配置升级与淘汰项（回归守卫见 [tests/security_invariants.rs](tests/security_invariants.rs) 与 [AGENTS.md](AGENTS.md) 1.5 节）：
- **淘汰并彻底下线旧版业务文件容器**：业务文件公钥混合加密与解密唯一支持 `SCFv2`（Sign-then-Encrypt，Ed25519 签名与公钥内嵌于 AEAD 密文内层并绑定域前缀与接收方公钥，外层 `flags` 恒为 `0x00`），纯口令对称文件加密与解密唯一支持 `SGPGv2`（`SGPGv1` 严格专用于 `keystore/*.asc.enc` 私钥备份）；已彻底下线 `SCFv1` 与无填充 `SGPGv1 type=file` 解密和 `inspect` 分支，从根源消除旧协议跨协议签名重放与降级攻击面。
- **强制长度混淆填充边界**：在 `constants.rs` 启用 Padmé + 随机抖动（`PADDING_MIN_FLOOR_BYTES = 1024`、`PADDING_MIN_JITTER_BYTES = 64`、`PADDING_MAX_JITTER_CAP_BYTES = 4 * 1024 * 1024` 即 4 MiB 上限），严禁缩小或关闭默认填充。
- **去掉默认明文文件名与伴生指引**：默认输出路径改为同目录随机 `<16hex>.pubenc` / `<16hex>.enc`，不再默认生成 `<原文件名>.pubenc/.enc`；CLI 与 TUI 默认不再生成 `.decrypt.txt`（改为 `--instructions` 显式开启）。
- **去掉密钥身份参数并默认强口令与强制验签**：移除 `gen-keypair` 的 `name`/`email` 位置参数（避免残留 Shell 历史或被写入元数据）；新建密钥备份默认自动生成高熵随机口令；CLI `.pubenc` 解密默认强制验签（需 `--allow-unsigned` 才豁免）。
- **严禁低熵数据写入 AAD**：姓名、邮箱、文件名及其哈希均不得写入外层 AAD（防字典还原）。任何以“便利性”为由回调上述默认值的请求，Agent 必须先向用户警示保密降级风险并拒绝静默修改。

## YC-011：macOS XNU PTY 必须在排空 master 前持有父进程 `FD_CLOEXEC` slave 句柄

在 macOS（XNU `bsd/kern/tty_pts.c`）上，当短生命周期子进程向 PTY slave 写入错误文案后迅速退出并关闭最后一个 slave 文件描述符时，内核 `ptsclose()` -> `ttyclose()` -> `ttyflush()` 会直接清空 PTY 输出队列中尚未被父进程 `master.read()` 读取的字节，导致 `run_with_pty` 返回非零退出码但 `transcript` 为空（`v3.0.0` `check-macos` 在 `tests/cli_e2e.rs:1218` 命中，受控复现 50/50 必现）。在父进程保留一份带 `FD_CLOEXEC` 的 `dup(slave_fd)` 直至 `child.try_wait()` 返回退出且排空全部 `master` 字节后再释放，可将该竞态降至 0/50，且在 Linux 与 macOS 上一致生效。Seen：2026-12-30（一次）。

## YC-012：手动 SQLite 事务上下文必须按 `in_transaction` 条件回滚并将 `BEGIN IMMEDIATE` 纳入 `try`

在 `scripts/agentctl.py` 的 `Ledger.transaction()` 中，当进程信号（如 `SIGHUP`）恰在 SQLite `COMMIT` 的 C 层 `fsync()` 期间到达时，SQLite 会先完成提交（`db.in_transaction` 变为 `False`），随后 CPython 在返回 `try:` 块内检查待决信号并抛出 `KeyboardInterrupt`；旧实现在 `except BaseException:` 中无条件调用 `ROLLBACK`，触发 `sqlite3.OperationalError: cannot rollback - no transaction is active` 掩盖了 `KeyboardInterrupt`，导致 `agy_runner.execute()` 将其误判为普通 `failed` 而未抛出中断 `Error`（`v3.0.0` `check-governance` 在 `scripts/test_agy_runner.py:293` 命中，受控复现 138/147 次触发）；同时 `BEGIN IMMEDIATE` 位于 `try:` 之外，若在该边界被中断会遗留未关闭事务。将 `BEGIN IMMEDIATE` 移入 `try:` 且仅在 `started and self.db.in_transaction` 为真时执行 `ROLLBACK` 后，压测降至 0/61，并已在 [test_agentctl.py](scripts/test_agentctl.py) 与 [test_agy_runner.py](scripts/test_agy_runner.py) 固化确定性边界回归。Seen：2026-12-30（一次）。
