# 开发与交付

## 产品与治理双门禁入口

[scripts/verify.sh](../../scripts/verify.sh) 是纯产品 Rust 质量门禁（不依赖 Python 或 `waitid`）：定义检查顺序和 workspace 范围（Cargo 格式、clippy 复杂度与体量门禁 `-D warnings`、全工作区测试、构建与 `cargo deny --locked check`）；任一步失败立即非零退出，仅全部通过打印 `VERIFY PASS`。
[scripts/verify-governance.sh](../../scripts/verify-governance.sh) 是独立的仓库交付契约与 AI 协作治理门禁（运行 6 套 Python 回归脚本，自带 POSIX `waitid/WNOWAIT` 解释器发现 shim），全部通过打印 `VERIFY GOVERNANCE PASS`。
二者均从自身位置定位仓库，无跳过参数，不自动安装工具、不格式化源码、不清理 target、不改审计政策。

调用者：check 技能、release 准备技能、Makefile 的 `verify`/`all`（产品门禁）、`verify-governance`（治理门禁）、`verify-all`（全量双门禁）、
[原生 hook](../../.githooks/pre-commit)、[pre-commit 配置](../../.pre-commit-config.yaml)
与 [CI workflow](../../.github/workflows/cicd.yml)（其中 `check-governance` 独立执行 `scripts/verify-governance.sh`，`check-linux`/`check-macos`/`check-macos-fallback` 执行 `scripts/verify.sh`）。分项 Make/Cargo 命令仅用于调试。
`make all` 现在执行产品门禁，既不格式化/clean，也不生成 release 构建；发布构建仍显式运行。

[install-hook.sh](../../scripts/install-hook.sh) 使用 Git 解析的 hook 路径，支持 linked worktree；
幂等安装同内容 hook，已有不同 hook 时保留并报错，由使用者迁移。
多个 worktree 可能共用 hooks，hook 在运行时解析当前 checkout 根目录。
不需要同时安装原生 hook 和 pre-commit；二者任选，CI 不依赖本地 hook 存在。

## 发布交接与边界

当前 CI 将验证与同机发布构建拆分为 `check-msrv`、`check-linux` 与 `check-macos` 三个并行 job（所有 GitHub Actions 均锁定 40 位 Commit SHA，缓存 `~/.cargo/bin/cargo-deny`，依赖 `Cargo.toml` 的 `strip = true` 而不再执行冗余外部 `strip`，且已移除 `docs/**` 和 `*.md` 的 `paths-ignore`，确保文档断链与治理测试始终生效）：`check-msrv`（`ubuntu-24.04` + Rust `1.88`）显式通过 `cargo +${{ steps.msrv.outputs.name }} check --locked --workspace --all-targets --all-features`（并前置校验 `rustc` 版本为 `1.88.x`，防止根目录 `rust-toolchain.toml` 静默切回 `stable`）实编校验 MSRV；`check-linux`（`ubuntu-24.04`）在全部 push、PR、`v*` tag 与手动触发上运行完整门禁；`check-macos`（默认 `macos-15`，手动 `workflow_dispatch` 可选切 `macos-26` 或 `macos-15-intel`）仅在 PR、`v*` tag 与手动触发上运行（跳过普通分支 push，消除 `main` 与 tag 同刻推送互抢 GitHub ARM64 托管池）；并配备 Fail-Closed 兜底 job `check-macos-fallback`（仅在 `!cancelled() && needs.check-macos.result == 'cancelled'` 即平台排队 15 分钟强杀时自动切至独立 `macos-15-intel` 池重跑完整门禁与双架构构建，遇真实测试失败 `failure` 时严格跳过绝不绕过）。当事件为 `v*` tag 发布或手动 `workflow_dispatch` 时，通过门禁的 runner 同机顺次完成跨平台 release 构建与产物上传（`ubuntu-24.04` 构建 `x86_64-unknown-linux-gnu`，单台 macOS runner 顺序构建 `aarch64-apple-darwin` 与 `x86_64-apple-darwin`）。
tag 的 `publish-crate`（最小权限 `contents: read`，前置校验 tag 与双 `Cargo.toml` 版本一致并附带 `User-Agent` 请求 `crates.io`）与 `create-release`（均接入 `environment: release` 保护、同步前置校验 tag 与双 `Cargo.toml` 版本一致、使用 `merge-multiple: true` 扁平化产物并强制校验 Linux/macOS 三份归档齐备及 `.sha256`、`git-cliff` SHA-512 校验、按 Commit SHA 锁定的官方 `sigstore/gh-action-sigstore-python` 隔离签名生成 `.sigstore.json`、随机分隔符写入 `$GITHUB_OUTPUT`）均依赖 `[check-linux, check-msrv, check-macos, check-macos-fallback]` 且要求 `check-linux == success`、`check-msrv == success` 与 `(check-macos == success || check-macos-fallback == success)`，彼此独立；
GitHub Release 存在不代表 crates.io 发布成功。远端保护规则未在本地验证。
候选分支集成、main 合并、推送和发布分开记录，后续交付需要对应授权；没有后台调度器。
当前 [协作闭环](coordination.md) 支持真实多运行器、质量证据提案、显式批准任务及候选反馈；自动循环不获得 main/push/release 权限。
