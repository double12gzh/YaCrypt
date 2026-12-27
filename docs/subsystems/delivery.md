# 开发与交付

## 唯一完整门禁

[scripts/verify.sh](../../scripts/verify.sh) 定义检查顺序和 workspace 范围；
任一步失败立即非零退出，仅全部通过打印 VERIFY PASS。它从自身位置定位仓库，
无跳过参数，不自动安装工具、不格式化源码、不清理 target、不改审计政策。
Python 回归检查先运行，Cargo 格式、lint（工作区 `[workspace.lints.clippy]` 已激活 [.clippy.toml](../../.clippy.toml) 全部复杂度与体量阈值，经 `-D warnings` 阻断回归）、测试、构建和依赖审计随后执行。

调用者：check 技能、release 准备技能、Makefile 的 verify/all、
[原生 hook](../../.githooks/pre-commit)、[pre-commit 配置](../../.pre-commit-config.yaml)
与 [CI check job](../../.github/workflows/cicd.yml)。分项 Make/Cargo 命令仅用于调试。
`make all` 现在执行门禁，既不格式化/clean，也不生成 release 构建；发布构建仍显式运行。

[install-hook.sh](../../scripts/install-hook.sh) 使用 Git 解析的 hook 路径，支持 linked worktree；
幂等安装同内容 hook，已有不同 hook 时保留并报错，由使用者迁移。
多个 worktree 可能共用 hooks，hook 在运行时解析当前 checkout 根目录。
不需要同时安装原生 hook 和 pre-commit；二者任选，CI 不依赖本地 hook 存在。

## 发布交接与边界

当前 CI 的 `check` 在 `ubuntu-24.04` 与 `macos-15` 双平台矩阵上对全量分支 push 与 PR 执行完整门禁（已移除 `docs/**` 和 `*.md` 的 `paths-ignore`，确保文档断链与治理测试始终生效）；当事件为 `v*` tag 发布或手动 `workflow_dispatch` 时，在同一台已通过门禁的 runner 上顺次完成跨平台 release 构建与产物上传（`ubuntu-24.04` 构建 `x86_64-unknown-linux-gnu`，单台 `macos-15` 顺序构建 `aarch64-apple-darwin` 与 `x86_64-apple-darwin`），避免发布链路二次排队等待稀缺的 GitHub 托管 `macos-15` ARM64 runner。
tag 的 `publish-crate`（最小权限 `contents: read`，前置校验 tag 与双 `Cargo.toml` 版本一致并附带 `User-Agent` 请求 `crates.io`）与 `create-release`（均接入 `environment: release` 保护、使用 `merge-multiple: true` 扁平化产物并自校验 `.sha256`、`git-cliff` SHA-512 校验、按 Commit SHA 锁定的官方 `sigstore/gh-action-sigstore-python` 隔离签名生成 `.sigstore.json`、随机分隔符写入 `$GITHUB_OUTPUT`）均依赖 `check`，彼此独立；
GitHub Release 存在不代表 crates.io 发布成功。远端保护规则未在本地验证。
候选分支集成、main 合并、推送和发布分开记录，后续交付需要对应授权；没有后台调度器。
当前 [协作闭环](coordination.md) 支持真实多运行器、质量证据提案、显式批准任务及候选反馈；自动循环不获得 main/push/release 权限。
