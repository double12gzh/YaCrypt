#!/bin/bash
# setup-dev.sh - 设置开发环境

set -euo pipefail

echo "Setting up Rust development environment..."

# 必需门禁工具（失败必须直接中止，不允许吞掉错误）
if ! command -v cargo-deny >/dev/null 2>&1; then
    echo "Installing mandatory gate tool cargo-deny..."
    cargo install cargo-deny --version 0.20.2 --locked
else
    echo "✅ cargo-deny already installed"
fi

# 可选开发辅助工具（仅包含稳定版工具链可编译的工具）
OPTIONAL_TOOLS=(
    "cargo-audit"
    "cargo-outdated"
    "cargo-watch"
    "cargo-expand"
    "cargo-bloat"
)

for tool in "${OPTIONAL_TOOLS[@]}"; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Installing $tool..."
        cargo install --locked "$tool" || echo "⚠️ Failed to install optional tool $tool"
    else
        echo "✅ $tool already installed"
    fi
done

# Resolve the repository from this script, including when invoked from a worktree.
bash "$(dirname "${BASH_SOURCE[0]}")/scripts/install-hook.sh"

echo "Development environment ready!"
