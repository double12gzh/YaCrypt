# Makefile for YaCrypt

# 确保 cargo 在 PATH 中
export PATH := $(HOME)/.cargo/bin:$(PATH)

# 项目名称
PROJECT_NAME = yacrypt
BINARY = target/release/$(PROJECT_NAME)
BINARY_DEBUG = target/debug/$(PROJECT_NAME)

# 默认目标
.DEFAULT_GOAL := help

# 构建发布版本（始终委托 Cargo 增量图，避免非 PHONY 目标在产物已存在时跳过重新编译）
.PHONY: build release
build: ## 构建发布版本
	@echo "构建发布版本..."
	cargo build --release --locked
	@echo "构建完成: $(BINARY)"

release: build ## 构建发布版本（与 build 相同）

# 构建调试版本
.PHONY: debug
debug: ## 构建调试版本
	@echo "构建调试版本..."
	cargo build --locked
	@echo "构建完成: $(BINARY_DEBUG)"

# 清理构建产物
.PHONY: clean
clean: ## 清理构建产物
	@echo "清理构建产物..."
	cargo clean
	@echo "清理完成"

# 运行测试
.PHONY: test
test: ## 运行全工作区测试
	@echo "运行测试..."
	cargo test --locked --workspace --all-features
	@echo "测试完成"

# 检查代码（不构建）
.PHONY: check
check: ## 检查全工作区代码（不构建）
	@echo "检查代码..."
	cargo check --locked --workspace --all-targets --all-features
	@echo "检查完成"

# 代码格式化
.PHONY: fmt
fmt: ## 格式化全工作区代码
	@echo "格式化代码..."
	cargo fmt --all
	@echo "格式化完成"

# 运行 clippy 检查
.PHONY: clippy
clippy: ## 运行全工作区 clippy 检查
	@echo "运行 clippy 检查..."
	cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
	@echo "clippy 检查完成"

# 安装到系统路径
.PHONY: install
install: ## 安装到系统路径
	@echo "安装到系统路径..."
	cargo install --path . --locked
	@echo "安装完成"

# 完整构建流程（清理 + 构建）
.PHONY: rebuild
rebuild: clean build ## 清理并重新构建

.PHONY: audit
audit: ## 运行 RustSec 漏洞审计
	@if command -v cargo-audit >/dev/null 2>&1; then \
		cargo audit; \
	else \
		echo "Installing cargo-audit..."; \
		cargo install cargo-audit --version 0.22.2 --locked; \
		cargo audit; \
	fi

.PHONY: security
security: audit ## 安全扫描
	@if command -v cargo-deny >/dev/null 2>&1; then \
		cargo deny --locked check; \
	else \
		echo "Installing cargo-deny..."; \
		cargo install cargo-deny --version 0.20.2 --locked; \
		cargo deny --locked check; \
	fi

.PHONY: dev
dev: ## 设置开发环境
	@echo "Setting up development environment..."
	@bash setup-dev.sh
	@echo "Development environment ready!"

.PHONY: verify verify-governance verify-all all
verify: ## 全工作区纯 Rust 产品质量门禁（不清理构建产物）
	bash scripts/verify.sh

verify-governance: ## 仓库协作、交付契约与治理脚本门禁（Python 回归）
	bash scripts/verify-governance.sh

verify-all: verify verify-governance ## 运行完整产品门禁与治理门禁

all: verify

# 显示帮助信息
.PHONY: help
help: ## 显示此帮助信息
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-15s\033[0m %s\n", $$1, $$2}'
