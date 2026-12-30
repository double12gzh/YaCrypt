#!/usr/bin/env bash
# The single full Rust product quality gate. Run from any directory; stop at the first failure.
# Governance and agent-orchestration Python checks live separately in scripts/verify-governance.sh.
set -euo pipefail
script_path="${BASH_SOURCE[0]}"
[[ "$script_path" == */* ]] && script_dir="${script_path%/*}" || script_dir="."
cd "$(cd "$script_dir/.." && pwd)"
if (( $# )); then
    echo "Usage: bash scripts/verify.sh (no arguments)" >&2
    exit 2
fi

run() {
    printf '\n>>> %s\n' "$*"
    "$@"
}
run cargo fmt --all -- --check
run cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
run cargo test --locked --workspace --all-features
run cargo build --locked --workspace --all-features
run cargo deny --locked check
echo 'VERIFY PASS'
