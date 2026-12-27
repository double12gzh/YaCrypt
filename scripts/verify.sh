#!/usr/bin/env bash
# The single full quality gate. Run from any directory; stop at the first failure.
set -euo pipefail
script_path="${BASH_SOURCE[0]}"
[[ "$script_path" == */* ]] && script_dir="${script_path%/*}" || script_dir="."
cd "$(cd "$script_dir/.." && pwd)"
if (( $# )); then
    echo "Usage: bash scripts/verify.sh (no arguments)" >&2
    exit 2
fi

python_supports_waitid() {
    local candidate="$1"
    [[ -n "$candidate" && -x "$candidate" && ! -d "$candidate" ]] || return 1
    "$candidate" -I -c 'import os,sys; sys.exit(0 if sys.version_info >= (3,9) and os.name == "posix" and all(hasattr(os,n) for n in ("waitid","P_PID","WEXITED","WNOHANG","WNOWAIT")) else 1)' >/dev/null 2>&1
}

VERIFY_PY_SHIM=""
cleanup_verify_shim() {
    if [[ -n "$VERIFY_PY_SHIM" && -d "$VERIFY_PY_SHIM" ]]; then
        rm -rf "$VERIFY_PY_SHIM"
    fi
}
trap cleanup_verify_shim EXIT

default_py="$(command -v python3 2>/dev/null || true)"
if ! python_supports_waitid "$default_py"; then
    selected_py=""
    IFS=':' read -r -a path_dirs <<< "${PATH:-}"
    fallbacks="${YACRYPT_PYTHON_FALLBACKS-/opt/homebrew/bin/python3:/usr/local/bin/python3}"
    IFS=':' read -r -a fallback_pys <<< "$fallbacks"
    candidates=()
    for d in ${path_dirs[@]+"${path_dirs[@]}"}; do
        [[ -n "$d" ]] && candidates+=("$d/python3")
    done
    for fb in ${fallback_pys[@]+"${fallback_pys[@]}"}; do
        [[ -n "$fb" ]] && candidates+=("$fb")
    done
    for cand in ${candidates[@]+"${candidates[@]}"}; do
        if python_supports_waitid "$cand"; then
            selected_py="$cand"
            break
        fi
    done
    if [[ -z "$selected_py" ]]; then
        echo "verify.sh requires Python 3.9+ with POSIX waitid/WNOWAIT (e.g. Homebrew python3); no compatible interpreter found." >&2
        exit 1
    fi
    VERIFY_PY_SHIM="$(mktemp -d "${TMPDIR:-/tmp}/yacrypt-verify-py.XXXXXX")"
    ln -s "$selected_py" "$VERIFY_PY_SHIM/python3"
    export PATH="$VERIFY_PY_SHIM:$PATH"
fi

run() {
    printf '\n>>> %s\n' "$*"
    "$@"
}
run python3 scripts/test_verify.py
run python3 scripts/test_agentctl.py
run python3 scripts/test_agy_runner.py
run python3 scripts/test_runtime_adapters.py
run python3 scripts/test_evolution.py
run python3 scripts/test_quality_intake.py
run cargo fmt --all -- --check
run cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
run cargo test --locked --workspace --all-features
run cargo build --locked --workspace --all-features
run cargo deny --locked check
echo 'VERIFY PASS'
