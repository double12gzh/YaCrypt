#!/usr/bin/env python3
"""Offline gate regression tests; fixtures never touch real keys or user hooks."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
REAL_CARGO = shutil.which("cargo")


class VerificationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="yacrypt-verify-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "repo with spaces"
        (self.root / "scripts").mkdir(parents=True)
        shutil.copy(ROOT / "scripts/verify.sh", self.root / "scripts/verify.sh")
        shutil.copy(ROOT / "scripts/verify-governance.sh", self.root / "scripts/verify-governance.sh")
        # Avoid recursively running this suite in the fixture gate.
        (self.root / "scripts/test_verify.py").write_text("pass\n")
        (self.root / "scripts/test_agentctl.py").write_text("pass\n")
        (self.root / "scripts/test_agy_runner.py").write_text("pass\n")
        (self.root / "scripts/test_runtime_adapters.py").write_text("pass\n")
        (self.root / "scripts/test_evolution.py").write_text("pass\n")
        (self.root / "scripts/test_quality_intake.py").write_text("pass\n")
        self.bin = Path(self.temp.name) / "bin"
        self.bin.mkdir()
        self.log = Path(self.temp.name) / "calls"
        # Hooks export repository-local GIT_* variables; user config can redirect hooks.
        # Keep Cargo/rustup locations while isolating Git config and HOME in the fixture.
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        home = Path(self.temp.name) / "home"
        home.mkdir()
        self.env.update(PATH=str(self.bin) + os.pathsep + os.environ["PATH"],
                        HOME=str(home), GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                        CARGO_HOME=os.environ.get("CARGO_HOME", str(Path.home() / ".cargo")),
                        RUSTUP_HOME=os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup")),
                        VERIFY_CALLS=str(self.log), VERIFY_FAIL="",
                        CARGO_TARGET_DIR=str(self.root / "target"))
        self.env.pop("VERIFY_REAL_CARGO", None)
        (self.bin / "cargo").write_text(r'''#!/usr/bin/env bash
set -eu
printf '%s
' "$*" >> "$VERIFY_CALLS"
if [[ "$1" == "${VERIFY_FAIL:-}" ]]; then exit 23; fi
if [[ "$1" == test && -n "${VERIFY_REAL_CARGO:-}" ]]; then
    exec "$VERIFY_REAL_CARGO" "$@" --offline
fi
''')
        (self.bin / "cargo").chmod(0o755)

    def gate(self, shell="bash"):
        return subprocess.run([shell, str(self.root / "scripts/verify.sh")],
                              cwd=self.temp.name, env=self.env,
                              text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def governance_gate(self, shell="bash"):
        return subprocess.run([shell, str(self.root / "scripts/verify-governance.sh")],
                              cwd=self.temp.name, env=self.env,
                              text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def test_product_gate_does_not_require_python(self):
        tools_dir = Path(self.temp.name) / "rust-only-tools"
        tools_dir.mkdir()
        for util in ("bash", "env", "dirname", "pwd", "printf"):
            found = shutil.which(util)
            if found:
                (tools_dir / util).symlink_to(found)
        self.env["PATH"] = os.pathsep.join([str(self.bin), str(tools_dir)])
        ok = self.gate()
        self.assertEqual(ok.returncode, 0, ok.stdout)
        self.assertIn("VERIFY PASS", ok.stdout)

    def test_failure_stops_later_stages(self):
        for stage in ("fmt", "clippy", "test", "build", "deny"):
            with self.subTest(stage=stage):
                self.log.unlink(missing_ok=True)
                self.env["VERIFY_FAIL"] = stage
                result = self.gate()
                self.assertEqual(result.returncode, 23, result.stdout)
                self.assertNotIn("VERIFY PASS", result.stdout)
                self.assertEqual(self.log.read_text().splitlines()[-1].split()[0], stage)

    def test_member_failure_is_not_hidden_by_root_package(self):
        self.assertIsNotNone(REAL_CARGO, "Cargo is required for the workspace behavior probe")
        (self.root / "src").mkdir()
        (self.root / "member/src").mkdir(parents=True)
        (self.root / "Cargo.toml").write_text(
            '[workspace]\nmembers=["member"]\n[package]\nname="gate-root"\nversion="0.1.0"\nedition="2021"\n')
        (self.root / "member/Cargo.toml").write_text(
            '[package]\nname="gate-member"\nversion="0.1.0"\nedition="2021"\n')
        (self.root / "src/lib.rs").write_text("")
        member = self.root / "member/src/lib.rs"
        member.write_text('#[test] fn member_contract() { assert!(false, "member contract broken"); }\n')
        old = subprocess.run([REAL_CARGO, "test", "--offline"], cwd=self.root,
                             env=self.env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(old.returncode, 0, old.stdout)
        self.env["VERIFY_REAL_CARGO"] = REAL_CARGO
        broken = self.gate()
        self.assertNotEqual(broken.returncode, 0, broken.stdout)
        self.assertIn("member contract broken", broken.stdout)
        self.assertIn("FAILED", broken.stdout)
        member.write_text('#[test] fn member_contract() { assert_eq!(2 + 2, 4); }\n')
        fixed = self.gate()
        self.assertEqual(fixed.returncode, 0, fixed.stdout)
        self.assertIn("VERIFY PASS", fixed.stdout)
        print("workspace probe: legacy root-only=0; broken member=FAIL; restored member=PASS")

    def test_full_entry_points_delegate(self):
        for path in (".githooks/pre-commit", ".pre-commit-config.yaml",
                     ".github/workflows/cicd.yml", ".agents/skills/check/SKILL.md",
                     ".agents/skills/release/SKILL.md", "Makefile"):
            with self.subTest(path=path):
                text = (ROOT / path).read_text()
                self.assertIn("scripts/verify.sh", text)
                if path != "Makefile":
                    self.assertNotIn("cargo test", text)
                    self.assertNotIn("cargo clippy", text)

    def test_outer_git_configuration_and_hook_environment_are_ignored(self):
        external_hooks = Path(self.temp.name) / "outside-hooks"
        external_hooks.mkdir()
        sentinel = external_hooks / "pre-commit"
        sentinel.write_text("user hook must survive\n")
        config = Path(self.temp.name) / "user.gitconfig"
        config.write_text(f'[core]\n hooksPath = "{external_hooks}"\n')
        outer = dict(os.environ, GIT_CONFIG_GLOBAL=str(config),
                     GIT_DIR=str(Path(self.temp.name) / "unrelated.git"),
                     GIT_INDEX_FILE=str(Path(self.temp.name) / "unrelated.index"))
        result = subprocess.run(
            ["python3", str(ROOT / "scripts/test_verify.py"),
             "VerificationTests.test_hook_in_linked_worktree_and_existing_hook_preserved"],
            env=outer, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(sentinel.read_text(), "user hook must survive\n")
        self.assertEqual(sorted(p.name for p in external_hooks.iterdir()), ["pre-commit"])

    def test_hook_in_linked_worktree_and_existing_hook_preserved(self):
        def git(*args, cwd=None):
            return subprocess.run(["git", *args], cwd=cwd or self.root, env=self.env,
                                  text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=True)
        git("init")
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "core.hooksPath=/dev/null", "commit", "--allow-empty", "-m", "fixture")
        linked = Path(self.temp.name) / "linked"
        git("worktree", "add", "-b", "fixture", str(linked))
        (linked / "scripts").mkdir()
        (linked / ".githooks").mkdir()
        shutil.copy(ROOT / "scripts/install-hook.sh", linked / "scripts/install-hook.sh")
        shutil.copy(ROOT / ".githooks/pre-commit", linked / ".githooks/pre-commit")
        (linked / "scripts/verify.sh").write_text('#!/usr/bin/env bash\nprintf "hook delegated\\n"\n')
        install = ["bash", str(linked / "scripts/install-hook.sh")]
        first = subprocess.run(install, cwd=self.temp.name, env=self.env, capture_output=True, text=True)
        self.assertEqual(first.returncode, 0, first.stderr)
        hook = Path(git("rev-parse", "--git-path", "hooks/pre-commit", cwd=linked).stdout.strip())
        if not hook.is_absolute():
            hook = linked / hook
        self.assertTrue(hook.resolve().is_relative_to(Path(self.temp.name).resolve()))
        run = subprocess.run([str(hook)], cwd=linked, env=self.env, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("hook delegated", run.stdout)
        hook.chmod(0o644)
        second = subprocess.run(install, env=self.env, capture_output=True)
        self.assertEqual(second.returncode, 0)
        self.assertTrue(os.access(hook, os.X_OK))
        hook.write_text("#!/bin/sh\necho user-hook\n")
        refused = subprocess.run(install, env=self.env, capture_output=True)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("user-hook", hook.read_text())

    def test_verify_discovers_waitid_python_behind_incompatible_path_entry(self):
        capable_py = "/opt/homebrew/bin/python3" if os.access("/opt/homebrew/bin/python3", os.X_OK) else sys.executable
        probe = subprocess.run(
            [capable_py, "-I", "-c", "import os,sys; sys.exit(0 if hasattr(os,'waitid') and hasattr(os,'WNOWAIT') else 1)"]
        )
        self.assertEqual(probe.returncode, 0, "Test host must have at least one waitid-capable Python")

        bad_dir = Path(self.temp.name) / "bad-py"
        good_dir = Path(self.temp.name) / "good-py"
        tools_dir = Path(self.temp.name) / "unix-tools"
        bad_dir.mkdir()
        good_dir.mkdir()
        tools_dir.mkdir()

        bad_py = bad_dir / "python3"
        bad_py.write_text("#!/usr/bin/env bash\necho 'incompatible python3 invoked' >&2\nexit 1\n")
        bad_py.chmod(0o755)
        (good_dir / "python3").symlink_to(capable_py)

        # Nested subprocesses inside the test stage must also inherit the capable python3,
        # while self.bin/cargo must remain unshadowed at the front of PATH.
        (self.root / "scripts/test_agentctl.py").write_text(
            "import os, subprocess\n"
            "assert hasattr(os, 'waitid') and hasattr(os, 'WNOWAIT')\n"
            "subprocess.run(['python3', '-c', 'import os; assert hasattr(os, \"waitid\")'], check=True)\n"
        )

        self.env["YACRYPT_PYTHON_FALLBACKS"] = ""
        self.env["PATH"] = os.pathsep.join([str(self.bin), str(bad_dir), str(good_dir), os.environ["PATH"]])
        ok = self.governance_gate()
        self.assertEqual(ok.returncode, 0, ok.stdout)
        self.assertIn("VERIFY GOVERNANCE PASS", ok.stdout)

        # When no waitid-capable python3 exists anywhere in PATH or fallbacks, verify-governance.sh fails closed cleanly.
        for util in ("bash", "env", "dirname", "pwd", "mktemp", "ln", "rm", "printf"):
            found = shutil.which(util)
            if found:
                (tools_dir / util).symlink_to(found)
        self.env["PATH"] = os.pathsep.join([str(self.bin), str(bad_dir), str(tools_dir)])
        failed = self.governance_gate()
        self.assertNotEqual(failed.returncode, 0, failed.stdout)
        self.assertIn("waitid", failed.stdout)
        self.assertNotIn("VERIFY GOVERNANCE PASS", failed.stdout)

    def test_verify_handles_empty_arrays_under_system_bash(self):
        # macOS ships /bin/bash 3.2, where set -u rejects bare "${empty_arr[@]}".
        shell = "/bin/bash" if os.access("/bin/bash", os.X_OK) else "bash"
        capable_py = "/opt/homebrew/bin/python3" if os.access("/opt/homebrew/bin/python3", os.X_OK) else sys.executable

        bad_dir = Path(self.temp.name) / "bad-py-32"
        good_dir = Path(self.temp.name) / "good-py-32"
        bad_dir.mkdir()
        good_dir.mkdir()
        bad_py = bad_dir / "python3"
        bad_py.write_text("#!/usr/bin/env bash\nexit 1\n")
        bad_py.chmod(0o755)
        (good_dir / "python3").symlink_to(capable_py)

        self.env["YACRYPT_PYTHON_FALLBACKS"] = ""
        self.env["PATH"] = os.pathsep.join([str(self.bin), str(bad_dir), str(good_dir), os.environ["PATH"]])
        ok = self.governance_gate(shell=shell)
        self.assertEqual(ok.returncode, 0, ok.stdout)
        self.assertIn("VERIFY GOVERNANCE PASS", ok.stdout)
        self.assertNotIn("unbound variable", ok.stdout)

        # Empty PATH + empty fallbacks leaves path_dirs, fallback_pys, and candidates all empty.
        self.env["PATH"] = ""
        empty_failed = self.governance_gate(shell=shell)
        self.assertNotEqual(empty_failed.returncode, 0, empty_failed.stdout)
        self.assertIn("waitid", empty_failed.stdout)
        self.assertNotIn("unbound variable", empty_failed.stdout)
        self.assertNotIn("dirname", empty_failed.stdout)

    def test_delivery_ci_makefile_and_packaging_contracts(self):
        cicd = (ROOT / ".github/workflows/cicd.yml").read_text(encoding="utf-8")
        # 1. Least-privilege default permissions, all GitHub Actions pinned to 40-char Commit SHA, no doc paths-ignore bypass, MSRV 1.88 check, unconditional Linux check, PR/tag/dispatch-only macOS check+build, cargo-deny binary cache, no redundant strip, and fail-closed macOS cancellation fallback
        import re
        self.assertIn("\npermissions:\n  contents: read\n", cicd)
        self.assertNotIn("paths-ignore:", cicd)
        uses_lines = re.findall(r"(?m)^\s*-?\s*uses:\s*(\S+)", cicd)
        self.assertGreaterEqual(len(uses_lines), 10)
        for ref in uses_lines:
            self.assertRegex(
                ref,
                r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$",
                f"CI action must be pinned to a 40-char commit SHA, got: {ref}",
            )
        self.assertNotIn('strip "target/', cicd, "redundant external strip should rely on Cargo.toml strip = true")
        self.assertIn("~/.cargo/bin/cargo-deny", cicd)
        check_sec = cicd.split("publish-crate:", 1)[0]
        self.assertIn("\n  check-governance:\n", check_sec)
        self.assertIn("bash scripts/verify-governance.sh", check_sec)
        self.assertIn("\n  check-msrv:\n", check_sec)
        msrv_sec = check_sec.split("\n  check-msrv:\n", 1)[1].split("\n  check-linux:\n", 1)[0]
        self.assertIn('cargo "+${{ steps.msrv.outputs.name }}" check --locked --workspace --all-targets --all-features', msrv_sec)
        self.assertIn('"rustc 1.88."*', msrv_sec)
        self.assertIn("\n  check-linux:\n", check_sec)
        self.assertIn("runs-on: ubuntu-24.04", check_sec)
        self.assertIn("\n  check-macos:\n", check_sec)
        self.assertIn("if: github.event_name != 'push' || startsWith(github.ref, 'refs/tags/v')", check_sec)
        self.assertIn("runs-on: ${{ inputs.macos_runner || 'macos-15' }}", check_sec)
        self.assertIn("macos-26", check_sec)
        self.assertIn("macos-15-intel", check_sec)
        self.assertIn("\n  check-macos-fallback:\n", check_sec)
        fallback_sec = check_sec.split("\n  check-macos-fallback:\n", 1)[1]
        self.assertIn("needs: check-macos", fallback_sec)
        self.assertIn("needs.check-macos.result == 'cancelled'", fallback_sec)
        self.assertNotIn("needs.check-macos.result == 'failure'", fallback_sec, "fallback must NEVER bypass real test failures")
        self.assertIn("!cancelled()", fallback_sec)
        self.assertIn("name: macos-fallback", fallback_sec)
        self.assertNotIn("\n  build:\n", check_sec, "release build should share the check runner to avoid a second macos-15 queue")
        self.assertIn("aarch64-apple-darwin x86_64-apple-darwin", check_sec)
        self.assertIn("actions/upload-artifact@", check_sec)

        # 2. publish-crate least privilege, fail-closed upstream checks, tag-vs-Cargo.toml version check, and crates.io User-Agent
        publish_sec = cicd.split("publish-crate:", 1)[1].split("create-release:", 1)[0]
        self.assertIn("needs: [check-governance, check-linux, check-msrv, check-macos, check-macos-fallback]", publish_sec)
        self.assertIn("needs.check-governance.result == 'success'", publish_sec)
        self.assertIn("needs.check-linux.result == 'success'", publish_sec)
        self.assertIn("needs.check-msrv.result == 'success'", publish_sec)
        self.assertIn("(needs.check-macos.result == 'success' || needs.check-macos-fallback.result == 'success')", publish_sec)
        self.assertNotIn("contents: write", publish_sec)
        self.assertIn("GITHUB_REF_NAME", publish_sec)
        self.assertIn("crates/yacrypt-core/Cargo.toml", publish_sec)
        self.assertIn("YaCrypt-CI/", publish_sec)

        # 3. create-release environment protection, fail-closed upstream checks, all 3 archive check, flat artifact checksums, SHA-pinned sigstore action (no bare pip PEP 668), verified git-cliff, random output delimiter
        release_sec = cicd.split("create-release:", 1)[1]
        self.assertIn("needs: [check-governance, check-linux, check-msrv, check-macos, check-macos-fallback]", release_sec)
        self.assertIn("needs.check-governance.result == 'success'", release_sec)
        self.assertIn("needs.check-linux.result == 'success'", release_sec)
        self.assertIn("needs.check-msrv.result == 'success'", release_sec)
        self.assertIn("(needs.check-macos.result == 'success' || needs.check-macos-fallback.result == 'success')", release_sec)
        self.assertIn("yacrypt-macos-aarch64.tar.gz", release_sec)
        self.assertIn("yacrypt-macos-x86_64.tar.gz", release_sec)
        self.assertIn("environment: release", release_sec)
        self.assertIn("GITHUB_REF_NAME", release_sec)
        self.assertIn("crates/yacrypt-core/Cargo.toml", release_sec)
        self.assertIn("merge-multiple: true", release_sec)
        self.assertNotIn("find . -type f", release_sec)
        self.assertIn("sha256sum -c", release_sec)
        self.assertIn("sha512sum -c", release_sec)
        self.assertNotIn("python3 -m pip install", release_sec)
        self.assertRegex(
            release_sec,
            r"uses:\s+sigstore/gh-action-sigstore-python@[0-9a-f]{40}\b",
        )
        self.assertIn("openssl rand -hex", release_sec)

        # 4. Makefile .PHONY build/release/debug/audit without stale non-PHONY binary targets, and pinned --locked installs
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertNotIn("\n$(BINARY):", makefile)
        self.assertNotIn("\n$(BINARY_DEBUG):", makefile)
        self.assertIn("cargo build --release --locked", makefile)
        self.assertIn("cargo build --locked", makefile)
        self.assertRegex(makefile, r"\.PHONY:[^\n]*\baudit\b")
        self.assertIn("cargo install cargo-audit --version 0.22.2 --locked", makefile)

        audit_toml_path = ROOT / ".cargo/audit.toml"
        self.assertTrue(audit_toml_path.is_file(), ".cargo/audit.toml must exist to align make audit with deny.toml")
        audit_toml = audit_toml_path.read_text(encoding="utf-8")
        self.assertIn("[advisories]", audit_toml)
        self.assertIn('"RUSTSEC-2026-0620"', audit_toml)

        # 5. setup-dev.sh mandatory cargo-deny pinned & unswallowed, no nightly cargo-udeps
        setup_dev = (ROOT / "setup-dev.sh").read_text(encoding="utf-8")
        self.assertNotIn("cargo-udeps", setup_dev)
        self.assertIn("cargo install cargo-deny --version 0.20.2 --locked", setup_dev)

        # 6. LICENSE (root + yacrypt-core), rust-toolchain.toml, rust-version, yacrypt-core package metadata, and clean deny.toml
        license_path = ROOT / "LICENSE"
        self.assertTrue(license_path.is_file(), "Root MIT LICENSE file must exist")
        license_text = license_path.read_text(encoding="utf-8")
        self.assertIn("Permission is hereby granted, free of charge", license_text)
        core_license_path = ROOT / "crates/yacrypt-core/LICENSE"
        self.assertTrue(core_license_path.is_file(), "crates/yacrypt-core/LICENSE must exist for crate packaging")
        self.assertEqual(core_license_path.read_text(encoding="utf-8"), license_text)

        toolchain_path = ROOT / "rust-toolchain.toml"
        self.assertTrue(toolchain_path.is_file(), "rust-toolchain.toml must exist")
        toolchain_txt = toolchain_path.read_text(encoding="utf-8")
        self.assertIn('channel = "stable"', toolchain_txt)
        self.assertIn('"rustfmt"', toolchain_txt)
        self.assertIn('"clippy"', toolchain_txt)

        root_toml = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        core_toml = (ROOT / "crates/yacrypt-core/Cargo.toml").read_text(encoding="utf-8")
        self.assertIn('rust-version = "1.88"', root_toml)
        self.assertIn('rust-version = "1.88"', core_toml)
        for field in ("repository =", "readme =", "categories =", "keywords ="):
            self.assertIn(field, core_toml)

        deny_toml = (ROOT / "deny.toml").read_text(encoding="utf-8")
        self.assertNotIn('"ISC"', deny_toml)

    def test_workspace_dependencies_crypto_opt_level_and_no_duplicate_tui_path_include(self):
        root_toml = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        self.assertIn("[workspace.dependencies]", root_toml)
        self.assertIn("[dev-dependencies]", root_toml)
        self.assertIn('default-features = false, features = ["password"]', root_toml)

        # Production [dependencies] section of root binary crate must not carry redundant crypto crates
        prod_deps = root_toml.split("\n[dependencies]\n", 1)[1].split("\n[", 1)[0]
        for redundant in (
            "argon2",
            "base64",
            "chacha20poly1305",
            "ed25519-dalek",
            "x25519-dalek",
            "hex",
            "hkdf",
            "pkcs8",
            "rand",
            "sha2",
        ):
            self.assertNotRegex(prod_deps, rf"(?m)^{redundant}\s*=")

        for crypto_pkg in (
            "yacrypt-core",
            "argon2",
            "blake2",
            "chacha20",
            "poly1305",
            "chacha20poly1305",
            "sha2",
            "hkdf",
            "curve25519-dalek",
            "ed25519-dalek",
            "x25519-dalek",
        ):
            self.assertTrue(
                f"[profile.release.package.{crypto_pkg}]" in root_toml
                or f'[profile.release.package."{crypto_pkg}"]' in root_toml,
                f"missing opt-level = 3 release override for {crypto_pkg}",
            )

        self.assertTrue((ROOT / "src/lib.rs").is_file(), "src/lib.rs must exist to share CLI/TUI once")
        viewport_rs = (ROOT / "tests/tui_viewport.rs").read_text(encoding="utf-8")
        self.assertNotIn('#[path = "../src/tui/mod.rs"]', viewport_rs)
        self.assertIn("yacrypt::tui", viewport_rs)

        core_lib = (ROOT / "crates/yacrypt-core/src/lib.rs").read_text(encoding="utf-8")
        self.assertIn("#[cfg(not(unix))]", core_lib)
        self.assertIn("compile_error!", core_lib)

        # Workspace Clippy complexity lints must be actively wired to .clippy.toml across both crates
        clippy_toml = (ROOT / ".clippy.toml").read_text(encoding="utf-8")
        for key in (
            "cognitive-complexity-threshold =",
            "type-complexity-threshold =",
            "too-many-arguments-threshold =",
            "too-many-lines-threshold =",
            "max-struct-bools =",
        ):
            self.assertRegex(clippy_toml, rf"(?m)^{key}")

        self.assertIn("[workspace.lints.clippy]", root_toml)
        for lint in (
            'too_many_lines = "warn"',
            'cognitive_complexity = "warn"',
            'struct_excessive_bools = "warn"',
        ):
            self.assertIn(lint, root_toml)

        core_toml = (ROOT / "crates/yacrypt-core/Cargo.toml").read_text(encoding="utf-8")
        self.assertIn("[lints]\nworkspace = true", root_toml)
        self.assertIn("[lints]\nworkspace = true", core_toml)


if __name__ == "__main__":
    unittest.main(verbosity=2)
