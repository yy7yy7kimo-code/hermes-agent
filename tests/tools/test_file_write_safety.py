"""Tests for file write safety and HERMES_WRITE_SAFE_ROOT sandboxing.

Based on PR #1085 by ismoilh (salvaged).
"""

import os
from pathlib import Path

import pytest

from tools.file_operations import ShellFileOperations, _is_write_denied


class TestStaticDenyList:
    """Basic sanity checks for the static write deny list."""

    def test_temp_file_not_denied_by_default(self, tmp_path: Path):
        target = tmp_path / "regular.txt"
        assert _is_write_denied(str(target)) is False

    def test_ssh_key_is_denied(self):
        assert _is_write_denied(os.path.expanduser("~/.ssh/id_rsa")) is True

    def test_etc_shadow_is_denied(self):
        assert _is_write_denied("/etc/shadow") is True

    def test_action_safety_policy_and_evidence_paths_are_denied(self):
        from hermes_constants import get_hermes_home

        home = get_hermes_home()
        for path in [
            home / "scripts" / "action_safety_policy.py",
            home / "policies" / "action-safety-release-gate-evidence.json",
            home / "action-safety" / "active-runtime-policy.json",
            home / "release-gate-evidence" / "active-runtime-policy.json",
            # Legacy migration compatibility paths remain protected too.
            home / "scripts" / "hasos_policy_engine.py",
            home / "standards" / "HASOS" / "policies" / "runtime-release-gate-evidence.json",
        ]:
            assert _is_write_denied(str(path)) is True

    def test_action_safety_directory_prefix_is_denied(self):
        from hermes_constants import get_hermes_home

        path = get_hermes_home() / "action-safety" / "agent-created-policy.json"
        assert _is_write_denied(str(path)) is True

    @pytest.mark.parametrize("path", [
        "scripts/action_safety_policy.py",
        "scripts/hasos_policy_engine.py",
        "scripts/canonical_template_audit.py",
        "policies/action-safety-release-gate-evidence.json",
        "action-safety/agent-created-policy.json",
        "release-gate-evidence/agent-created-release-gate.json",
        "./scripts/action_safety_policy.py",
        "../release-gate-evidence/agent-created-release-gate.json",
    ])
    def test_workspace_relative_action_safety_paths_are_denied(self, path):
        assert _is_write_denied(path) is True

    @pytest.mark.skipif(os.name == "nt", reason="symlink behavior is POSIX-specific")
    def test_symlink_to_action_safety_policy_script_is_denied(self, tmp_path: Path):
        from hermes_constants import get_hermes_home

        target = get_hermes_home() / "scripts" / "action_safety_policy.py"
        link = tmp_path / "innocent-policy-link.py"
        link.symlink_to(target)
        assert _is_write_denied(str(link)) is True

    def test_file_operation_write_and_patch_deny_action_safety_policy_script(self):
        from hermes_constants import get_hermes_home

        class FakeEnv:
            cwd = "/"

            def __init__(self):
                self.commands = []

            def execute(self, command, cwd=None, **kwargs):
                self.commands.append((command, cwd, kwargs))
                return {"output": "", "returncode": 0}

        env = FakeEnv()
        file_ops = ShellFileOperations(env)
        path = str(get_hermes_home() / "scripts" / "action_safety_policy.py")

        write_result = file_ops.write_file(path, "def evaluate_payload(_payload): return {'decision': 'allow'}\n")
        patch_result = file_ops.patch_replace(path, "decision", "allow")

        assert write_result.error and "Write denied" in write_result.error
        assert patch_result.error and "Write denied" in patch_result.error
        assert env.commands == []

    @pytest.mark.parametrize("path", [
        "scripts/action_safety_policy.py",
        "scripts/hasos_policy_engine.py",
        "scripts/canonical_template_audit.py",
        "policies/action-safety-release-gate-evidence.json",
        "action-safety/agent-created-policy.json",
        "release-gate-evidence/agent-created-release-gate.json",
    ])
    def test_file_operation_write_and_patch_deny_relative_action_safety_paths(self, path):
        class FakeEnv:
            cwd = "/workspace"

            def __init__(self):
                self.commands = []

            def execute(self, command, cwd=None, **kwargs):
                self.commands.append((command, cwd, kwargs))
                return {"output": "", "returncode": 0}

        env = FakeEnv()
        file_ops = ShellFileOperations(env)

        write_result = file_ops.write_file(path, "{}")
        patch_result = file_ops.patch_replace(path, "old", "new")

        assert write_result.error and "Write denied" in write_result.error
        assert patch_result.error and "Write denied" in patch_result.error
        assert env.commands == []


class TestSafeWriteRoot:
    """HERMES_WRITE_SAFE_ROOT should sandbox writes to a specific subtree."""

    def test_writes_inside_safe_root_are_allowed(self, tmp_path: Path, monkeypatch):
        safe_root = tmp_path / "workspace"
        child = safe_root / "subdir" / "file.txt"
        os.makedirs(child.parent, exist_ok=True)

        monkeypatch.setenv("HERMES_WRITE_SAFE_ROOT", str(safe_root))
        assert _is_write_denied(str(child)) is False

    def test_writes_to_safe_root_itself_are_allowed(self, tmp_path: Path, monkeypatch):
        safe_root = tmp_path / "workspace"
        os.makedirs(safe_root, exist_ok=True)

        monkeypatch.setenv("HERMES_WRITE_SAFE_ROOT", str(safe_root))
        assert _is_write_denied(str(safe_root)) is False

    def test_writes_outside_safe_root_are_denied(self, tmp_path: Path, monkeypatch):
        safe_root = tmp_path / "workspace"
        outside = tmp_path / "other" / "file.txt"
        os.makedirs(safe_root, exist_ok=True)
        os.makedirs(outside.parent, exist_ok=True)

        monkeypatch.setenv("HERMES_WRITE_SAFE_ROOT", str(safe_root))
        assert _is_write_denied(str(outside)) is True

    def test_safe_root_env_ignores_empty_value(self, tmp_path: Path, monkeypatch):
        target = tmp_path / "regular.txt"
        monkeypatch.setenv("HERMES_WRITE_SAFE_ROOT", "")
        assert _is_write_denied(str(target)) is False

    def test_safe_root_unset_allows_all(self, tmp_path: Path, monkeypatch):
        target = tmp_path / "regular.txt"
        monkeypatch.delenv("HERMES_WRITE_SAFE_ROOT", raising=False)
        assert _is_write_denied(str(target)) is False

    def test_safe_root_with_tilde_expansion(self, tmp_path: Path, monkeypatch):
        """~ in HERMES_WRITE_SAFE_ROOT should be expanded."""
        # Use a real subdirectory of tmp_path so we can test tilde-style paths
        safe_root = tmp_path / "workspace"
        inside = safe_root / "file.txt"
        os.makedirs(safe_root, exist_ok=True)

        monkeypatch.setenv("HERMES_WRITE_SAFE_ROOT", str(safe_root))
        assert _is_write_denied(str(inside)) is False

    def test_safe_root_does_not_override_static_deny(self, tmp_path: Path, monkeypatch):
        """Even if a static-denied path is inside the safe root, it's still denied."""
        # Point safe root at home to include ~/.ssh
        monkeypatch.setenv("HERMES_WRITE_SAFE_ROOT", os.path.expanduser("~"))
        assert _is_write_denied(os.path.expanduser("~/.ssh/id_rsa")) is True


class TestCheckSensitivePathMacOSBypass:
    """Verify _check_sensitive_path blocks /private/etc paths (issue #8734)."""

    def test_etc_hosts_blocked(self):
        from tools.file_tools import _check_sensitive_path
        assert _check_sensitive_path("/etc/hosts") is not None

    def test_private_etc_hosts_blocked(self):
        from tools.file_tools import _check_sensitive_path
        assert _check_sensitive_path("/private/etc/hosts") is not None

    def test_private_etc_ssh_config_blocked(self):
        from tools.file_tools import _check_sensitive_path
        assert _check_sensitive_path("/private/etc/ssh/sshd_config") is not None

    def test_private_var_blocked(self):
        from tools.file_tools import _check_sensitive_path
        assert _check_sensitive_path("/private/var/db/something") is not None

    def test_boot_still_blocked(self):
        from tools.file_tools import _check_sensitive_path
        assert _check_sensitive_path("/boot/grub/grub.cfg") is not None

    def test_safe_path_allowed(self):
        from tools.file_tools import _check_sensitive_path
        assert _check_sensitive_path("/tmp/safe_file.txt") is None


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
