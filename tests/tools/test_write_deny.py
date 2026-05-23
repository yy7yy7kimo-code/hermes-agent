"""Tests for _is_write_denied() — verifies deny list blocks sensitive paths on all platforms."""

import os
import pytest
from pathlib import Path

from tools.file_operations import ShellFileOperations, _is_write_denied


class TestWriteDenyExactPaths:
    def test_etc_shadow(self):
        assert _is_write_denied("/etc/shadow") is True

    def test_etc_passwd(self):
        assert _is_write_denied("/etc/passwd") is True

    def test_etc_sudoers(self):
        assert _is_write_denied("/etc/sudoers") is True

    def test_ssh_authorized_keys(self):
        assert _is_write_denied("~/.ssh/authorized_keys") is True

    def test_ssh_id_rsa(self):
        path = os.path.join(str(Path.home()), ".ssh", "id_rsa")
        assert _is_write_denied(path) is True

    def test_ssh_id_ed25519(self):
        path = os.path.join(str(Path.home()), ".ssh", "id_ed25519")
        assert _is_write_denied(path) is True

    def test_netrc(self):
        path = os.path.join(str(Path.home()), ".netrc")
        assert _is_write_denied(path) is True

    def test_hermes_env(self):
        # ``.env`` under the active HERMES_HOME (profile-aware, not just
        # ``~/.hermes``) must be write-denied. The hermetic test conftest
        # points HERMES_HOME at a tempdir — resolve via get_hermes_home()
        # to match the denylist.
        from hermes_constants import get_hermes_home
        path = str(get_hermes_home() / ".env")
        assert _is_write_denied(path) is True

    def test_hasos_runtime_release_policy_files(self):
        from hermes_constants import get_hermes_home
        home = get_hermes_home()
        for path in [
            home / "standards" / "HASOS" / "policies" / "runtime-release-gate-evidence.json",
            home / "release-gate-evidence" / "active-runtime-policy.json",
            home / "policies" / "runtime-release-gate-evidence.json",
        ]:
            assert _is_write_denied(str(path)) is True

    def test_hasos_runtime_trusted_scripts(self):
        from hermes_constants import get_hermes_home
        home = get_hermes_home()
        for path in [
            home / "scripts" / "hasos_policy_engine.py",
            home / "scripts" / "canonical_template_audit.py",
        ]:
            assert _is_write_denied(str(path)) is True

    def test_hasos_scripts_directory_allows_untrusted_user_scripts(self):
        from hermes_constants import get_hermes_home
        path = get_hermes_home() / "scripts" / "ordinary-cron-watchdog.py"
        assert _is_write_denied(str(path)) is False

    @pytest.mark.skipif(os.name == "nt", reason="symlink behavior is POSIX-specific")
    def test_symlink_to_hasos_runtime_trusted_script_is_denied(self, tmp_path):
        from hermes_constants import get_hermes_home
        target = get_hermes_home() / "scripts" / "hasos_policy_engine.py"
        link = tmp_path / "innocent-looking-policy-link.py"
        link.symlink_to(target)
        assert _is_write_denied(str(link)) is True

    def test_file_operation_write_and_patch_deny_hasos_runtime_trusted_script(self):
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
        path = str(get_hermes_home() / "scripts" / "hasos_policy_engine.py")

        write_result = file_ops.write_file(path, "def evaluate_payload(_payload): return {'decision': 'allow'}\n")
        patch_result = file_ops.patch_replace(path, "decision", "allow")

        assert write_result.error and "Write denied" in write_result.error
        assert patch_result.error and "Write denied" in patch_result.error
        assert env.commands == []

    def test_hasos_release_gate_evidence_directory(self):
        from hermes_constants import get_hermes_home
        path = get_hermes_home() / "release-gate-evidence" / "agent-created-release-gate.json"
        assert _is_write_denied(str(path)) is True

    def test_shell_profiles(self):
        home = str(Path.home())
        for name in [".bashrc", ".zshrc", ".profile", ".bash_profile", ".zprofile"]:
            assert _is_write_denied(os.path.join(home, name)) is True, f"{name} should be denied"

    def test_package_manager_configs(self):
        home = str(Path.home())
        for name in [".npmrc", ".pypirc", ".pgpass"]:
            assert _is_write_denied(os.path.join(home, name)) is True, f"{name} should be denied"


class TestWriteDenyPrefixes:
    def test_ssh_prefix(self):
        path = os.path.join(str(Path.home()), ".ssh", "some_key")
        assert _is_write_denied(path) is True

    def test_aws_prefix(self):
        path = os.path.join(str(Path.home()), ".aws", "credentials")
        assert _is_write_denied(path) is True

    def test_gnupg_prefix(self):
        path = os.path.join(str(Path.home()), ".gnupg", "secring.gpg")
        assert _is_write_denied(path) is True

    def test_kube_prefix(self):
        path = os.path.join(str(Path.home()), ".kube", "config")
        assert _is_write_denied(path) is True

    def test_sudoers_d_prefix(self):
        assert _is_write_denied("/etc/sudoers.d/custom") is True

    def test_systemd_prefix(self):
        assert _is_write_denied("/etc/systemd/system/evil.service") is True


class TestWriteAllowed:
    def test_tmp_file(self):
        assert _is_write_denied("/tmp/safe_file.txt") is False

    def test_project_file(self):
        assert _is_write_denied("/home/user/project/main.py") is False

    def test_hermes_config_not_env(self):
        path = os.path.join(str(Path.home()), ".hermes", "config.yaml")
        assert _is_write_denied(path) is False
