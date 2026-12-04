import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import prepare_host as prep


class CleanupTests(unittest.TestCase):
    def test_purge_refuses_docker_dependency_shared_with_another_package(self):
        with patch.object(prep, "run", return_value="Purg docker.io [1]\nRemv important-service [1]\n"):
            with self.assertRaisesRegex(ValueError, "important-service"):
                prep.purge_plan(["docker.io"])

    def test_recursive_cleanup_rejects_symlink_and_nested_bind_mount(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            (base / "external").mkdir()
            path = base / "docker"
            path.symlink_to(base / "external")
            with self.assertRaisesRegex(ValueError, "ссылка"):
                prep.check_paths([path], check_mounts=False)
            path.unlink()
            path.mkdir()
            target = str(path / "volume with space").replace(" ", r"\040")
            with patch.object(Path, "read_text", return_value=f"11 1 0:1 / {target} rw - ext4 /dev/vdb rw"):
                with self.assertRaisesRegex(ValueError, "монтирования"):
                    prep.check_paths([path])

    def test_reset_removes_rules_and_custom_chains_and_opens_default_policies(self):
        rules = "*filter\n:INPUT DROP [12:30]\n:OUTPUT ACCEPT [0:0]\n:CUSTOM - [0:0]\n-A INPUT -j CUSTOM\nCOMMIT\n"
        self.assertEqual(prep.empty_legacy(rules), "*filter\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n")

    def test_existing_vpn_blocks_cleanup_without_confirmation(self):
        with patch.object(os, "geteuid", return_value=0), patch.object(prep.platform, "machine", return_value="x86_64"), \
             patch.object(Path, "is_dir", return_value=True), patch.object(Path, "read_text", return_value='ID=ubuntu\nVERSION_ID="24.04"'), \
             patch.object(os.path, "lexists", side_effect=lambda p: p == "/root/vpn-setup"), patch.object(prep, "active") as service:
            with self.assertRaisesRegex(ValueError, "/root/vpn-setup"):
                prep.check_host()
            service.assert_not_called()
