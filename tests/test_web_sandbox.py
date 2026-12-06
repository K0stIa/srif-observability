from __future__ import annotations

import hashlib
from http.client import HTTPConnection
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from srif_obs.web_sandbox import build_command


class WebSandboxTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "code/src"
        package = self.source / "srif_obs"
        package.mkdir(parents=True)
        for name in ("__init__.py", "server.py", "ecc_proxy.py", "nasiko_proxy.py"):
            (package / name).write_text("# fixture\n")
        self.state = self.root / "private-state"
        (self.state / "published").mkdir(parents=True)
        (self.state / "published/snapshot.json").write_text('{"generation":1}\n')
        (self.state / "nasiko/secrets").mkdir(parents=True)
        (self.state / "nasiko/secrets/canary").write_text("synthetic credential canary\n")

    def launch(self, command, environment):
        if not Path("/usr/bin/bwrap").exists():
            self.skipTest("bubblewrap is not installed in this test environment")
        result = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=10)
        if result.returncode and any(x in result.stderr for x in (
            "Creating new namespace failed", "No permissions to create new namespace",
            "setting up uid map", "Failed to make / slave",
        )):
            self.skipTest("test environment disallows bubblewrap namespaces: " + result.stderr.strip())
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        return json.loads(result.stdout)

    def test_private_credentials_hidden_and_projections_readonly(self):
        command, environment = build_command(
            "dashboard", source_dir=self.source, state_root=self.state, probe=True,
            environment={"GH_TOKEN": "synthetic-gh-secret", "SSH_AUTH_SOCK": "/private/socket"},
        )
        self.assertNotIn("synthetic-gh-secret", " ".join(command) + repr(environment))
        result = self.launch(command, environment)
        self.assertTrue(result["ok"])
        self.assertTrue(result["readonly"]["/published"])
        self.assertFalse(result["forbidden_visible"][str(self.state / "nasiko/secrets")])
        self.assertEqual(result["auth_environment_names"], [])
        self.assertEqual((self.state / "nasiko/secrets/canary").read_text(), "synthetic credential canary\n")

    def test_scoped_directory_mount_observes_atomic_snapshot_replacement(self):
        command, environment = build_command("dashboard", source_dir=self.source, state_root=self.state)
        script = """
import json,sys
from pathlib import Path
print(Path('/published/snapshot.json').read_text().strip(),flush=True)
sys.stdin.readline()
print(Path('/published/snapshot.json').read_text().strip(),flush=True)
"""
        command = command[:command.index("--")] + ["--", "/usr/bin/python3", "-I", "-c", script]
        if not Path("/usr/bin/bwrap").exists():
            self.skipTest("bubblewrap is not installed in this test environment")
        with subprocess.Popen(command, env=environment, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            first = proc.stdout.readline()
            if not first:
                error = proc.stderr.read()
                proc.wait(timeout=5)
                if "namespace" in error or "uid map" in error or "make / slave" in error:
                    self.skipTest("test environment disallows bubblewrap namespaces: " + error.strip())
                self.fail(error)
            replacement = self.state / "published/next.json"
            replacement.write_text('{"generation":2}\n')
            replacement.replace(self.state / "published/snapshot.json")
            proc.stdin.write("continue\n")
            proc.stdin.flush()
            second = proc.stdout.readline()
            proc.wait(timeout=5)
            self.assertEqual(json.loads(first)["generation"], 1)
            self.assertEqual(json.loads(second)["generation"], 2)
            self.assertEqual(proc.returncode, 0)

    def test_ecc_scope_readonly_without_vendor_git_or_private_state(self):
        runtime = self.state / "vendor/ecc"
        for name in ("scripts", "assets", "node_modules", ".git"):
            (runtime / name).mkdir(parents=True)
        (runtime / "scripts/control-pane.js").write_text("// fixture\n")
        (runtime / "package.json").write_text('{}\n')
        (runtime / ".git/config").write_text("synthetic private canary\n")
        (self.state / "ecc").mkdir()
        for name in ("srif_ecc2.db", "srif_state.db", "ecc2.toml"):
            (self.state / "ecc" / name).write_text("fixture\n")
        node = shutil.which("node") or "/usr/bin/python3"
        command, environment = build_command("ecc-pane", source_dir=self.source, state_root=self.state, node=Path(node), probe=True)
        self.assertNotIn(str(runtime / ".git"), command)
        result = self.launch(command, environment)
        self.assertTrue(result["ok"])
        self.assertTrue(result["readonly"]["/ecc"])

    def test_proxy_retains_origin_policy_but_rejects_environment_injection(self):
        policy = "kos-venus-series.example:8445,127.0.0.1:18445"
        command, environment = build_command(
            "ecc-proxy", source_dir=self.source, state_root=self.state,
            environment={"ECC_ALLOWED_HOSTS": policy, "GH_TOKEN": "synthetic-gh-secret", "PYTHONPATH": "/private/override", "NODE_OPTIONS": "--require=/private/hook"},
        )
        self.assertIn(policy, command)
        for forbidden in ("synthetic-gh-secret", "/private/override", "--require=/private/hook"):
            self.assertNotIn(forbidden, " ".join(command) + repr(environment))
        with self.assertRaises(ValueError):
            build_command("ecc-proxy", source_dir=self.source, state_root=self.state, environment={"ECC_ALLOWED_HOSTS": "good\nbad"})

    def test_content_addressed_blob_link_works_without_mounting_private_parent(self):
        blobs = self.state / "c000-source/qualification/blobs"
        blobs.mkdir(parents=True)
        payload = b"immutable synthetic artifact"
        (blobs / hashlib.sha256(payload).hexdigest()).write_bytes(payload)
        (self.state / "published/c000-blobs").symlink_to(blobs)
        command, environment = build_command("dashboard", source_dir=self.source, state_root=self.state, probe=True)
        result = self.launch(command, environment)
        self.assertTrue(result["visible"]["/published/c000-blobs"])
        self.assertTrue(result["readonly"]["/published/c000-blobs"])
        self.assertFalse(result["forbidden_visible"][str(self.state / "nasiko/secrets")])
        (blobs / "unexpected-credential.env").write_text("synthetic\n")
        with self.assertRaises(ValueError):
            build_command("dashboard", source_dir=self.source, state_root=self.state)

    def test_blob_link_cannot_expand_mount_to_credential_or_state_root(self):
        link = self.state / "published/c000-blobs"
        for target in (self.state, self.state / "nasiko/secrets", self.root):
            with self.subTest(target=target):
                link.symlink_to(target)
                with self.assertRaises(ValueError):
                    build_command("dashboard", source_dir=self.source, state_root=self.state)
                link.unlink()

    def test_explicit_integer_age_starts_actual_dashboard(self):
        source = Path(__file__).resolve().parents[1] / "src"
        for age in (900, 604800):
            with self.subTest(age=age), socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            sock.close()
            args = [sys.executable, "-m", "srif_obs.web_sandbox", "dashboard",
                    "--source-dir", str(source), "--state-root", str(self.state),
                    "--port", str(port), "--max-age-seconds", str(age)]
            environment = {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(source), "LANG": "C.UTF-8"}
            with subprocess.Popen(args, env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
                try:
                    result = None
                    for _ in range(100):
                        if proc.poll() is not None:
                            error = proc.stderr.read()
                            if "namespace" in error or "uid map" in error or "make / slave" in error:
                                self.skipTest("test environment disallows bubblewrap namespaces: " + error.strip())
                            self.fail(error)
                        connection = HTTPConnection("127.0.0.1", port, timeout=1)
                        try:
                            connection.request("GET", "/freshness.json")
                            response = connection.getresponse()
                            self.assertEqual(response.status, 200)
                            result = json.loads(response.read())
                            break
                        except (ConnectionRefusedError, ConnectionResetError):
                            time.sleep(0.02)
                        finally:
                            connection.close()
                    self.assertIsNotNone(result, "sandboxed dashboard did not start")
                    self.assertEqual(result["snapshot"]["max_age_seconds"], age)
                finally:
                    proc.terminate()
                    proc.wait(timeout=5)
        for invalid in (True, False, 900.0, "900", 0, 604801):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                build_command("dashboard", source_dir=self.source, state_root=self.state, max_age_seconds=invalid)


if __name__ == "__main__":
    unittest.main()
