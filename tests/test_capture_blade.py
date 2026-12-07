"""Focused offline bridge tests. All host/key/session inputs below are synthetic.

SSH is never executed; pipe-limit tests run only local throwaway Python children.
"""
from contextlib import redirect_stdout
import copy
import io
import json
import os
from pathlib import Path
import shlex
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

# Production keeps scripts/ and tests/ separate; the review draft is colocated.
REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_ROOT = REPO_ROOT / "scripts"
sys.path.insert(0, str(SCRIPT_ROOT if SCRIPT_ROOT.is_dir() else Path(__file__).resolve().parent))

import capture_blade as bridge


class CaptureBridgeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.scope_path = self.root / "scope.json"
        self.output = self.root / "captures"
        self.known_hosts = self.root / "known_hosts"
        self.known_hosts.write_bytes(b"SYNTHETIC host key; never used for SSH\n")
        self.known_hosts.chmod(0o600)
        self.exporter = self.root / "exporter.py"
        self.exporter.write_bytes(b"# SYNTHETIC exporter; runner is replaced in these tests\n")
        self.exporter.chmod(0o644)
        self.scope = {"schema": bridge.SCOPE_SCHEMA, "expected_host": "SYNTHETIC-Blade",
                      "ssh_host": "synthetic-blade.example.test", "ssh_user": "synthetic",
                      "known_hosts": str(self.known_hosts), "state_root": "/home/synthetic/state/srif-vio",
                      "repository": "Example/vio", "project_number": 2,
                      "target_branch": "release-condidate", "exporter_path": str(self.exporter),
                      "exporter_sha256": bridge.digest(self.exporter.read_bytes())}
        self.write_scope()
        self.capture = {"schema": bridge.CAPTURE_SCHEMA, "metadata_only": True,
                        "raw_content_exported": False, "host": self.scope["expected_host"],
                        "scope": {"repository": "Example/vio", "project_number": 2,
                                  "target_branch": "release-condidate", "dispatcher": "Super Board"},
                        "capture_started_at": "2020-01-01T00:00:00+00:00",
                        "capture_finished_at": "2020-01-01T00:00:01+00:00",
                        "health": "ok", "enumeration_complete": True, "truncated": False,
                        "limits": dict(bridge.LIMITS),
                        "coverage": dict.fromkeys(bridge.COVERAGE, 0),
                        "sessions": [], "reservations": [], "errors": [], "errors_omitted": 0}

    def write_scope(self):
        self.scope_path.write_bytes(bridge.encoded(self.scope))
        self.scope_path.chmod(0o600)

    def runner(self, capture=None, code=0):
        raw = bridge.encoded(self.capture if capture is None else capture)
        return lambda _command, _stdin: (raw, code, 0)

    def refresh(self, runner=None, interval=0):
        return bridge.refresh(self.scope_path, self.output, interval, runner or self.runner())

    def current(self):
        path = self.output / os.readlink(self.output / "current")
        return path, json.loads((path / "result.json").read_bytes())

    def test_success_pins_script_fixed_command_and_exact_artifact(self):
        calls = []
        raw = bridge.encoded(self.capture)
        def run(command, source):
            calls.append((command, source))
            return raw, 0, 12  # Stderr is counted only; no content leaves the pipe reader.
        result = self.refresh(run)
        path, receipt = self.current()
        self.assertEqual(result["outcome"], "complete")
        self.assertTrue(receipt["replacement_allowed"])
        self.assertTrue(receipt["merge_allowed"])
        self.assertEqual((path / "capture.json").read_bytes(), raw)
        self.assertEqual(receipt["artifact_bytes"], len(raw))
        self.assertEqual(receipt["artifact_sha256"], bridge.digest(raw))
        self.assertEqual(receipt["scope_sha256"], bridge.digest(bridge.encoded(self.scope)))
        self.assertEqual(receipt["stderr_bytes"], 12)
        command, source = calls[0]
        self.assertEqual(source, self.exporter.read_bytes())
        for option in ("BatchMode=yes", "StrictHostKeyChecking=yes", "HostKeyAlgorithms=ssh-ed25519",
                       "ConnectTimeout=8", "UserKnownHostsFile=" + str(self.known_hosts)):
            self.assertIn(option, command)
        self.assertEqual(command[-2], "synthetic@synthetic-blade.example.test")
        self.assertTrue(command[-1].startswith("python3 - --state-root "))
        for file in (path / "capture.json", path / "result.json", self.output / "refresh.lock"):
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o700)

    def test_partial_allows_merge_without_full_replacement(self):
        cap = copy.deepcopy(self.capture)
        cap.update(health="partial", enumeration_complete=False, truncated=True)
        cap["errors"] = [{"source": "capture", "code": "record_limit"}]
        self.refresh(self.runner(cap))
        _, receipt = self.current()
        self.assertEqual(receipt["outcome"], "partial")
        self.assertFalse(receipt["replacement_allowed"])
        self.assertTrue(receipt["merge_allowed"])

    def test_full_unavailable_artifact_is_retained_without_merge(self):
        cap = copy.deepcopy(self.capture)
        cap.update(health="unavailable", enumeration_complete=False)
        cap["errors"] = [{"source": "capture", "code": "unreadable_root"}]
        self.refresh(self.runner(cap, code=2))
        path, receipt = self.current()
        self.assertEqual(receipt["outcome"], "unavailable")
        self.assertFalse(receipt["replacement_allowed"])
        self.assertFalse(receipt["merge_allowed"])
        self.assertTrue((path / "capture.json").is_file())

    def test_timeout_advances_current_retains_prior_and_returns_zero(self):
        self.refresh()
        previous, _ = self.current()
        old_bytes = (previous / "capture.json").read_bytes()
        args = ["--scope-file", str(self.scope_path), "--output-root", str(self.output), "--min-interval", "0"]
        output = io.StringIO()
        with patch.object(bridge, "run_bounded", side_effect=bridge.BridgeError("ssh_timeout")), redirect_stdout(output):
            self.assertEqual(bridge.main(args), 0)
        current, receipt = self.current()
        self.assertNotEqual(current, previous)
        self.assertEqual((previous / "capture.json").read_bytes(), old_bytes)
        self.assertEqual(receipt["error_code"], "ssh_timeout")
        self.assertIsNone(receipt["artifact"])
        self.assertFalse(receipt["merge_allowed"])
        self.assertEqual(json.loads(output.getvalue())["outcome"], "unavailable")

    def test_reduced_fatal_json_is_failure_not_healthy_empty(self):
        reduced = {"schema": bridge.CAPTURE_SCHEMA, "metadata_only": True,
                   "raw_content_exported": False, "health": "unavailable",
                   "capture_finished_at": "2020-01-01T00:00:01+00:00", "sessions": [], "reservations": [],
                   "errors": [{"source": "capture", "code": "invalid_configuration_or_capture_failure"}]}
        self.refresh(self.runner(reduced, code=2))
        _, receipt = self.current()
        self.assertEqual(receipt["outcome"], "unavailable")
        self.assertFalse(receipt["merge_allowed"])
        self.assertIsNone(receipt["artifact"])

    def test_wrong_host_scope_privacy_or_limits_never_qualifies(self):
        mutations = (lambda c: c.update(host="foreign.example.test"),
                     lambda c: c["scope"].update(repository="Foreign/vio"),
                     lambda c: c.update(raw_content_exported=True),
                     lambda c: c["limits"].update(max_records=9999),
                     lambda c: c.update(enumeration_complete=False))
        for change in mutations:
            with self.subTest(change=change):
                cap = copy.deepcopy(self.capture)
                change(cap)
                self.refresh(self.runner(cap))
                _, receipt = self.current()
                self.assertEqual(receipt["outcome"], "unavailable")
                self.assertFalse(receipt["merge_allowed"])
                self.assertIsNone(receipt["artifact"])

    def test_atomic_pointer_changes_only_after_pair_and_publication_error_is_two(self):
        self.refresh()
        previous = os.readlink(self.output / "current")
        replace = os.replace
        def inspect_replace(src, dst, **kwargs):
            self.assertEqual(os.readlink(self.output / "current"), previous)
            target = os.readlink(src, dir_fd=kwargs["src_dir_fd"])
            attempt = self.output / target
            self.assertTrue((attempt / "capture.json").is_file())
            self.assertTrue((attempt / "result.json").is_file())
            return replace(src, dst, **kwargs)
        with patch.object(bridge.os, "replace", side_effect=inspect_replace):
            self.refresh()
        published = os.readlink(self.output / "current")
        args = ["--scope-file", str(self.scope_path), "--output-root", str(self.output), "--min-interval", "0"]
        with patch.object(bridge, "run_bounded", self.runner()), \
             patch.object(bridge.os, "replace", side_effect=OSError("SYNTHETIC private failure")), \
             redirect_stdout(io.StringIO()) as output:
            self.assertEqual(bridge.main(args), 2)
        self.assertEqual(os.readlink(self.output / "current"), published)
        self.assertNotIn("private failure", output.getvalue())
        self.assertTrue((self.output / previous / "capture.json").is_file())

    def test_interval_uses_attempt_clock_and_scope_hash(self):
        self.refresh()
        first = os.readlink(self.output / "current")
        with patch.object(bridge, "run_bounded", side_effect=AssertionError("must not launch")):
            result = bridge.refresh(self.scope_path, self.output, 300)
        self.assertEqual(result["outcome"], "skipped_min_interval")
        self.assertEqual(os.readlink(self.output / "current"), first)
        # Native capture clock is deliberately years older; it must not bypass the throttle.
        self.scope["expected_host"] = "SYNTHETIC-Blade2"
        self.write_scope()
        cap = copy.deepcopy(self.capture)
        cap["host"] = self.scope["expected_host"]
        self.assertEqual(self.refresh(self.runner(cap), interval=300)["outcome"], "complete")
        self.assertNotEqual(os.readlink(self.output / "current"), first)

    def test_private_inputs_and_no_ancestor_symlinks(self):
        self.scope_path.chmod(0o644)
        with self.assertRaises(bridge.BridgeError):
            self.refresh()
        self.scope_path.chmod(0o600)
        link = self.root / "linked"
        link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            bridge.refresh(link / "scope.json", self.output, 0, self.runner())
        self.scope["exporter_sha256"] = "0" * 64
        self.write_scope()
        with self.assertRaisesRegex(bridge.BridgeError, "exporter_pin_mismatch"):
            self.refresh()

    def test_pipe_timeout_and_output_limits_without_raw_error_disclosure(self):
        programs = (("import time; time.sleep(2)", 0.1, "ssh_timeout"),
                    ("import sys; sys.stdout.buffer.write(b'x' * (4*1024*1024+1))", 5, "stdout_size_limit"),
                    ("import sys; sys.stderr.buffer.write(b'SYNTHETIC_PRIVATE' * 300)", 5, "stderr_size_limit"))
        for script, seconds, expected in programs:
            with self.subTest(expected=expected):
                with self.assertRaisesRegex(bridge.BridgeError, expected) as caught:
                    bridge.run_bounded([sys.executable, "-c", script], b"# synthetic input\n", seconds)
                self.assertNotIn("SYNTHETIC_PRIVATE", str(caught.exception))

    def proof_config(self):
        scope = dict(self.scope)
        scope.update(schema=bridge.PROOF_SCOPE_SCHEMA, state_root="/home/synthetic/state/srif-proof-factory",
                     repository_path="/home/synthetic/source/srif_vio", task_prefix="WOR")
        del scope["project_number"]
        del scope["target_branch"]
        exporter = self.root / "proof-exporter.py"
        exporter.write_bytes(b"# SYNTHETIC proof exporter; never executed\n")
        exporter.chmod(0o644)
        scope.update(exporter_path=str(exporter), exporter_sha256=bridge.digest(exporter.read_bytes()))
        capture = copy.deepcopy(self.capture)
        capture.update(schema=bridge.PROOF_CAPTURE_SCHEMA,
                       scope={"repository": "Example/vio", "task_domain": "linear-proof",
                              "producer": "srif-proof-factory", "task_prefix": "WOR"},
                       limits=dict(bridge.PROOF_LIMITS), coverage=dict.fromkeys(bridge.PROOF_COVERAGE, 0),
                       records=[])
        del capture["sessions"]
        del capture["reservations"]
        return scope, capture

    def test_explicit_proof_variant_command_and_receipts(self):
        self.scope, capture = self.proof_config()
        self.write_scope()
        commands = []
        def runner(command, source):
            commands.append(command)
            self.assertEqual(bridge.digest(source), self.scope["exporter_sha256"])
            return bridge.encoded(capture), 0, 0
        self.refresh(runner)
        _, receipt = self.current()
        self.assertEqual(receipt["schema"], bridge.PROOF_RESULT_SCHEMA)
        self.assertEqual(receipt["outcome"], "complete")
        remote = shlex.split(commands[0][-1])
        self.assertIn("--repository-path", remote)
        self.assertIn("--task-prefix", remote)
        self.assertNotIn("--project", remote)
        self.assertNotIn("--target-branch", remote)
        self.assertNotIn("--max-jsonl-events", remote)
        for health, code, merge in (("partial", 0, True), ("unavailable", 2, False)):
            capture.update(health=health, enumeration_complete=False)
            capture["errors"] = [{"source": "capture", "code": "SYNTHETIC_source_gap"}]
            self.refresh(self.runner(capture, code))
            _, receipt = self.current()
            self.assertEqual(receipt["schema"], bridge.PROOF_RESULT_SCHEMA)
            self.assertEqual(receipt["outcome"], health)
            self.assertFalse(receipt["replacement_allowed"])
            self.assertEqual(receipt["merge_allowed"], merge)

    def test_proof_and_admission_schemas_do_not_substitute_for_each_other(self):
        scope, proof = self.proof_config()
        for capture, expected_scope in ((self.capture, scope), (proof, self.scope)):
            with self.subTest(schema=capture["schema"]):
                with self.assertRaisesRegex(bridge.BridgeError, "capture_host_or_scope_mismatch"):
                    bridge.validate_capture(bridge.encoded(capture), expected_scope, 0)
        proof["scope"]["task_prefix"] = "OTHER"
        with self.assertRaisesRegex(bridge.BridgeError, "capture_host_or_scope_mismatch"):
            bridge.validate_capture(bridge.encoded(proof), scope, 0)

    def test_proof_variant_cannot_reuse_admission_current_root(self):
        self.refresh()
        original = os.readlink(self.output / "current")
        self.scope, proof = self.proof_config()
        self.write_scope()
        with self.assertRaisesRegex(bridge.BridgeError, "output_root_variant_conflict"):
            self.refresh(self.runner(proof))
        self.assertEqual(os.readlink(self.output / "current"), original)

    def test_proof_record_count_limits_and_incomplete_records_prevent_false_complete(self):
        scope, proof = self.proof_config()
        changes = (lambda c: c["coverage"].update(records_emitted=1),
                   lambda c: c["limits"].update(max_records=256),
                   lambda c: c["coverage"].update(incomplete_records=1))
        for change in changes:
            with self.subTest(change=change):
                capture = copy.deepcopy(proof)
                change(capture)
                with self.assertRaises(bridge.BridgeError):
                    bridge.validate_capture(bridge.encoded(capture), scope, 0)


if __name__ == "__main__":
    unittest.main()
