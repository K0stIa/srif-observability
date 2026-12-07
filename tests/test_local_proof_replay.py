import base64
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("local_proof_adapter", ROOT / "deploy/prepare_local_proof_replay.py")
adapter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(adapter)
SOURCE = os.environ.get("SRIF_REPLAY_SOURCE")


class RejectedInputTests(unittest.TestCase):
    def test_unpinned_source_creates_nothing(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source, output, receipt = (root / name for name in ("source.py", "staged.py", "receipt.json"))
            source.write_text("print('unreviewed')")
            with self.assertRaises(ValueError):
                adapter.prepare(source, output, receipt)
            self.assertFalse(output.exists())
            self.assertFalse(receipt.exists())

    def test_same_path_and_symlink_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "source.py"
            source.write_text("original")
            with self.assertRaises(ValueError):
                adapter.prepare(source, source, root / "receipt.json")
            link = root / "link.py"
            link.symlink_to(source)
            with self.assertRaises(ValueError):
                adapter.prepare(source, link, root / "receipt.json")
            self.assertEqual(source.read_text(), "original")


@unittest.skipUnless(SOURCE, "set SRIF_REPLAY_SOURCE to the private, pinned deployed source for host qualification")
class PinnedPreparationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source, self.output, self.receipt = (self.root / name for name in ("source.py", "staged.py", "receipt.json"))
        self.original = Path(SOURCE).read_bytes()
        self.assertEqual(hashlib.sha256(self.original).hexdigest(), adapter.SOURCE_SHA256)
        self.source.write_bytes(self.original)

    def prepare(self):
        return adapter.prepare(self.source, self.output, self.receipt)

    def test_cli_prepares_exact_module_then_verifies_without_rewriting(self):
        result = subprocess.run([sys.executable, str(ROOT / "deploy/prepare_local_proof_replay.py"),
                                 "--source", str(self.source), "--output", str(self.output),
                                 "--receipt", str(self.receipt)], capture_output=True, text=True, check=True)
        self.assertTrue(json.loads(result.stdout)["changed"])
        self.assertEqual(hashlib.sha256(self.output.read_bytes()).hexdigest(), adapter.OUTPUT_SHA256)
        before = self.output.stat(), self.receipt.read_bytes()
        self.assertFalse(self.prepare()["changed"])
        self.assertEqual((self.output.stat().st_ino, self.output.stat().st_mtime_ns),
                         (before[0].st_ino, before[0].st_mtime_ns))
        self.assertEqual(self.receipt.read_bytes(), before[1])
        self.assertEqual(self.source.read_bytes(), self.original)

    def test_distinct_staged_copy_and_missing_receipt_recover(self):
        self.output.write_bytes(self.original)
        self.prepare()
        result = self.output.read_bytes()
        self.receipt.unlink()
        self.assertFalse(self.prepare()["changed"])
        self.assertEqual(self.output.read_bytes(), result)
        self.assertEqual(json.loads(self.receipt.read_text())["output_sha256"], adapter.OUTPUT_SHA256)
        self.assertEqual(self.source.read_bytes(), self.original)

    def test_changed_target_or_conflicting_receipt_is_preserved(self):
        self.output.write_bytes(b"other work")
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertEqual(self.output.read_bytes(), b"other work")
        self.output.write_bytes(self.original)
        self.receipt.write_text("other receipt")
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertEqual(self.output.read_bytes(), self.original)
        self.assertEqual(self.receipt.read_text(), "other receipt")

    def test_hardlinked_output_cannot_modify_source(self):
        os.link(self.source, self.output)
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertEqual(self.source.read_bytes(), self.original)
        self.assertFalse(self.receipt.exists())


RECEIVER = r'''
import hashlib, io, json, sys, tarfile
from pathlib import Path
with tarfile.open(fileobj=io.BytesIO(sys.stdin.buffer.read()), mode="r") as archive:
    request = json.load(archive.extractfile("request.json"))
    dossier = archive.extractfile("dossier.json").read()
    assert "input.git/refs/heads/candidate" in archive.getnames()
assert sys.argv[1:] == ["receive", request["run_id"], "/fixture"]
(Path.home() / "received.json").write_text(json.dumps({"request": request, "dossier_sha256": hashlib.sha256(dossier).hexdigest()}))
print((Path.home() / "response.json").read_text())
'''


@unittest.skipUnless(SOURCE, "set SRIF_REPLAY_SOURCE to qualify the actual patched transport")
class LocalTransportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source, self.output, self.receipt = (self.root / name for name in ("source.py", "patched.py", "receipt.json"))
        self.source.write_bytes(Path(SOURCE).read_bytes())
        adapter.prepare(self.source, self.output, self.receipt)
        spec = importlib.util.spec_from_file_location("qualified_replay", self.output)
        self.replay = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.replay)
        self.home = self.root / "home"
        receiver = self.home / self.replay.REMOTE
        receiver.parent.mkdir(parents=True)
        receiver.write_text(RECEIVER)
        self.repo = self.root / "repository"
        self.repo.mkdir()
        self.git("init", "--quiet", "--template=")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@local.invalid", "commit", "--allow-empty", "--quiet", "-m", "base")
        self.base = self.git("rev-parse", "HEAD")
        self.checker = b"#!/bin/sh\nprintf 'synthetic checker\\n'\n"
        checker_path = self.repo / "formal/vio/real_cycle/check.sh"
        checker_path.parent.mkdir(parents=True)
        checker_path.write_bytes(self.checker)
        self.git("add", ".")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@local.invalid", "commit", "--quiet", "-m", "candidate")
        self.head = self.git("rev-parse", "HEAD")
        self.body = json.dumps({"repo": "K0stIa/srif_vio", "issue": "WOR-999999", "base": self.base,
                                "head": self.head, "review_material": "Synthetic transport fixture"}).encode()
        self.request = self.replay.make_request("WOR-999999", self.base, self.head, self.body, "a" * 64)
        self.log = b"Synthetic independent log\n"
        review = {key: self.request[key] for key in ("issue", "base", "head", "run_id", "ticket_sha256")}
        review.update(conversation_id="2c41a14e-d414-4e4e-8480-ff138a892cbc", execution_status="finished",
                      model="gpt-6.2-sol", review=f"PASS {self.head}\n", verdict="PASS",
                      replay={"run_id": self.request["run_id"], "base": self.base, "head": self.head,
                              "command": "bash formal/vio/real_cycle/check.sh",
                              "mathlib_sha": "c44e0c8ee63ca166450922a373c7409c5d26b00b", "status": "completed",
                              "exit_code": 0, "checkout_clean": True, "log_sha256": hashlib.sha256(self.log).hexdigest(),
                              "checker_sha256": hashlib.sha256(self.checker).hexdigest()})
        self.response = {"review": review, "lean_log": base64.b64encode(self.log).decode()}
        self.environment = {"HOME": str(self.home), "VIO_OPENHANDS_REPLAY_TRANSPORT": "local"}

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], text=True).strip()

    def invoke(self, response, folder):
        (self.home / "response.json").write_text(json.dumps(response))
        folder.mkdir()
        with patch.dict(os.environ, self.environment):
            return self.replay.blade_review(self.repo, self.request, self.body, "/fixture", folder)

    def test_local_receiver_gets_exact_archive_and_returns_checked_log(self):
        folder = self.root / "accepted"
        result = self.invoke(self.response, folder)
        received = json.loads((self.home / "received.json").read_text())
        self.assertEqual(received["request"], self.request)
        self.assertEqual(received["dossier_sha256"], hashlib.sha256(self.body).hexdigest())
        self.assertEqual(result["head"], self.head)
        self.assertEqual((folder / "openhands-lean.log").read_bytes(), self.log)

    def test_local_mode_preserves_candidate_reviewer_replay_and_hash_guards(self):
        changes = [("head", "0" * 40), ("model", "different-model"), ("run_id", "wrong-run"),
                   ("execution_status", "running"), ("verdict", "UNKNOWN"),
                   ("replay.mathlib_sha", "0" * 40), ("replay.command", "true"),
                   ("replay.exit_code", 1), ("replay.checkout_clean", False),
                   ("replay.log_sha256", "0" * 64), ("replay.checker_sha256", "0" * 64)]
        for index, (field, value) in enumerate(changes):
            with self.subTest(field=field):
                response = copy.deepcopy(self.response)
                target = response["review"]
                if field.startswith("replay."):
                    target = target["replay"]
                    field = field.split(".", 1)[1]
                target[field] = value
                folder = self.root / f"rejected-{index}"
                with self.assertRaises(ValueError):
                    self.invoke(response, folder)
                self.assertFalse((folder / "openhands-lean.log").exists())

    def test_unknown_transport_executes_nothing(self):
        with patch.dict(os.environ, VIO_OPENHANDS_REPLAY_TRANSPORT="unsupported"), \
                patch.object(subprocess, "run", side_effect=AssertionError("must not execute")):
            with self.assertRaises(ValueError):
                self.replay.blade_review(self.repo, self.request, self.body, "/fixture", self.root)
        self.assertFalse((self.home / "received.json").exists())


if __name__ == "__main__":
    unittest.main()
