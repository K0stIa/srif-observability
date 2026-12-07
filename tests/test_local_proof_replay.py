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
import threading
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

    def test_prepared_output_and_missing_receipt_recover(self):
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
        self.output.unlink()
        self.prepare()
        prepared = self.output.read_bytes()
        self.receipt.write_text("other receipt")
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertEqual(self.output.read_bytes(), prepared)
        self.assertEqual(self.receipt.read_text(), "other receipt")

    def test_hardlinked_output_cannot_modify_source(self):
        os.link(self.source, self.output)
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertEqual(self.source.read_bytes(), self.original)
        self.assertFalse(self.receipt.exists())


class FilesystemRaceTests(unittest.TestCase):
    """Exercise filesystem races with synthetic pins, without the private runtime fixture."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source_dir, self.staged_dir = self.root / "original", self.root / "staged"
        self.source_dir.mkdir()
        self.staged_dir.mkdir()
        self.source = self.source_dir / "transport.py"
        self.output = self.staged_dir / "transport.py"
        self.receipt = self.root / "receipt.json"
        self.original = (adapter.OLD_ENTRY + adapter.OLD_COMMAND).encode()
        self.expected = (adapter.NEW_ENTRY + adapter.NEW_COMMAND).encode()
        self.source.write_bytes(self.original)
        for name, value in (("SOURCE_SHA256", self.original), ("OUTPUT_SHA256", self.expected)):
            guard = patch.object(adapter, name, hashlib.sha256(value).hexdigest())
            guard.start()
            self.addCleanup(guard.stop)

    def prepare(self, output=None):
        return adapter.prepare(self.source, output or self.output, self.receipt)

    def test_original_copy_is_never_overwritten(self):
        self.output.write_bytes(self.original)
        before = self.output.stat()
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertEqual(self.output.read_bytes(), self.original)
        self.assertEqual(self.output.stat().st_ino, before.st_ino)
        self.assertFalse(self.receipt.exists())

    def test_preparation_is_idempotent_and_recovers_missing_receipt(self):
        self.assertTrue(self.prepare()["changed"])
        result, receipt = self.output.read_bytes(), self.receipt.read_bytes()
        self.assertEqual(result, self.expected)
        self.assertFalse(self.prepare()["changed"])
        self.receipt.unlink()
        self.assertFalse(self.prepare()["changed"])
        self.assertEqual(self.receipt.read_bytes(), receipt)
        self.assertEqual(self.source.read_bytes(), self.original)

    def test_replaced_staging_parent_cannot_redirect_writes_to_source(self):
        original_open = os.open
        moved = self.root / "displaced-staging"
        switched = False

        def open_with_parent_swap(path, flags, *args, **kwargs):
            nonlocal switched
            if not switched and flags & os.O_CREAT:
                switched = True
                self.staged_dir.rename(moved)
                self.staged_dir.symlink_to(self.source_dir, target_is_directory=True)
            return original_open(path, flags, *args, **kwargs)

        before = self.source.stat()
        with patch.object(os, "open", side_effect=open_with_parent_swap):
            with self.assertRaises((OSError, ValueError)):
                self.prepare()
        self.assertTrue(switched)
        self.assertEqual(self.source.read_bytes(), self.original)
        self.assertEqual(self.source.stat().st_ino, before.st_ino)
        self.assertFalse(self.receipt.exists())

    def test_concurrent_output_is_never_replaced(self):
        original_open = os.open
        inserted = False

        def open_with_concurrent_output(path, flags, *args, **kwargs):
            nonlocal inserted
            if not inserted and flags & os.O_CREAT:
                inserted = True
                self.output.write_bytes(b"concurrent owner's file")
            return original_open(path, flags, *args, **kwargs)

        with patch.object(os, "open", side_effect=open_with_concurrent_output):
            with self.assertRaises(ValueError):
                self.prepare()
        self.assertTrue(inserted)
        self.assertEqual(self.output.read_bytes(), b"concurrent owner's file")
        self.assertEqual(self.source.read_bytes(), self.original)
        self.assertFalse(self.receipt.exists())

    def test_staging_parent_replaced_during_final_source_read_is_rejected(self):
        original_open = os.open
        moved = self.root / "displaced-staging"
        source_parent = self.source_dir.stat()
        source_reads = 0

        def open_with_late_parent_swap(path, flags, *args, **kwargs):
            nonlocal source_reads
            parent_fd = kwargs.get("dir_fd")
            if path == self.source.name and parent_fd is not None:
                parent = os.fstat(parent_fd)
                if (parent.st_dev, parent.st_ino) == (source_parent.st_dev, source_parent.st_ino):
                    source_reads += 1
                    if source_reads == 2:
                        self.staged_dir.rename(moved)
                        self.staged_dir.symlink_to(self.source_dir, target_is_directory=True)
            return original_open(path, flags, *args, **kwargs)

        with patch.object(os, "open", side_effect=open_with_late_parent_swap):
            with self.assertRaises((OSError, ValueError)):
                self.prepare()
        self.assertEqual(source_reads, 2)
        self.assertEqual(self.source.read_bytes(), self.original)
        self.assertEqual(self.output.read_bytes(), self.original)
        self.assertEqual((moved / self.output.name).read_bytes(), self.expected)

    def test_shared_receipt_cannot_report_success_for_the_losing_output(self):
        original_fsync = os.fsync
        both_staged = threading.Barrier(2)
        first_finished = threading.Event()
        seen, results = set(), {}
        guard = threading.Lock()
        outputs = {"prepare-a": self.output, "prepare-b": self.staged_dir / "second.py"}

        def fsync_with_overlap(fd):
            original_fsync(fd)
            name = threading.current_thread().name
            with guard:
                first = name in outputs and name not in seen
                seen.add(name)
            if first:
                both_staged.wait(timeout=5)
                if name == "prepare-b" and not first_finished.wait(timeout=5):
                    raise TimeoutError("first preparation did not finish")

        def prepare_one(name):
            try:
                results[name] = self.prepare(outputs[name])
            except Exception as error:
                results[name] = error
            finally:
                if name == "prepare-a":
                    first_finished.set()

        with patch.object(os, "fsync", side_effect=fsync_with_overlap):
            threads = [threading.Thread(target=prepare_one, name=name, args=(name,)) for name in outputs]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)
            self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertIsInstance(results["prepare-a"], dict)
        self.assertIsInstance(results["prepare-b"], ValueError)
        self.assertEqual(json.loads(self.receipt.read_text())["output"], str(outputs["prepare-a"]))
        self.assertEqual(self.source.read_bytes(), self.original)
        self.assertEqual(outputs["prepare-a"].read_bytes(), self.expected)
        self.assertEqual(outputs["prepare-b"].read_bytes(), self.expected)

    def test_receipt_link_collision_validates_the_winning_binding(self):
        original_link = os.link
        both_claiming = threading.Barrier(2)
        outputs = {"claim-a": self.output, "claim-b": self.staged_dir / "second.py"}
        results, lost_claims = {}, []

        def link_with_receipt_collision(src, dst, *args, **kwargs):
            if dst == self.receipt.name:
                both_claiming.wait(timeout=5)
            try:
                return original_link(src, dst, *args, **kwargs)
            except FileExistsError:
                lost_claims.append(threading.current_thread().name)
                raise

        def prepare_one(name):
            try:
                results[name] = self.prepare(outputs[name])
            except Exception as error:
                results[name] = error

        with patch.object(os, "link", side_effect=link_with_receipt_collision):
            threads = [threading.Thread(target=prepare_one, name=name, args=(name,)) for name in outputs]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)
            self.assertFalse(any(thread.is_alive() for thread in threads))
        successful = [name for name, result in results.items() if isinstance(result, dict)]
        failed = [name for name, result in results.items() if isinstance(result, ValueError)]
        self.assertEqual(len(successful), 1)
        self.assertEqual(len(failed), 1)
        self.assertEqual(lost_claims, failed)
        self.assertEqual(json.loads(self.receipt.read_text())["output"], str(outputs[successful[0]]))
        self.assertEqual(self.source.read_bytes(), self.original)
        for output in outputs.values():
            self.assertEqual(output.read_bytes(), self.expected)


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
