"""Synthetic queue fixture tests; the private deployed queue is not included."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

DEPLOY = Path(__file__).resolve().parents[1] / "deploy"
sys.path.insert(0, str(DEPLOY))
import prepare_legacy_proof_paths as prep
from srif_proof_paths_v1 import resolve_review

SYNTHETIC_SOURCE = b'''import hashlib
import json
from pathlib import Path


def read_json(path):
    return json.loads(path.read_bytes())


''' + prep.FUNCTION_SOURCE
SYNTHETIC_SHA256 = hashlib.sha256(SYNTHETIC_SOURCE).hexdigest()


class LegacyProofPathsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.old = self.root / "old-state"
        self.new = self.root / "new-state"
        self.key, self.base, self.head = "WOR-17", "a" * 40, "b" * 40
        self.description = "ticket-description-sha256"
        self.relative = Path("evidence", self.key, self.base, self.head)
        self.env = {"VIO_PROOF_LEGACY_STATE_ROOT": str(self.old),
                    "VIO_QUEUE_STATE": str(self.new)}
        self.originals = {}
        self.write_evidence(self.new / self.relative)

    def write_evidence(self, directory):
        directory.mkdir(parents=True, exist_ok=True)
        identity = {"issue": self.key, "base": self.base, "head": self.head}
        packet = {"repo": "K0stIa/srif_vio", **identity}
        dossier = (json.dumps(packet, indent=2) + "\n").encode()
        review = {**identity, "review": "PASS " + self.head + "\nChecked fixture.",
                  "dossier_sha256": hashlib.sha256(dossier).hexdigest()}
        for name, body in {"dossier.json": dossier,
                           "review.json": (json.dumps(review) + "\n").encode(),
                           "ticket.sha256": (self.description + "\n").encode()}.items():
            path = directory / name
            path.write_bytes(body)
            self.originals[path] = body
        return directory / "review.json"

    def resolve(self, review, **kwargs):
        return resolve_review(review, self.key, self.base, self.head,
                              environ=kwargs.pop("environ", self.env), **kwargs)

    def prepared_fixture(self):
        source = self.root / "original-queue.py"
        source.write_bytes(SYNTHETIC_SOURCE)
        output = self.root / "runtime"
        output.mkdir(exist_ok=True)
        with patch.object(prep, "SOURCE_SHA256", SYNTHETIC_SHA256):
            receipt = prep.prepare(source, output)
        spec = importlib.util.spec_from_file_location("synthetic_queue", output / "lean_queue.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module, source, output, receipt

    def test_unconfigured_retains_same_path_without_filesystem_reads(self):
        missing = self.old / self.relative / "review.json"
        with patch.object(Path, "lstat", side_effect=AssertionError("unexpected IO")):
            for env in ({}, {"VIO_QUEUE_STATE": str(self.new)}):
                self.assertIs(self.resolve(missing, environ=env), missing)

    def test_maps_old_and_accepts_new_exact_regular_and_superseding_paths(self):
        for relative in (self.relative, self.relative / "superseding"):
            target = self.write_evidence(self.new / relative)
            for supplied in (self.old / relative / "review.json", target):
                self.assertEqual(self.resolve(supplied), target)
        self.assertFalse(self.old.exists())

    def test_rejects_unconfigured_or_relative_roots(self):
        path = self.old / self.relative / "review.json"
        invalid = [
            {"VIO_PROOF_LEGACY_STATE_ROOT": str(self.old)},
            {**self.env, "VIO_PROOF_LEGACY_STATE_ROOT": ""},
            {**self.env, "VIO_PROOF_LEGACY_STATE_ROOT": "/"},
            {**self.env, "VIO_QUEUE_STATE": "relative"},
            {**self.env, "VIO_QUEUE_STATE": str(self.new / ".." / "new-state")},
        ]
        for env in invalid:
            with self.subTest(env=env), self.assertRaises(ValueError):
                self.resolve(path, environ=env)

    def test_rejects_paths_outside_exact_identity(self):
        invalid = [
            self.old.with_name("old-state-extra") / self.relative / "review.json",
            self.old / self.relative / "../" / self.head / "review.json",
            self.old / self.relative / "review.json.bak",
            self.old / self.relative / "other/review.json",
            self.old / self.relative / "superseding/superseding/review.json",
            self.old / "evidence/WOR-18" / self.base / self.head / "review.json",
            self.old / "evidence" / self.key / ("c" * 40) / self.head / "review.json",
            self.old / "evidence" / self.key / self.base / ("c" * 40) / "review.json",
            Path("relative/review.json"),
        ]
        for path in invalid:
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.resolve(path)

    def test_identity_cannot_inject_path_components(self):
        path = self.old / self.relative / "review.json"
        for bad in ("", ".", "..", "x/y", "x\\y", "x\x00y"):
            for index in range(3):
                identity = [self.key, self.base, self.head]
                identity[index] = bad
                with self.subTest(identity=identity), self.assertRaises(ValueError):
                    resolve_review(path, *identity, environ=self.env)

    def test_rejects_each_evidence_file_symlink(self):
        directory = self.new / self.relative
        for name in ("review.json", "dossier.json", "ticket.sha256"):
            path = directory / name
            original = path.read_bytes()
            outside = self.root / ("external-" + name)
            outside.write_bytes(original)
            path.unlink()
            path.symlink_to(outside)
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.resolve(self.old / self.relative / "review.json")
            path.unlink()
            path.write_bytes(original)

    def test_rejects_root_and_nested_directory_symlinks(self):
        alias = self.root / "new-root-alias"
        alias.symlink_to(self.new, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.resolve(self.old / self.relative / "review.json",
                         environ={**self.env, "VIO_QUEUE_STATE": str(alias)})
        evidence = self.new / "evidence"
        moved = self.root / "moved-evidence"
        evidence.rename(moved)
        evidence.symlink_to(moved, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.resolve(self.old / self.relative / "review.json")

    def test_missing_copied_evidence_does_not_fall_back_to_old_tree(self):
        self.write_evidence(self.old / self.relative)
        (self.new / self.relative / "review.json").unlink()
        with self.assertRaises(FileNotFoundError):
            self.resolve(self.old / self.relative / "review.json")

    def test_uses_sibling_module_even_when_sys_path_has_another_module(self):
        foreign = self.root / "foreign"
        foreign.mkdir()
        (foreign / prep.RESOLVER_NAME).write_text("raise AssertionError('wrong module')\n")
        with patch.object(sys, "path", [str(foreign), *sys.path]):
            module, _, _, _ = self.prepared_fixture()
        with patch.dict(os.environ, self.env, clear=True):
            self.assertTrue(module.review_matches(self.old / self.relative / "review.json",
                                                  self.key, self.base, self.head, self.description))

    def test_existing_verdict_checks_pass_and_receipt_bytes_are_unchanged(self):
        module, source, _, _ = self.prepared_fixture()
        result = self.new / "queue" / self.key / "result.json"
        result.parent.mkdir(parents=True)
        result.write_text(json.dumps({"status": "PASS", "review": str(
            self.old / self.relative / "review.json")}))
        result_before = result.read_bytes()
        with patch.dict(os.environ, self.env, clear=True):
            self.assertTrue(module.review_matches(Path(json.loads(result_before)["review"]),
                                                  self.key, self.base, self.head, self.description))
        self.assertEqual(result.read_bytes(), result_before)
        self.assertEqual(source.read_bytes(), SYNTHETIC_SOURCE)
        for path, before in self.originals.items():
            self.assertEqual(path.read_bytes(), before)

    def test_existing_verdict_identity_hash_and_ticket_tamper_rejections(self):
        module, _, _, _ = self.prepared_fixture()
        directory = self.new / self.relative
        review_path = directory / "review.json"
        dossier_path = directory / "dossier.json"
        original_review = json.loads(review_path.read_bytes())
        original_dossier = json.loads(dossier_path.read_bytes())
        cases = [("review", "review", "FAIL " + self.head),
                 ("review", "review", "PASS " + "c" * 40),
                 ("review", "dossier_sha256", "0" * 64),
                 ("dossier", "repo", "other/repo")]
        for kind in ("review", "dossier"):
            cases.extend((kind, key, "mismatch") for key in ("issue", "base", "head"))
        for kind, field, value in cases:
            review, dossier = dict(original_review), dict(original_dossier)
            if kind == "review":
                review[field] = value
            else:
                dossier[field] = value
            dossier_bytes = (json.dumps(dossier, indent=2) + "\n").encode()
            if kind == "dossier":
                review["dossier_sha256"] = hashlib.sha256(dossier_bytes).hexdigest()
            dossier_path.write_bytes(dossier_bytes)
            review_path.write_text(json.dumps(review))
            with self.subTest(kind=kind, field=field), patch.dict(os.environ, self.env, clear=True):
                self.assertFalse(module.review_matches(self.old / self.relative / "review.json",
                                                       self.key, self.base, self.head, self.description))
        for path, body in self.originals.items():
            path.write_bytes(body)
        (directory / "ticket.sha256").write_text("different-ticket\n")
        with patch.dict(os.environ, self.env, clear=True):
            self.assertFalse(module.review_matches(self.old / self.relative / "review.json",
                                                   self.key, self.base, self.head, self.description))

    def test_production_pin_rejects_synthetic_source_without_test_override(self):
        with self.assertRaisesRegex(ValueError, "source SHA-256"):
            prep.transform_source(SYNTHETIC_SOURCE)

    def test_transform_preserves_original_validation_bytes(self):
        with patch.object(prep, "SOURCE_SHA256", SYNTHETIC_SHA256):
            transformed = prep.transform_source(SYNTHETIC_SOURCE)
        restored = transformed.replace(prep.RESOLVER_LOADER, b"", 1).replace(
            prep.RESOLVER_CALL, b"", 1)
        self.assertEqual(restored, SYNTHETIC_SOURCE)

    def test_preparation_is_idempotent_and_recovers_missing_receipt(self):
        _, source, output, first = self.prepared_fixture()
        receipt_path = output / prep.RECEIPT_NAME
        receipt_bytes = receipt_path.read_bytes()
        self.assertTrue(first["changed"])
        self.assertEqual(first["queue_sha256"], hashlib.sha256(
            (output / "lean_queue.py").read_bytes()).hexdigest())
        with patch.object(prep, "SOURCE_SHA256", SYNTHETIC_SHA256):
            self.assertFalse(prep.prepare(source, output)["changed"])
            receipt_path.unlink()
            self.assertTrue(prep.prepare(source, output)["changed"])
        self.assertEqual(receipt_path.read_bytes(), receipt_bytes)

    def test_wrong_source_and_existing_artifacts_are_never_overwritten(self):
        source = self.root / "source.py"
        source.write_bytes(SYNTHETIC_SOURCE)
        output = self.root / "output"
        output.mkdir()
        with self.assertRaisesRegex(ValueError, "source SHA-256"):
            prep.prepare(source, output)
        self.assertEqual(list(output.iterdir()), [])
        for name in ("lean_queue.py", prep.RESOLVER_NAME, prep.RECEIPT_NAME):
            existing = output / name
            existing.write_bytes(b"prior artifact")
            with self.subTest(name=name), patch.object(prep, "SOURCE_SHA256", SYNTHETIC_SHA256):
                with self.assertRaises(ValueError):
                    prep.prepare(source, output)
            self.assertEqual(existing.read_bytes(), b"prior artifact")
            self.assertEqual(list(output.iterdir()), [existing])
            existing.unlink()
        self.assertEqual(source.read_bytes(), SYNTHETIC_SOURCE)

    def test_source_and_output_cannot_be_same_or_hardlinked(self):
        output = self.root / "output"
        output.mkdir()
        source = output / "lean_queue.py"
        source.write_bytes(SYNTHETIC_SOURCE)
        with self.assertRaises(ValueError):
            prep.prepare(source, output)
        other = self.root / "source.py"
        os.link(source, other)
        with patch.object(prep, "SOURCE_SHA256", SYNTHETIC_SHA256), self.assertRaises(ValueError):
            prep.prepare(other, output)
        self.assertEqual(source.read_bytes(), SYNTHETIC_SOURCE)

    def test_parent_swap_cannot_overwrite_source_or_report_success(self):
        source_dir, output = self.root / "source", self.root / "output"
        source_dir.mkdir()
        output.mkdir()
        source = source_dir / "lean_queue.py"
        source.write_bytes(SYNTHETIC_SOURCE)
        install = prep.install_once
        swapped = False

        def replace_parent(fd, name, body, mode):
            nonlocal swapped
            if not swapped:
                swapped = True
                output.rename(self.root / "detached-output")
                output.symlink_to(source_dir, target_is_directory=True)
            return install(fd, name, body, mode)

        with patch.object(prep, "SOURCE_SHA256", SYNTHETIC_SHA256), \
                patch.object(prep, "install_once", replace_parent), \
                self.assertRaises((OSError, ValueError)):
            prep.prepare(source, output)
        self.assertEqual(source.read_bytes(), SYNTHETIC_SOURCE)
        self.assertEqual(list(source_dir.iterdir()), [source])

    def test_concurrent_receipt_claim_is_validated_and_not_overwritten(self):
        source = self.root / "source.py"
        source.write_bytes(SYNTHETIC_SOURCE)
        output = self.root / "output"
        output.mkdir()
        install = prep.install_once

        def claim_receipt(fd, name, body, mode):
            if name == prep.RECEIPT_NAME:
                (output / name).write_bytes(b"different winner")
            return install(fd, name, body, mode)

        with patch.object(prep, "SOURCE_SHA256", SYNTHETIC_SHA256), \
                patch.object(prep, "install_once", claim_receipt), \
                self.assertRaises(ValueError):
            prep.prepare(source, output)
        self.assertEqual((output / prep.RECEIPT_NAME).read_bytes(), b"different winner")
        self.assertEqual(source.read_bytes(), SYNTHETIC_SOURCE)

    def test_late_parent_substitution_cannot_report_success(self):
        resolver_body = (DEPLOY / prep.RESOLVER_NAME).read_bytes()
        read_regular = prep.read_regular
        for victim in ("source", "resolver", "output"):
            with self.subTest(victim=victim):
                case = self.root / ("late-" + victim)
                directories = {name: case / name for name in ("source", "resolver", "output")}
                for directory in directories.values():
                    directory.mkdir(parents=True)
                source = directories["source"] / "original-queue.py"
                source.write_bytes(SYNTHETIC_SOURCE)
                (directories["resolver"] / prep.RESOLVER_NAME).write_bytes(resolver_body)
                detached = case / "detached"

                def substitute_after_read(fd, name):
                    result = read_regular(fd, name)
                    if name == prep.RECEIPT_NAME:
                        directories[victim].rename(detached)
                        directories[victim].mkdir()
                    return result

                with patch.object(prep, "SOURCE_SHA256", SYNTHETIC_SHA256), \
                        patch.object(prep, "__file__", str(directories["resolver"] / "prepare.py")), \
                        patch.object(prep, "read_regular", substitute_after_read), \
                        self.assertRaisesRegex(ValueError, "parent directory changed"):
                    prep.prepare(source, directories["output"])
                original = detached / source.name if victim == "source" else source
                self.assertEqual(original.read_bytes(), SYNTHETIC_SOURCE)
                self.assertEqual(list(directories[victim].iterdir()), [])


if __name__ == "__main__":
    unittest.main()
