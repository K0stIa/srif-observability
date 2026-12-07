"""Synthetic native-file fixtures only; no SSH, agents, credentials or live board."""
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import export_blade_admissions as m


PRIVATE = "NEVER_EXPORT_RAW_BODY_PROMPT_RESPONSE_TOOL_ARGUMENT_OR_CREDENTIAL"
SID = "00000000-0000-4000-8000-000000000001"
OTHER_SID = "00000000-0000-4000-8000-000000000002"
RUN = "a" * 32
LEAF = "b" * 32
BASE = "c" * 40


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def make_fixture(root, leaf=LEAF, run=RUN, sid=SID, with_reservation=True):
    directory = root / "admissions" / leaf
    directory.mkdir(parents=True)
    packet = {"repo": "Example/vio", "project": 2, "issue": 147, "run_id": run,
              "base": BASE, "branch": "release-condidate", "card": {"body": PRIVATE},
              "raw_prompt": PRIVATE}
    admission = {"author_id": 17, "body": PRIVATE, "comment_id": 12345,
                 "criteria": {"private": PRIVATE}, "decision": "ADMIT", "model": "gpt-synthetic",
                 "reason": PRIVATE, "session": sid,
                 "url": "https://github.com/Example/vio/issues/147#issuecomment-12345"}
    events = [{"type": "thread.started", "thread_id": sid}, {"type": "turn.started"},
              {"type": "item.completed", "item": {"text": PRIVATE, "arguments": {"private": PRIVATE}}},
              {"type": "turn.completed", "usage": {"input_tokens": 100, "cached_input_tokens": 20,
                 "cache_write_input_tokens": 0, "output_tokens": 5, "reasoning_output_tokens": 3}}]
    (directory / "run-id").write_bytes(run.encode())
    (directory / "packet.json").write_bytes(encoded(packet))
    (directory / "admission.json").write_bytes(encoded(admission))
    (directory / "reviewer-turn.jsonl").write_bytes(b"".join(encoded(event) for event in events))
    (directory / "credentials.json").write_text(PRIVATE)
    if with_reservation:
        reservation = {"repo": "Example/vio", "project": 2, "issue": 147, "run_id": run,
                       "base": BASE, "branch": "release-condidate", "comment_id": 77,
                       "run_directory": str(directory), "original_sha256": "d" * 64,
                       "effective_sha256": "e" * 64}
        (root / "147.reserved").write_bytes(encoded(reservation))
    return directory


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "state"
        self.directory = make_fixture(self.root)

    def export(self, root=None, limits=None):
        return m.export_capture(root or self.root, "Example/vio", 2, "release-condidate", limits)

    def update(self, path, **changes):
        data = json.loads(path.read_bytes())
        data.update(changes)
        path.write_bytes(encoded(data))

    def test_exact_native_binding_metadata_only_and_collection_clocks(self):
        os.utime(self.directory / "reviewer-turn.jsonl", (2000000000, 2000000000))
        with patch.object(m, "utc_now", side_effect=["2026-12-06T01:00:00+00:00", "2026-12-06T01:00:01+00:00"]):
            result = self.export()
        self.assertEqual(result["health"], "ok")
        self.assertNotIn(PRIVATE, json.dumps(result))
        row = result["sessions"][0]
        self.assertEqual(row["run_id"], RUN)
        self.assertEqual(row["admission_directory"], "admissions/" + LEAF)
        self.assertNotEqual(row["run_id"], LEAF)
        self.assertEqual(row["binding"]["reservation_match"], "matched")
        self.assertEqual(row["session_id"], row["native_thread_id"])
        self.assertEqual(row["execution"], "completed")
        self.assertEqual(row["native_usage"]["total_tokens"], 105)
        self.assertEqual(row["base_sha"], BASE)
        for field in ("tested_sha", "exit_code", "request_count", "tool_spans"):
            self.assertNotIn(field, row)
        for field in ("basis", "session_started_at", "session_ended_at", "heartbeat_at", "execution_at"):
            self.assertIsNone(row["timestamps"][field])
        self.assertEqual(result["capture_finished_at"], "2026-12-06T01:00:01+00:00")
        self.assertEqual(result["coverage"]["files_read"], 5)
        for artifact in row["artifacts"]:
            raw = (self.directory / artifact["name"]).read_bytes()
            self.assertEqual((artifact["bytes"], artifact["sha256"]), (len(raw), hashlib.sha256(raw).hexdigest()))
        journal = self.directory / "reviewer-turn.jsonl"
        events = [json.loads(line) for line in journal.read_bytes().splitlines()]
        for field, value in (("cached_input_tokens", 101), ("reasoning_output_tokens", 6)):
            bad = json.loads(json.dumps(events))
            bad[-1]["usage"][field] = value
            journal.write_bytes(b"".join(encoded(event) for event in bad))
            rejected = self.export()
            self.assertEqual(rejected["sessions"], [])
            self.assertIn("usage_subset_mismatch", [error["code"] for error in rejected["errors"]])

    def test_foreign_packet_scope_cannot_create_native_session(self):
        self.update(self.directory / "packet.json", repo="Other/vio")
        result = self.export()
        self.assertEqual(result["health"], "partial")
        self.assertEqual(result["sessions"], [])
        self.assertEqual(result["coverage"]["failed_admissions"], 1)
        self.assertIn("foreign_scope", [row["code"] for row in result["errors"]])

    def test_reservation_path_escape_is_rejected_not_followed(self):
        self.update(self.root / "147.reserved", run_directory="../outside")
        result = self.export()
        self.assertEqual(result["reservations"], [])
        self.assertEqual(result["coverage"]["rejected_reservations"], 1)
        self.assertIn("run_directory_escape", [row["code"] for row in result["errors"]])
        self.assertEqual(result["sessions"][0]["binding"]["reservation_match"], "absent")

    def test_symlinked_files_and_root_ancestors_are_never_read(self):
        packet = self.directory / "packet.json"
        outside = self.base / "outside.json"
        packet.rename(outside)
        packet.symlink_to(outside)
        result = self.export()
        self.assertEqual(result["sessions"], [])
        self.assertEqual(result["health"], "partial")
        alias = self.base / "alias"
        alias.symlink_to(self.base, target_is_directory=True)
        result = self.export(root=alias / "state")
        self.assertEqual(result["health"], "unavailable")
        self.assertEqual(result["coverage"]["files_read"], 0)

    def test_thread_and_packet_run_mismatches_do_not_qualify(self):
        journal = self.directory / "reviewer-turn.jsonl"
        original = journal.read_bytes()
        journal.write_bytes(original.replace(SID.encode(), OTHER_SID.encode()))
        self.assertEqual(self.export()["sessions"], [])
        journal.write_bytes(original)
        self.update(self.directory / "packet.json", run_id="f" * 32)
        result = self.export()
        self.assertEqual(result["sessions"], [])
        self.assertIn("packet_run_id_mismatch", [row["code"] for row in result["errors"]])

    def test_valid_incomplete_turn_is_unknown_and_malformed_tail_is_partial(self):
        journal = self.directory / "reviewer-turn.jsonl"
        lines = journal.read_bytes().splitlines(keepends=True)
        journal.write_bytes(b"".join(lines[:-1]))
        output = io.StringIO()
        with redirect_stdout(output):
            code = m.main(["--state-root", str(self.root), "--repository", "Example/vio",
                           "--project", "2", "--target-branch", "release-condidate"])
        captured = json.loads(output.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(captured["health"], "partial")
        row = captured["sessions"][0]
        self.assertEqual(row["execution"], "unknown")
        self.assertIsNone(row["native_usage"]["total_tokens"])
        self.assertIsNone(row["timestamps"]["heartbeat_at"])
        journal.write_bytes(b"".join(lines) + b'{"type":')
        result = self.export()
        self.assertEqual(result["health"], "partial")
        self.assertEqual(result["sessions"], [])

    def test_completion_requires_native_event_order(self):
        journal = self.directory / "reviewer-turn.jsonl"
        lines = journal.read_bytes().splitlines(keepends=True)
        journal.write_bytes(b"".join(lines[1:] + lines[:1]))
        self.assertEqual(self.export()["sessions"][0]["execution"], "unknown")

    def test_record_file_total_and_enumeration_bounds_are_explicit(self):
        for limits in (m.Limits(max_records=1), m.Limits(max_file_bytes=31),
                       m.Limits(max_total_bytes=1), m.Limits(max_entries=1),
                       m.Limits(max_jsonl_events=1)):
            with self.subTest(limits=limits):
                result = self.export(limits=limits)
                self.assertTrue(result["truncated"])
                self.assertEqual(result["health"], "partial")
                self.assertEqual(result["sessions"], [])
                self.assertLessEqual(result["coverage"]["bytes_read"], limits.max_total_bytes)

    def test_duplicate_native_session_is_conflicting_not_two_runs(self):
        make_fixture(self.root, leaf="f" * 32, run="e" * 32, with_reservation=False)
        result = self.export()
        self.assertEqual(result["health"], "partial")
        self.assertEqual(result["sessions"], [])
        self.assertEqual(result["coverage"]["failed_admissions"], 2)


if __name__ == "__main__":
    unittest.main()
