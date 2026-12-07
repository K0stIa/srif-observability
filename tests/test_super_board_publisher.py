from hashlib import sha256
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from ops.super_board import publisher_bundle


BUILDER = Path(publisher_bundle.__file__).resolve()
TEMPLATE = os.environ.get("SRIF_CANVAS_PUBLISHER_TEMPLATE")
VIO = "08ec9899-c732-451c-b5e6-0078f3dd8647"
VIO_PROFILE = "686a88fd-d31c-43c8-b6c0-5270d6d607c8"
PROFILE = "a53be2a1-ec87-403f-a8a5-d435505d6e9f"


def build_command(template, output):
    return [sys.executable, "-B", str(BUILDER), "--template", str(template), "--output-dir", str(output)]


def read_archive(path):
    with tarfile.open(path, "r:gz") as archive:
        return {member.name: archive.extractfile(member).read() for member in archive}


class TemplateRejectionTests(unittest.TestCase):
    def test_unpinned_template_is_rejected_before_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = Path(TEMPLATE).read_bytes() + b"changed" if TEMPLATE else b"not the pinned bytes"
            template = root / "template.tar.gz"
            template.write_bytes(data)
            process = subprocess.run(build_command(template, root / "out"), capture_output=True, text=True)
            self.assertEqual(process.returncode, 1)
            self.assertIn("Template SHA-256 mismatch", process.stderr)
            self.assertFalse((root / "out").exists())

    def test_inventory_rejects_path_aliases_links_and_nonregular_entries(self):
        bad_entries = (
            ("../publisher.py", tarfile.REGTYPE),
            ("/publisher.py", tarfile.REGTYPE),
            ("./publisher.py", tarfile.REGTYPE),
            ("nested/publisher.py", tarfile.REGTYPE),
            ("publisher.py", tarfile.SYMTYPE),
            ("publisher.py", tarfile.LNKTYPE),
            ("publisher.py", tarfile.DIRTYPE),
            ("unexpected.py", tarfile.REGTYPE),
            ("config.json", tarfile.REGTYPE),
        )
        for name, kind in bad_entries:
            with self.subTest(name=name, kind=kind):
                output = io.BytesIO()
                with tarfile.open(fileobj=output, mode="w:gz") as archive:
                    archive.addfile(tarfile.TarInfo("config.json"))
                    bad = tarfile.TarInfo(name)
                    bad.type = kind
                    bad.linkname = "config.json" if bad.islnk() or bad.issym() else ""
                    archive.addfile(bad)
                with self.assertRaisesRegex(ValueError, "Unexpected template member"):
                    publisher_bundle.read_members(output.getvalue())

    def test_inventory_requires_every_expected_member(self):
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w:gz") as archive:
            archive.addfile(tarfile.TarInfo("publisher.py"))
        with self.assertRaisesRegex(ValueError, "Missing template members"):
            publisher_bundle.read_members(output.getvalue())


@unittest.skipUnless(TEMPLATE, "set SRIF_CANVAS_PUBLISHER_TEMPLATE to the captured tarball")
class CapturedTemplateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        cls.output = cls.root / "out"
        subprocess.run(build_command(TEMPLATE, cls.output), check=True, capture_output=True, text=True)
        cls.original = read_archive(TEMPLATE)
        cls.bundle = cls.output / "publisher.tar.gz"
        cls.files = read_archive(cls.bundle)
        cls.config = cls.root / "config.json"
        cls.config.write_bytes(cls.files["config.json"])
        path = cls.root / "publisher.py"
        path.write_bytes(cls.files["publisher.py"])
        spec = importlib.util.spec_from_file_location("captured_canvas_publisher", path)
        cls.publisher = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.publisher)

    def test_reproducible_bundle_has_a_complete_manifest_and_inactive_template(self):
        another = self.root / "rebuild"
        subprocess.run(build_command(TEMPLATE, another), check=True, capture_output=True, text=True)
        for name in ("publisher.tar.gz", "manifest.json", "inactive-enrollment.json"):
            self.assertEqual((self.output / name).read_bytes(), (another / name).read_bytes())
        manifest = json.loads((self.output / "manifest.json").read_bytes())
        self.assertEqual(manifest["template_sha256"], sha256(Path(TEMPLATE).read_bytes()).hexdigest())
        self.assertEqual(manifest["bundle_sha256"], sha256(self.bundle.read_bytes()).hexdigest())
        self.assertEqual(manifest["target"]["repository"], "K0stIa/srif-observability")
        self.assertEqual(manifest["member_sha256"],
                         {name: sha256(payload).hexdigest() for name, payload in self.files.items()})
        enrollment = json.loads((self.output / "inactive-enrollment.json").read_bytes())
        self.assertEqual(enrollment, {
            "name": "SRIF Observability Project 5 OpenHands publisher",
            "description": "Publish QA-bound OpenHands reviews for K0stIa/srif-observability/main, Project 5.",
            "agent_profile_id": PROFILE,
            "trigger": {"type": "cron", "schedule": "*/5 * * * *", "timezone": "Europe/Kiev"},
            "tarball_path": None,
            "entrypoint": "python3 publisher.py --config config.json",
            "timeout": 900,
            "keep_alive": False,
            "state": "INACTIVE",
        })

    def test_generic_modules_are_original_and_every_generated_module_compiles(self):
        self.assertEqual(self.files.keys(), self.original.keys())
        changed = {name for name, payload in self.files.items() if payload != self.original[name]}
        self.assertEqual(changed, {"config.json", "publisher.py"})
        for name, payload in self.files.items():
            if name.endswith(".py"):
                compile(payload, name, "exec")

        start = b"def unique_keys(pairs):\n"
        original = self.original["publisher.py"].split(start, 1)[1]
        actual = self.files["publisher.py"].split(start, 1)[1]
        self.assertEqual(actual, original.replace(
            b'repository(owner: "K0stIa", name: "srif_vio")',
            b'repository(owner: "K0stIa", name: "srif-observability")',
        ).replace(b"outside Project 2 scope", b"outside Project 5 scope"))

    def test_activation_guards_require_target_config_local_server_and_isolated_profile(self):
        expected = {
            "repository": "k0stia/srif-observability",
            "base_branch": "main",
            "project_number": 5,
            "github_token_secret": "SRIF_OBSERVABILITY_OPENHANDS_GITHUB_TOKEN",
            "review_read_token_secret": "SRIF_OBSERVABILITY_GITHUB_READ",
            "review_profile_read_only": True,
            "structured_publication": True,
            "super_board_review_requests": True,
            "trigger_label": "openhands-review",
        }
        self.assertEqual(json.loads(self.config.read_bytes()), expected)
        self.assertEqual(self.publisher.PUBLISHER, ("c0de-b0tik", 358874608))
        valid_env = {
            "AGENT_SERVER_URL": "https://offline.invalid",
            "AUTOMATION_EVENT_PAYLOAD": '{"automation_id": "fa53cb61-a818-4f57-9ccc-a1e65531c25a"}',
            "AUTOMATION_AGENT_PROFILE_ID": PROFILE,
        }
        with patch.dict(os.environ, valid_env, clear=True):
            self.publisher.read_config(self.config)
            original = self.root / "vio-config.json"
            original.write_bytes(self.original["config.json"])
            with self.assertRaisesRegex(ValueError, "Project 5 production publisher configuration"):
                self.publisher.read_config(original)
        for invalid in ({"AGENT_SERVER_URL": ""}, {"AUTOMATION_EVENT_PAYLOAD": "{}"},
                        {"AUTOMATION_AGENT_PROFILE_ID": VIO_PROFILE}):
            with self.subTest(invalid=invalid), patch.dict(os.environ, valid_env | invalid, clear=True):
                with self.assertRaisesRegex(ValueError, "dedicated local automation"):
                    self.publisher.read_config(self.config)
        for automation in (
            VIO,
            "c4fe4454-499f-4352-817e-652351f9eb15",
            "56b76678-2632-45ea-a3ba-4b04827f6d73",
            "2ec966ed-c478-46fd-b9e0-37826341df12",
            "e5075cde-6a14-4d26-a9ee-24dbd65365f3",
        ):
            with self.subTest(automation=automation), patch.dict(os.environ, valid_env | {
                "AUTOMATION_EVENT_PAYLOAD": json.dumps({"automation_id": automation}),
            }, clear=True):
                with self.assertRaisesRegex(ValueError, "dedicated local automation"):
                    self.publisher.read_config(self.config)

    def test_current_head_and_handoff_required_for_the_only_publication_route(self):
        publisher = self.publisher
        repo = "K0stIa/srif-observability"
        head, base = "a" * 40, "b" * 40
        actor = {"login": "c0de-b0tik", "id": 358874608}
        handoff = {
            "handoff_id": "round-1",
            "openhands_review": "required",
            "scope": {
                "repository": repo.lower(), "project_number": 5, "issue_number": 11, "pr_number": 27,
                "head_sha": head, "base_sha": base, "base_ref": "main", "qa_run_id": "qa-123",
            },
        }
        marker = f"<!-- super-board:review-handoff {json.dumps(handoff)} -->"
        pr = {
            "number": 27, "state": "open", "user": {"login": "author", "id": 1},
            "base": {"ref": "main", "sha": base, "repo": {"full_name": repo}},
            "head": {"ref": "issue-11-topic", "sha": head, "repo": {"full_name": repo}},
            "labels": [{"name": "openhands-review"}],
            "body": f"<!-- sb:review-handoff -->\n{marker}\n<!-- /sb:review-handoff -->",
        }
        comment = {
            "id": 40, "body": marker, "user": actor,
            "created_at": "2025-01-01T12:00:00Z", "updated_at": "2025-01-01T12:00:00Z",
        }
        linked_queries, writes = [], []

        class OfflineGitHub:
            def api(self, method, path, body=None):
                if (method, path) == ("GET", "/user"):
                    return actor
                if (method, path) == ("POST", "/graphql"):
                    linked_queries.append(body["query"])
                    return {"data": {"repository": {"pullRequest": {"closingIssuesReferences": {
                        "nodes": [{"number": 11, "repository": {"nameWithOwner": repo}}],
                        "pageInfo": {"hasNextPage": False},
                    }}}}}
                raise AssertionError((method, path))

            def gh(self, method, path, body=None):
                if method == "POST":
                    writes.append((path, body))
                    return {"id": 99}
                return {
                    "/pulls/27": pr, "/git/ref/heads/main": {"object": {"sha": base}},
                    "/issues/11": {"number": 11, "state": "open"},
                }[path]

            def gh_pages(self, path):
                if path == "/issues/27/comments":
                    return [comment]
                if path == "/pulls/27/reviews":
                    return [{
                        "user": actor, "commit_id": head, "state": "APPROVED",
                        "body": '<!-- super-board:openhands-review {"request_id":"round-1","verdict":"approved"} -->',
                        "submitted_at": "2025-01-01T12:01:00Z",
                    }]
                raise AssertionError(path)

        worker = publisher.project_worker(OfflineGitHub, coordination=None)()
        receipt = worker.active_receipt(pr)
        self.assertEqual(receipt[:2], ("round-1", 40))
        self.assertIn('repository(owner: "K0stIa", name: "srif-observability")', linked_queries[0])
        self.assertTrue(worker.already_reviewed(27, head, receipt))
        self.assertFalse(worker.already_reviewed(27, "c" * 40, receipt))
        worker.candidate = (27, head, receipt)
        review = {
            "commit_id": head, "event": "APPROVE",
            "body": '<!-- super-board:openhands-review {"request_id":"round-1","verdict":"approved"} -->',
        }
        with self.assertRaises(ValueError):
            worker.gh("POST", "/pulls/28/reviews", review)
        with self.assertRaises(ValueError):
            worker.gh("POST", "/pulls/27/reviews", review | {"body": review["body"].replace("round-1", "round-2")})
        with patch.dict(pr["head"], {"sha": "c" * 40}):
            with self.assertRaises(ValueError):
                worker.gh("POST", "/pulls/27/reviews", review)
        with patch.dict(comment, {"updated_at": "2025-01-01T12:01:00Z"}):
            with self.assertRaises(ValueError):
                worker.gh("POST", "/pulls/27/reviews", review)
        with patch.dict(pr, {"user": actor}):
            with self.assertRaises(ValueError):
                worker.gh("POST", "/pulls/27/reviews", review)
        self.assertEqual(writes, [])
        self.assertEqual(worker.gh("POST", "/pulls/27/reviews", review), {"id": 99})
        self.assertEqual(writes, [("/pulls/27/reviews", review)])


if __name__ == "__main__":
    unittest.main()
