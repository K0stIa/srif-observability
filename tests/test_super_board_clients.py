import hashlib
import json
import multiprocessing
import os
from pathlib import Path
from unittest.mock import patch
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from ops.super_board import client_setup, launch, role_broker as broker, role_client as client


NATIVE = Path(os.environ.get("SRIF_SUPER_BOARD_NATIVE",
                          "/home/kos/workspace/catkin_ws_slam/worktrees/srif_vio_project_2/.claude"))
REPO = broker.REPO
BRANCH = "issue-11-define-evidence-manifest-v1"
PR = 32
APPROVAL_ID = 63
HANDOFF_ID = "qa-head-receipt"
REVIEW_ID = 60
MERGE_SHA = "e" * 40
CLAIM = {"node_id": "AE_synthetic", "event": "assigned", "actor": broker.BOARD[0],
         "assignee": broker.BOARD[0]}


def git(path, *args):
    return subprocess.check_output(["/usr/bin/git", *args], cwd=path, text=True,
                                   stderr=subprocess.DEVNULL).strip()


def save(path, value):
    path.write_text(json.dumps(value))


class SyntheticGitHub:
    def __init__(self, root, source, target):
        self.root, self.source, self.target = root, source, target

    def state(self):
        return json.loads((self.root / "fixture.json").read_text())

    def record(self, role, method, path, payload):
        with (self.root / "calls.jsonl").open("a") as stream:
            stream.write(json.dumps([role, method, path, payload]) + "\n")

    def pr(self, state, head=None):
        repo = {"id": broker.REPO_ID, "full_name": client.REPOSITORY}
        head = head or git(self.target, "rev-parse", f"refs/heads/{BRANCH}")
        return {"number": PR, "state": "closed" if state["merged"] else "open", "merged": state["merged"],
                "merge_commit_sha": MERGE_SHA if state["merged"] else None,
                "title": "Evidence manifest", "draft": state["draft"], "body": state["body"],
                "base": {"ref": "main", "sha": self.source["base_sha"], "repo": repo},
                "head": {"ref": BRANCH, "sha": head, "repo": repo},
                "html_url": f"{client.REMOTE}/pull/{PR}"}

    def graphql(self, state, role, args):
        values = dict(arg.split("=", 1) for arg in args if "=" in arg and not arg.startswith("--"))
        query = broker.QUERY_NAMES[values.pop("query")]
        actor, _ = broker.ACTORS[role]
        link = {"id": broker.REPO_NODE, "nameWithOwner": client.REPOSITORY}
        field = {"id": "field-status", "options": [{"name": c, "id": c.lower()}
                                                  for c in ["Backlog", "Ready", "Building", "QA", "Review",
                                                            "Blocked", "Done"]]}
        if query == "project":
            data = {"viewer": {"databaseId": actor},
                    "user": {"projectV2": {"id": broker.PROJECT, "viewerCanUpdate": role != "qa",
                                           "public": False, "closed": False,
                                           "repositories": {"nodes": [link], "pageInfo": {"hasNextPage": False}}}},
                    "node": {"id": broker.ITEM, "isArchived": False, "project": {"id": broker.PROJECT},
                             "content": {"id": broker.ISSUE_NODE, "number": 11, "repository": link},
                             "fieldValueByName": {"name": state["column"]}}}
        elif query == "fields":
            data = {"repositoryOwner": {"projectV2": {"id": broker.PROJECT, "field": field}}}
        elif query == "card":
            data = {"repository": {"issueOrPullRequest": {"projectItems": {"nodes": [
                {"id": broker.ITEM, "project": {"number": 5, "owner": {"login": broker.OWNER}},
                 "fieldValueByName": {"name": state["column"]}}]}}}}
        elif query == "move":
            self.record(role, "GRAPHQL", "move", values)
            state["column"] = next(o["name"] for o in field["options"] if o["id"] == values["o"])
            save(self.root / "fixture.json", state)
            data = {"updateProjectV2ItemFieldValue": {"projectV2Item": {"id": broker.ITEM}}}
        elif query == "linked":
            rows = [{"number": PR, "state": "OPEN", "baseRefName": "main",
                     "repository": {"nameWithOwner": client.REPOSITORY}}]
            data = {"repository": {"issue": {"closedByPullRequestsReferences": {
                "nodes": rows, "pageInfo": {"hasNextPage": False}}}}}
        elif query in {"context", "approval"}:
            pr = self.pr(state)
            issue = {"number": 11, "repository": {"nameWithOwner": client.REPOSITORY}}
            entry = {"headRefOid": pr["head"]["sha"], "state": "OPEN",
                     "closingIssuesReferences": {"nodes": [issue], "pageInfo": {"hasNextPage": False}}}
            if query == "context":
                entry.update(body=pr["body"], headRefName=BRANCH,
                             headRepository={"nameWithOwner": client.REPOSITORY}, baseRefName="main",
                             baseRef={"target": {"oid": self.source["base_sha"]}})
            data = {"repository": {"pullRequest": entry}}
        elif query == "quota":
            data = {"rateLimit": {"limit": 5000, "remaining": 4990, "used": 10,
                                  "resetAt": "2030-01-01T00:00:00Z"}}
        elif query == "timeline":
            user = {"__typename": "User", "databaseId": broker.BOARD[0]}
            nodes = [{"__typename": "AssignedEvent", "id": state.get("claim_id", CLAIM["node_id"]),
                      "actor": user, "assignee": user}]
            data = {"repository": {"nameWithOwner": client.REPOSITORY, "issue": {"number": 11,
                "timelineItems": {"nodes": nodes, "pageInfo": {"hasPreviousPage": False, "startCursor": None}}}}}
        elif query == "assignment":
            self.record(role, "GRAPHQL READ", query, values)
            data = {"node": {"id": CLAIM["node_id"], "__typename": "AssignedEvent"}}
        else:
            raise ValueError("unhandled synthetic query")
        result = {"data": data}
        return [result] if "--slurp" in args else result

    def git_target(self, role, directory):
        return str(self.target), []

    def run(self, role, args, data=None, *, return_status=False):
        state = self.state()
        if state.get("fail"):
            raise ValueError("synthetic provider private context failure")
        if "graphql" in args:
            value = self.graphql(state, role, args)
        elif args[:2] == ["pr", "ready"]:
            state["draft"] = False
            save(self.root / "fixture.json", state)
            self.record(role, "CLI", "pr ready", args)
            return ""
        elif args[:2] == ["pr", "view"]:
            value = state.get("metadata") or {"headRefName": BRANCH, "headRefOid": self.pr(state)["head"]["sha"]}
        elif args[:2] == ["pr", "diff"]:
            return state["diff"]
        elif args[:2] == ["pr", "checks"] and return_status:
            code, output_size, text = state["check_result"]
            status, output = broker.bounded_run(
                [sys.executable, "-c", "import sys; print(sys.argv[2] * int(sys.argv[3]), end=''); "
                 "sys.exit(int(sys.argv[1]))", str(code), text, str(output_size)],
                self.root, broker.SYSTEM_ENV, return_status=True)
            return status, output.decode()
        elif args[0] == "api":
            if "--method" in args:
                method = args[args.index("--method") + 1]
                path = args[args.index("--method") + 2]
            else:
                path, method, _, _, _ = broker.parse_api(args[1:])
            payload = json.loads(data) if data else None
            value = self.api(state, role, method or "GET", path, payload, "--slurp" in args)
        else:
            raise ValueError("unhandled synthetic command")
        return json.dumps(value) + "\n"

    def api(self, state, role, method, path, payload, slurp):
        if path[:len(REPO)].casefold() == REPO.casefold():
            path = REPO + path[len(REPO):]
        actor, login = broker.ACTORS[role]
        if method != "GET":
            self.record(role, method, path, payload)
        if path == "user":
            return {"id": actor, "login": login, "type": "User", "synthetic_private_field": "must not cross"}
        if path == "rate_limit":
            return {"resources": {"core": {"remaining": 4900}}}
        if path == REPO:
            return {"id": broker.REPO_ID, "node_id": broker.REPO_NODE, "full_name": client.REPOSITORY,
                    "default_branch": "main", "permissions": {"push": state.get("push", True), "pull": True}}
        if path == f"{REPO}/branches/main":
            return {"name": "main", "commit": {"sha": self.source["base_sha"],
                                               "commit": {"tree": {"sha": self.source["tree_sha"]}}}}
        if path == f"{REPO}/issues/11":
            return {"number": 11, "node_id": broker.ISSUE_NODE,
                    "body": f"Linear issue UUID: {broker.LINEAR}", "state": "open", "labels": [],
                    "assignees": [{"id": broker.BOARD[0]}]}
        if path == f"{REPO}/issues/events/123":
            return {"id": 123, "node_id": "MD_legacy", "event": "assigned",
                    "issue": {"number": 11, "node_id": broker.ISSUE_NODE,
                              "repository_url": f"https://api.github.com/{REPO}"},
                    "actor": {"id": broker.BOARD[0]}, "assignee": {"id": broker.BOARD[0]}}
        if path == f"{REPO}/issues/{PR}":
            return {"number": PR, "labels": [{"name": "openhands-review"}]}
        if path.startswith(REPO + "/pulls?"):
            return [self.pr(state)] if state["pr"] and not state["merged"] else []
        if path == f"{REPO}/pulls" and method == "POST":
            state.update(pr=True, body=payload["body"], draft=payload["draft"])
            save(self.root / "fixture.json", state)
            return self.pr(state)
        if path == f"{REPO}/pulls/{PR}":
            if method == "PATCH":
                state["body"] = payload["body"]
                save(self.root / "fixture.json", state)
            return self.pr(state)
        if path == f"{REPO}/pulls/{PR}/merge":
            state["merged"] = True
            save(self.root / "fixture.json", state)
            return {"merged": True, "sha": MERGE_SHA}
        if path in {f"{REPO}/issues/11/comments", f"{REPO}/issues/{PR}/comments"} and method == "POST":
            comment = {"id": 100 + len(state["comments"]), "body": payload["body"], "user": {"id": actor},
                       "issue_url": f"https://api.github.com/{path.removesuffix('/comments')}",
                       "created_at": "2026-12-07T17:00:00Z", "updated_at": "2026-12-07T17:00:00Z"}
            state["comments"].append(comment)
            save(self.root / "fixture.json", state)
            return comment
        if path.startswith(f"{REPO}/issues/comments/"):
            comment, = [row for row in state["comments"] if str(row["id"]) == path.split("/")[-1]]
            if method == "PATCH":
                comment["body"] = payload["body"]
                save(self.root / "fixture.json", state)
            return comment
        if path in {f"{REPO}/issues/{PR}/comments?per_page=100", f"{REPO}/issues/11/comments?per_page=100"}:
            comments = state["comments"] if f"issues/{PR}/" in path else state.get("issue_comments", [])
            return [comments] if slurp else comments
        if path.endswith("/reviews?per_page=100"):
            return [state.get("reviews", [])]
        if path.startswith(f"{REPO}/collaborators/") and path.endswith("/permission"):
            return {"permission": "admin"}
        if path in {f"{REPO}/pulls/{PR}/reviews", f"{REPO}/issues/{PR}/labels"}:
            return {"synthetic": True}
        raise ValueError("unhandled synthetic endpoint")


class SyntheticVerifier:
    def __init__(self, fixture):
        self.fixture = fixture

    def evidence(self, role):
        state = self.fixture.state()
        pr = self.fixture.pr(state)
        head = pr["head"]["sha"]
        payload = {"status": "eligible", "lane": "standard", "openhands_review": "required",
                   "repository": client.REPOSITORY.lower(), "issue_number": 11, "pr_number": PR,
                   "base_sha": self.fixture.source["base_sha"], "head_sha": head,
                   "handoff_id": HANDOFF_ID, "review_id": state.get("review_id", REVIEW_ID)}
        approval = {"approved": state.get("human", False),
                    "request": {"repo": client.REPOSITORY.lower(), "head": head, "pr": PR},
                    "approvalId": APPROVAL_ID}
        self.fixture.record(role, "VERIFY", "native evidence", None)
        return payload, approval

    def verify_tree(self, source, head, branch):
        self.fixture.record("reviewer", "VERIFY", "isolated tree proof", [source, head, branch])
        if self.fixture.state().get("proof_fails"):
            raise ValueError("verification failed")


class RoleClientsTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="sb-", dir="/tmp")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.sockets, self.clients, self.remote, self.repo = (
            self.root / name for name in ("sockets", "clients", "remote", "local")
        )
        self.attempts = self.root / "issue-11"
        self.sockets.mkdir(mode=0o700)
        self.pins = client_setup.generate(self.clients, self.sockets)
        git(self.root, "init", "--bare", "--initial-branch=main", str(self.remote))
        git(self.root, "init", "--initial-branch=main", str(self.repo))
        git(self.repo, "config", "user.name", "Synthetic")
        git(self.repo, "config", "user.email", "synthetic@example.invalid")
        (self.repo / "base.txt").write_text("base\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "synthetic base")
        self.source = {"base_sha": git(self.repo, "rev-parse", "HEAD"),
                       "tree_sha": git(self.repo, "rev-parse", "HEAD^{tree}")}
        git(self.repo, "push", str(self.remote), "main")
        git(self.repo, "remote", "add", "origin", client.REMOTE)
        git(self.repo, "switch", "-c", BRANCH)
        self.commit("synthetic candidate")
        self.state = {"pr": False, "draft": True, "merged": False, "body": "Closes #11", "comments": [],
                      "column": "Building"}
        self.update()
        cfg = {"source": self.source, "branch": BRANCH, "writes_enabled": True, "attempts_dir": str(self.attempts),
               "profile_sha256": "a" * 64, "runtime_sha256": "b" * 64}
        self.config = cfg
        self.backend = SyntheticGitHub(self.root, self.source, self.remote)
        self.start()

    def start(self):
        service = broker.Broker(self.config, self.root, self.backend, verifier=SyntheticVerifier(self.backend))
        process = multiprocessing.get_context("fork").Process(target=broker.serve, args=(service, self.sockets))
        process.start()

        def stop():
            if process.is_alive():
                process.terminate()
            process.join(5)

        self.stop = stop
        self.process = process
        self.addCleanup(stop)
        until = time.monotonic() + 4
        while True:
            self.assertTrue(process.is_alive())
            self.assertLess(time.monotonic(), until)
            with socket.socket(socket.AF_UNIX) as probe:
                try:
                    probe.connect(str(self.sockets / "openhands.sock"))
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    time.sleep(0.01)

    def commit(self, text):
        (self.repo / "candidate.txt").write_text(text + "\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", text)
        return git(self.repo, "rev-parse", "HEAD")

    def prime(self, lane="build", state="Building"):
        if lane != "build":
            git(self.repo, "push", str(self.remote), BRANCH)
            self.update(pr=True, column=state)
        folder = self.attempts / "run-synthetic"
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        scope = {"repository": client.REPOSITORY, "repository_id": broker.REPO_ID,
                 "issue_node": broker.ISSUE_NODE, "item_node": broker.ITEM, "project_node": broker.PROJECT,
                 "base_ref": "main", "linear_uuid": broker.LINEAR, "profile_sha256": "a" * 64,
                 "runtime_sha256": "b" * 64}
        card = {"number": 11, "lane": lane, "base_sha": self.source["base_sha"], "head_sha": self.head(),
                "pr_number": PR, "qa_run_id": folder.name, "handoff_id": HANDOFF_ID, "review_id": REVIEW_ID,
                "review_lane": "standard"}
        path = folder / "attempt.json"
        save(path, {"id": folder.name, "phase": "launching", "started": True, "assignment": CLAIM,
                    "scope": scope, "source": self.source, "card": card})
        return path

    def head(self):
        return git(self.repo, "rev-parse", "HEAD")

    def update(self, **fields):
        path = self.root / "fixture.json"
        if path.exists():
            self.state = json.loads(path.read_text())
        self.state.update(fields)
        save(path, self.state)

    def run_client(self, role, kind, *args, data=None, okay=True, env=None):
        out = subprocess.run([str(self.clients / role / kind), *args], text=True, cwd=self.repo, input=data,
                             capture_output=True, timeout=15, check=False, env=env)
        self.assertEqual(out.returncode, 0 if okay else 75, out.stderr)
        return out

    def gh(self, role, *args, **kwargs):
        return self.run_client(role, "gh", *args, **kwargs)

    def observed(self):
        log = self.root / "calls.jsonl"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def raw(self, role, request):
        return client.rpc(str(self.sockets / f"{role}.sock"), request)

    def fields(self, role, name, *terms, flags=(), okay=True):
        return self.gh(role, "api", "graphql", *flags, "-f", "query=" + broker.QUERIES[name],
                       *(arg for term in terms for arg in ("-f", term)), okay=okay)

    def test_generated_pairs_and_actual_socket_actor(self):
        for role, (identifier, login) in broker.ACTORS.items():
            with self.subTest(role=role):
                directory = self.clients / role
                self.assertEqual({path.name for path in directory.iterdir()}, {"gh", "git"})
                for file in directory.iterdir():
                    self.assertEqual(hashlib.sha256(file.read_bytes()).hexdigest(), self.pins[role][file.name])
                out = self.gh(role, "api", "user", env={**os.environ, "GH_HOST": "unrelated.invalid",
                                                       "GH_TOKEN": "synthetic-ignored"})
                self.assertEqual(json.loads(out.stdout), {"id": identifier, "login": login, "type": "User"})
        denied = self.raw("qa", {"role": "board", "op": "gh", "argv": ["api", "user"]})
        self.assertEqual(denied["exit"], 75)

    def installed_runtime(self):
        sys.path.insert(0, str(broker.HERE))
        try:
            import install
        finally:
            sys.path.remove(str(broker.HERE))
        releases = self.root / "releases"
        releases.mkdir()
        runtime, digest = install.install(NATIVE, releases)
        runtime.chmod(0o700)
        return runtime, digest

    @unittest.skipUnless((NATIVE / "bin/super-board-card.sh").is_file(), "pinned native toolkit is absent")
    def test_native_card_and_pr_body_commands(self):
        runtime, _ = self.installed_runtime()
        profile = self.root / "profile.json"
        save(profile, {"project": {"owner": broker.OWNER, "number": 5},
                       "repo": {"remote": client.REMOTE, "path": str(self.repo)}})
        env = {**os.environ, "PATH": f"{self.clients / 'builder'}:/usr/bin:/bin",
               "SB_CARD_CACHE_DIR": str(self.root / "cache"), "SB_GITHUB_HALT_FILE": str(self.root / "halt")}
        card = ["bash", str(runtime / "bin/super-board-card.sh"), "--config", str(profile)]
        self.assertEqual(subprocess.check_output([*card, "status", "11"], text=True,
                                                 env=env, cwd=self.repo).strip(), "Building")
        self.prime(state="Building")
        git(self.repo, "push", str(self.remote), BRANCH)
        body_script = runtime / "bin/super-board-pr-body.sh"
        skeleton = subprocess.check_output(["bash", str(body_script), "--skeleton"], text=True)
        self.update(pr=True, body="Closes #11\n\n" + skeleton)
        body = self.root / "replacement"
        body.write_text("Synthetic native body update\n")
        command = ["bash", str(runtime / "bin/super-board-pr-body.sh"), "--repo", client.REPOSITORY,
                   "--pr", str(PR), "--block", "status", "--expect-head", self.head(), "--body-file", str(body)]
        out = subprocess.run(command, env=env, cwd=self.repo, capture_output=True, text=True, check=False)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("Synthetic native body update", self.backend.state()["body"])

    def test_build_push_pr_creation_and_body_files(self):
        self.prime()
        self.run_client("builder", "git", "push", "-u", "origin", "HEAD")
        self.assertEqual(git(self.remote, "rev-parse", BRANCH), self.head())
        self.assertEqual(git(self.remote, "rev-parse", "main"), self.source["base_sha"])
        self.assertEqual(git(self.repo, "rev-parse", "@{upstream}"), self.head())
        body = self.root / "pr.txt"
        body.write_text("Closes #11\nSynthetic draft")
        out = self.gh("builder", "pr", "create", "--draft", "--base", "main", "--head", BRANCH,
                      "--title", "evidence test", "-F", str(body))
        self.assertEqual(out.stdout.strip(), f"{client.REMOTE}/pull/{PR}")
        self.gh("builder", "pr", "view", str(PR), "--json", "headRefName,headRefOid",
                "-q", '.headRefName + " " + .headRefOid')
        self.gh("builder", "pr", "comment", str(PR), "--body-file", "-", data="Builder evidence")
        self.assertEqual(self.observed()[-1][3], {"body": "Builder evidence"})
        self.gh("builder", "api", "-X", "PATCH", f"repos/{{owner}}/{{repo}}/pulls/{PR}", "--input", "-",
                data=json.dumps({"body": "Closes #11\nUpdated from stdin"}))
        self.assertIn("Updated from stdin", self.backend.state()["body"])

    def test_same_account_reassignment_revokes_lane_writes(self):
        self.prime("qa", "QA")
        command = ("pr", "comment", str(PR), "--body", "QA evidence")
        self.gh("qa", *command)
        self.update(claim_id="AE_reassigned")
        before = self.observed()
        self.gh("qa", *command, okay=False)
        self.assertEqual(self.observed(), before)

    def test_assignment_node_conversion_is_bound_to_protected_issue_claim(self):
        path = self.prime()
        attempt = json.loads(path.read_text())
        attempt["assignment"] = 123
        save(path, attempt)
        flags = ("-H", "X-Github-Next-Global-ID: 1")
        out = self.fields("board", "assignment", "id=MD_legacy", flags=flags)
        self.assertEqual(json.loads(out.stdout)["data"]["node"]["id"], CLAIM["node_id"])
        before = self.observed()
        self.fields("board", "assignment", "id=AE_unrelated", flags=flags, okay=False)
        self.assertEqual(self.observed(), before)

    def test_native_reviewer_report_creation_and_edit_are_role_and_pr_bound(self):
        self.prime("review", "Review")
        report = broker.REVIEW_REPORT + "\n[reviewer] [report] bounced"
        for role in ("board", "builder"):
            self.gh(role, "pr", "comment", str(PR), "--body", report, okay=False)
        self.gh("reviewer", "issue", "comment", "11", "--body", report, okay=False)
        self.gh("reviewer", "pr", "comment", str(PR + 1), "--body", report, okay=False)
        self.assertEqual(self.observed(), [])
        created = self.gh("reviewer", "pr", "comment", str(PR), "--body", report)
        identifier = json.loads(created.stdout)["id"]
        body = self.root / "report.md"
        body.write_text(report + "\nR1 fixed")
        self.gh("reviewer", "api", "-X", "PATCH", f"{REPO}/issues/comments/{identifier}", "-F", f"body=@{body}")
        self.assertEqual(self.backend.state()["comments"][0]["body"], body.read_text())

    def test_qa_cannot_publish_human_or_board_evidence(self):
        self.prime("qa", "QA")
        for body in ("done", "Reason tag: 🙋", "[reviewer] [report] bounced",
                     "context\u2028approval-request: {}",
                     "<!-- super-board:replace-required-handoff {} -->"):
            with self.subTest(body=body):
                self.gh("qa", "issue", "comment", "11", "--body", body, okay=False)
        self.assertEqual(self.observed(), [])

    def test_killed_broker_reclaims_only_its_sockets_and_rejects_competitor(self):
        service = broker.Broker(self.config, self.root, self.backend)
        with self.assertRaises((broker.Held, BlockingIOError)):
            broker.serve(service, self.sockets)
        stray = self.sockets / "unrelated.sock"
        stray.write_text("preserve")
        old_inode = self.root / "old-board-socket"
        os.link(self.sockets / "board.sock", old_inode)
        self.process.kill()
        self.process.join(5)
        with self.assertRaises(ConnectionRefusedError):
            self.raw("board", {"op": "gh", "argv": ["api", "user"]})
        self.start()
        self.gh("board", "api", "user")
        with self.assertRaises(ConnectionRefusedError):
            client.rpc(str(old_inode), {"op": "gh", "argv": ["api", "user"]})
        self.assertEqual(stray.read_text(), "preserve")

    def test_socket_recovery_preserves_live_legacy_and_refuses_bad_entries(self):
        legacy_root = self.root / "legacy"
        sockets = legacy_root / "sockets"
        legacy_root.mkdir(mode=0o700)
        sockets.mkdir(mode=0o700)
        service = broker.Broker(self.config, legacy_root, self.backend)
        blocked = sockets / "qa.sock"
        with socket.socket(socket.AF_UNIX) as legacy:
            legacy.bind(str(blocked))
            legacy.listen()
            with self.assertRaises((broker.Held, OSError)):
                broker.serve(service, sockets)
            self.assertTrue(blocked.is_socket())
            with socket.socket(socket.AF_UNIX) as probe:
                probe.connect(str(blocked))
        blocked.unlink()
        sentinel = self.root / "sentinel"
        sentinel.write_text("preserve")
        for symlink in (False, True):
            if symlink:
                blocked.symlink_to(sentinel)
            else:
                blocked.write_text("preserve")
            with self.assertRaises((broker.Held, OSError)):
                broker.serve(service, sockets)
            self.assertTrue(os.path.lexists(blocked))
            blocked.unlink()
        self.assertEqual(sentinel.read_text(), "preserve")

    def test_checks_preserve_provider_verdicts_and_bound_output(self):
        self.prime("qa", "QA")
        for status, text in ((1, "test\tfail\t1s\thttps://example.invalid/check\n"),
                             (8, "test\tpending\t0s\thttps://example.invalid/check\n")):
            with self.subTest(status=status):
                self.update(check_result=[status, 1, text])
                out = subprocess.run([str(self.clients / "qa/gh"), "pr", "checks", str(PR)],
                                     capture_output=True, text=True, check=False)
                self.assertEqual((out.returncode, out.stdout), (status, text))
        self.update(check_result=[0, 1, '[{"bucket":"pending"}]\n'])
        out = self.gh("qa", "pr", "checks", str(PR), "--json", "bucket", "--jq", ".[0].bucket")
        self.assertEqual(out.stdout.strip(), "pending")
        self.update(check_result=[1, 0, ""])
        self.gh("qa", "pr", "checks", str(PR), okay=False)
        self.update(check_result=[1, broker.MAX_OUTPUT, "test\tfail\n"])
        self.gh("qa", "pr", "checks", str(PR), okay=False)
        self.gh("qa", "pr", "checks", str(PR), "--watch", okay=False)

    def pack(self):
        return subprocess.check_output(["/usr/bin/git", "pack-objects", "--stdout", "--revs"], cwd=self.repo,
                                       input=(self.head() + "\n").encode())

    def test_qa_push_recovers_lost_ack_and_witness_gap_without_second_push(self):
        service = broker.Broker(self.config, self.root, self.backend)
        self.prime("qa", "QA")
        witness = self.root / "run-synthetic.push.json"
        pending = self.root / "uncertain-write.json"
        actual_git, actual_save = broker.git, broker.atomic_json
        pushes = []
        for failure in ("ack", "witness", "clear"):
            with self.subTest(failure=failure):
                before = self.head()
                head = self.commit("synthetic QA push with " + failure + " failure")
                pack = self.pack()

                def push_then_lose_ack(cwd, *args, **kwargs):
                    output = actual_git(cwd, *args, **kwargs)
                    if "push" in args:
                        pushes.append(args)
                        self.assertTrue(pending.exists())
                        if failure == "ack":
                            raise broker.Held("synthetic lost Git acknowledgement")
                    return output

                def write_with_gap(path, value):
                    if path == witness and failure == "witness":
                        raise OSError("synthetic witness gap")
                    return actual_save(path, value)

                with (patch.object(broker, "git", side_effect=push_then_lose_ack),
                      patch.object(broker, "atomic_json", side_effect=write_with_gap),
                      patch.object(broker, "clear_intent",
                                   side_effect=OSError("synthetic crash after witness") if failure == "clear" else None,
                                   wraps=broker.clear_intent),
                      self.assertRaises((broker.Held, OSError))):
                    service.push("qa", BRANCH, head, pack)
                self.assertEqual(git(self.remote, "rev-parse", BRANCH), head)
                intent = json.loads(pending.read_text())
                self.assertEqual((intent["attempt"], intent["pr"], intent["branch"], intent["old"], intent["head"]),
                                 ("run-synthetic", PR, BRANCH, before, head))
                other = self.raw("qa", {"op": "gh", "argv": ["pr", "comment", str(PR), "--body", "unrelated"]})
                self.assertEqual(other["exit"], 75)
                with patch.object(broker, "git", side_effect=push_then_lose_ack):
                    restarted = broker.Broker(self.config, self.root, self.backend)
                    self.assertEqual(restarted.push("qa", BRANCH, head, pack)["exit"], 0)
                    self.assertEqual(restarted.push("qa", BRANCH, head, pack)["exit"], 0)
                self.assertEqual(json.loads(witness.read_text()), intent)
                self.assertFalse(pending.exists())
        self.assertEqual(len(pushes), 3)

    def test_unapplied_candidate_push_succeeds_on_first_identical_retry(self):
        self.prime("qa", "QA")
        old = self.head()
        head = self.commit("synthetic proposed QA head")
        ref = f"refs/heads/{BRANCH}"
        pending = self.root / "uncertain-write.json"
        witness = self.root / "run-synthetic.push.json"
        sends = self.root / "push-sends.log"
        actual_git = broker.git
        command = ("qa", "git", "push", "origin", "HEAD")

        def fail_first_send(cwd, *args, **kwargs):
            if "push" not in args:
                return actual_git(cwd, *args, **kwargs)
            if not sends.exists():
                sends.write_text("refused\n")
                raise broker.Held("synthetic provider disconnect before applying")
            output = actual_git(cwd, *args, **kwargs)
            with sends.open("a") as stream:
                lease = next(arg for arg in args if arg.startswith("--force-with-lease="))
                destination = args[-1]
                print(lease, destination, file=stream)
            return output

        self.stop()
        with patch.object(broker, "git", side_effect=fail_first_send):
            self.start()
            out = self.run_client(*command, okay=False)
            self.assertIn("synthetic provider disconnect before applying", out.stderr)
            self.assertEqual(git(self.remote, "rev-parse", ref), old)
            self.assertFalse(witness.exists())
            intent = json.loads(pending.read_text())
            self.stop()
            self.start()
            self.run_client(*command)

        self.assertEqual(git(self.remote, "rev-parse", ref), head)
        self.assertEqual(sends.read_text().splitlines(), ["refused", f"--force-with-lease={ref}:{old} {head}:{ref}"])
        expected = {"operation": "candidate-push", "role": "qa", "branch": BRANCH, "pr": PR,
                    "attempt": "run-synthetic", "assignment": CLAIM, "base": self.source["base_sha"],
                    "runtime": self.config["runtime_sha256"], "profile": self.config["profile_sha256"],
                    "old": old, "head": head}
        saved = json.loads(witness.read_text())
        self.assertEqual({key: saved[key] for key in expected}, expected)
        self.assertEqual(saved, intent)
        self.assertFalse(pending.exists())

    def test_pending_candidate_push_holds_when_ref_moves_during_validation(self):
        self.prime()
        git(self.repo, "push", str(self.remote), BRANCH)
        ref = f"refs/heads/{BRANCH}"
        conflict = self.commit("synthetic intermediate builder head")
        head = self.commit("synthetic proposed builder head")
        pack = self.pack()
        pending = self.root / "uncertain-write.json"
        service = broker.Broker(self.config, self.root, self.backend)
        actual_git = broker.git

        def refuse_push(cwd, *args, **kwargs):
            if "push" in args:
                raise broker.Held("synthetic provider disconnect before applying")
            return actual_git(cwd, *args, **kwargs)

        with (patch.object(broker, "git", side_effect=refuse_push),
              self.assertRaisesRegex(broker.Held, "synthetic provider disconnect")):
            service.push("builder", BRANCH, head, pack)
        intent = pending.read_bytes()
        sends = []

        def move_during_validation(cwd, *args, **kwargs):
            if "push" in args:
                sends.append(args)
            output = actual_git(cwd, *args, **kwargs)
            if "index-pack" in args:
                git(self.repo, "push", str(self.remote), f"{conflict}:{ref}")
            return output

        with patch.object(broker, "git", side_effect=move_during_validation):
            for _ in range(2):
                with self.assertRaises(broker.Held):
                    service.push("builder", BRANCH, head, pack)
                self.assertEqual(git(self.remote, "rev-parse", ref), conflict)
                self.assertEqual(pending.read_bytes(), intent)
        self.assertEqual(sends, [])

    @unittest.skipUnless((NATIVE / "bin/super-board-card.sh").is_file(), "pinned native toolkit is absent")
    def test_verified_release_rejects_broker_branch_drift(self):
        runtime, digest = self.installed_runtime()
        config = json.loads((runtime / "broker/clients/broker.example.json").read_text())
        profile = broker.HERE / "profile.json"
        config.update(runtime=str(runtime), runtime_sha256=digest, profile=str(profile),
                      profile_sha256=hashlib.sha256(profile.read_bytes()).hexdigest())
        broker.verify_release(config)
        config["branch"] = "issue-11-evidence-manifest"
        with self.assertRaisesRegex(broker.Held, "branch"):
            broker.verify_release(config)
        directory = self.root / ".config/super-board/srif-observability"
        directory.mkdir(parents=True)
        release = self.root / ".local/share/srif-observability-pipeline" / ("release-" + digest)
        release.parent.mkdir(parents=True)
        runtime.rename(release)
        config["runtime"] = str(release)
        save(directory / "broker.json", config)
        save(directory / "binding.json", {key: config[key] for key in ("runtime", "runtime_sha256", "profile_sha256")})
        with (patch.object(Path, "home", return_value=self.root), patch.object(sys, "argv", ["launch", "broker"]),
              patch.object(launch.runpy, "run_path") as start, self.assertRaisesRegex(ValueError, "branch")):
            launch.main()
        start.assert_not_called()

    def test_git_rejects_base_force_other_role_and_non_fast_forward(self):
        self.prime()
        self.run_client("builder", "git", "push", "origin", "HEAD:main", okay=False)
        self.run_client("builder", "git", "push", "--force", "origin", "HEAD", okay=False)
        self.run_client("reviewer", "git", "push", "origin", "HEAD", okay=False)
        self.run_client("builder", "git", "push", "https://github.com/unrelated/repo", "HEAD", okay=False)
        out = self.raw("builder", {"op": "push", "branch": "main", "head": self.head(), "size": 14})
        self.assertEqual(out["exit"], 75)
        first = self.head()
        self.run_client("builder", "git", "push", "origin", "HEAD")
        git(self.repo, "reset", "--hard", "main")
        self.commit("divergent candidate")
        self.run_client("builder", "git", "push", "origin", "HEAD", okay=False)
        self.assertEqual(git(self.remote, "rev-parse", BRANCH), first)
        self.assertEqual(git(self.remote, "rev-parse", "main"), self.source["base_sha"])

    def test_native_project_move_is_role_and_item_bound(self):
        self.prime()
        self.fields("builder", "move", f"p={broker.PROJECT}", f"i={broker.ITEM}",
                    "f=wrong-field", "o=qa", okay=False)
        self.fields("builder", "move", f"p={broker.PROJECT}", "i=wrong-item",
                    "f=field-status", "o=qa", okay=False)
        self.fields("builder", "move", f"p={broker.PROJECT}", f"i={broker.ITEM}",
                    "f=field-status", "o=done", okay=False)
        self.fields("builder", "move", f"p={broker.PROJECT}", f"i={broker.ITEM}",
                    "f=field-status", "o=qa")
        self.assertEqual(self.backend.state()["column"], "QA")
        self.assertEqual([row[:3] for row in self.observed()], [["builder", "GRAPHQL", "move"]])

    def test_scope_and_malformed_cli_denials(self):
        self.prime("qa", "QA")
        candidates = [
            ("auth", "token"), ("auth", "status", "--show-token"), ("config", "get", "oauth_token"),
            ("api", "https://evil.invalid/"), ("api", f"{REPO}/../private"),
            ("api", f"{REPO}/issues/%31%31"), ("api", "repos/unrelated/repo/issues/11"),
            ("api", f"{REPO}/issues/12"), ("api", f"{REPO}/pulls/200"),
            ("api", "user", "-H", "Authorization: test"), ("api", "user", "--include"),
            ("api", "user", "--template", '{{ env "GH_TOKEN" }}'), ("api", "user", "--hostname", "elsewhere"),
            ("api", "graphql", "-f", "query=mutation { something }"),
            ("api", "graphql", "-F", "query=@/etc/passwd"),
            ("api", "graphql", "-f", "query=" + broker.QUERIES["quota"], "-f", "operationName=other"),
            ("issue", "edit", "11", "--add-assignee", broker.OWNER),
            ("pr", "edit", str(PR), "--base", "other"), ("pr", "review", str(PR), "--approve"),
            ("api", "-X", "PUT", f"{REPO}/pulls/{PR}/merge"),
        ]
        for args in candidates:
            with self.subTest(args=args):
                self.gh("qa", *args, okay=False)
        self.fields("qa", "project", f"owner={broker.OWNER}", "number=5", "item=wrong", okay=False)
        self.fields("qa", "move", f"p={broker.PROJECT}", f"i={broker.ITEM}",
                    "f=field-status", "o=review", okay=False)
        self.assertEqual(self.observed(), [])

    def test_qa_push_receipt_and_independent_openhands_review(self):
        self.prime("qa", "QA")
        updated = self.commit("QA evidence commit")
        self.run_client("qa", "git", "push")
        self.assertEqual(git(self.remote, "rev-parse", BRANCH), updated)
        scope = {"repository": client.REPOSITORY.lower(), "project_number": 5, "issue_number": 11,
                 "pr_number": PR, "base_ref": "main", "base_sha": self.source["base_sha"],
                 "head_sha": updated, "qa_run_id": "run-synthetic"}
        receipt = {"scope": scope, "handoff_id": HANDOFF_ID, "openhands_review": "required", "checks": {}}
        marker = broker.QA_MARKER + json.dumps(receipt) + " -->"
        self.gh("qa", "api", "-X", "POST", f"{REPO}/issues/{PR}/comments", "-f", "body=" + marker)
        self.gh("qa", "api", "-X", "PATCH", f"{REPO}/pulls/{PR}", "--input", "-",
                data=json.dumps({"body": "Closes #11\n<!-- sb:review-handoff -->\n"
                                  + marker + "\n<!-- /sb:review-handoff -->"}))
        self.gh("qa", "api", "-X", "POST", f"{REPO}/issues/{PR}/labels", "-f", "labels[]=openhands-review")
        review = {"event": "COMMENT", "commit_id": updated,
                  "body": broker.OH_MARKER + json.dumps({"request_id": HANDOFF_ID, "verdict": "approved"}) + " -->"}
        args = ("api", "-X", "POST", f"{REPO}/pulls/{PR}/reviews", "--input", "-")
        self.gh("qa", *args, data=json.dumps(review), okay=False)
        self.update(column="Review")
        self.gh("openhands", *args, data=json.dumps(review))
        self.assertEqual(self.observed()[-1][:3], ["openhands", "POST", f"{REPO}/pulls/{PR}/reviews"])

    def test_reviewer_requires_fresh_native_evidence_and_proof(self):
        self.prime("review", "Review")
        self.update(draft=False)
        cmd = ("pr", "merge", str(PR), "--squash", "--delete-branch", "--match-head-commit", self.head())
        self.gh("reviewer", "issue", "comment", "11", "--body", " \tDoNe!\n", okay=False)
        self.gh("reviewer", "pr", "comment", str(PR), "--body-file", "-", data="done.", okay=False)
        request = {"repo": client.REPOSITORY.lower(), "pr": PR, "head": self.head(), "scope": "a" * 64}
        self.gh("reviewer", "issue", "comment", "11", "--body",
                "approval-request: " + json.dumps(dict(request, pr=200)), okay=False)
        self.gh("reviewer", "issue", "comment", "11", "--body",
                "approval-request: " + json.dumps(request))
        self.gh("reviewer", *cmd, okay=False)
        self.gh("reviewer", *cmd, "--admin", okay=False)
        self.gh("board", *cmd, okay=False)
        self.update(human=True, review_id=REVIEW_ID + 1)
        self.gh("reviewer", *cmd, okay=False)
        self.update(review_id=REVIEW_ID, proof_fails=True)
        self.gh("reviewer", *cmd, okay=False)
        self.assertFalse(any(call[1] == "PUT" for call in self.observed()))
        self.update(proof_fails=False)
        out = self.gh("reviewer", *cmd)
        self.assertIn(MERGE_SHA, out.stdout)
        observed = self.observed()
        self.assertEqual([entry[2] for entry in observed[-4:]],
                         ["native evidence", "isolated tree proof", "native evidence", f"{REPO}/pulls/{PR}/merge"])
        self.assertEqual(observed[-1][3]["sha"], self.head())
        self.assertEqual(git(self.remote, "for-each-ref", "--format=%(refname)", f"refs/heads/{BRANCH}"), "")

    def test_bad_frames_disabled_writes_and_provider_failure(self):
        self.prime()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.connect(str(self.sockets / "board.sock"))
            data = b'{"op":"gh","op":"push"}'
            connection.sendall(len(data).to_bytes(4, "big") + data)
            connection.shutdown(socket.SHUT_WR)
            reply = client.decode(client.read_frame(connection, client.MAX_REPLY, time.monotonic() + 3))
        self.assertEqual(reply["exit"], 75)
        self.assertNotIn("private context", self.gh("board", "api", "user").stdout)
        self.update(fail=True)
        out = self.gh("board", "api", "user", okay=False)
        self.assertNotIn("private context", out.stderr)
        self.update(fail=False)
        self.stop()
        self.config["writes_enabled"] = False
        self.start()
        self.gh("builder", "issue", "comment", "11", "--body", "blocked while inactive", okay=False)
        self.run_client("builder", "git", "push", "origin", "HEAD", okay=False)
        self.assertEqual(self.observed(), [])

    @unittest.skipUnless((NATIVE / "bin/super-board-card.sh").is_file(), "pinned native toolkit is absent")
    def test_pinned_native_evidence_against_synthetic_github(self):
        self.prime("review", "Review")
        runtime, runtime_pin = self.installed_runtime()
        profile = broker.HERE / "profile.json"
        profile_pin = hashlib.sha256(profile.read_bytes()).hexdigest()
        scope = {"repository": client.REPOSITORY.lower(), "project_number": 5, "issue_number": 11,
                 "pr_number": PR, "base_ref": "main", "base_sha": self.source["base_sha"],
                 "head_sha": self.head(), "qa_run_id": "run-synthetic"}
        payload = {"scope": scope, "handoff_id": HANDOFF_ID, "openhands_review": "required", "checks": {}}
        receipt = broker.QA_MARKER + json.dumps(payload, sort_keys=True, separators=(",", ":")) + " -->"
        body = "Closes #11\n<!-- sb:review-handoff -->\n" + receipt + "\n<!-- /sb:review-handoff -->"
        metadata = {"labels": [], "files": [{"path": "candidate.txt"}], "body": body,
                    "additions": 1, "deletions": 0, "changedFiles": 1}
        diff = git(self.repo, "diff", "main", "HEAD") + "\n"
        meta_path, diff_path = self.root / "meta.json", self.root / "diff.txt"
        save(meta_path, metadata)
        diff_path.write_text(diff)
        plan = json.loads(subprocess.check_output([
            sys.executable, str(runtime / "bin/super-board-merge-policy.py"), "--config", str(profile),
            "--meta", str(meta_path), "--diff", str(diff_path),
        ], text=True))
        approved_fields = {key: plan.get(key, []) for key in ("human", "migrations", "run", "needs_you")}
        scope_pin = hashlib.sha256(json.dumps(approved_fields, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        request = {"repo": scope["repository"], "pr": PR, "head": self.head(), "scope": scope_pin}
        human = {"id": broker.BOARD[0], "login": broker.OWNER, "type": "User"}
        qa_user = {"id": broker.PUBLISHER[0], "login": broker.PUBLISHER[1], "type": "User"}

        def comment(identifier, author, message, seconds):
            timestamp = f"2026-12-07T17:00:{seconds:02d}Z"
            return {"id": identifier, "body": message, "user": author, "created_at": timestamp,
                    "updated_at": timestamp}

        issue_comments = [comment(62, human, "approval-request: " + json.dumps(request), 2)]
        review = {"state": "COMMENTED", "body": broker.OH_MARKER
                  + json.dumps({"request_id": HANDOFF_ID, "verdict": "approved"}) + " -->",
                  "id": REVIEW_ID, "commit_id": self.head(), "user": qa_user,
                  "submitted_at": "2026-12-07T17:00:01Z"}
        self.update(body=body, metadata=metadata, diff=diff, comments=[comment(61, qa_user, receipt, 0)],
                    issue_comments=issue_comments, reviews=[review])
        provider = self.root / "gh"
        provider.write_text("#!/usr/bin/python3 -IB\nimport sys\n"
                            f"sys.path[:0] = {[str(Path(__file__).parent), str(broker.HERE.parents[1])]!r}\n"
                            "from test_super_board_clients import SyntheticGitHub, Path\n"
                            f"backend = SyntheticGitHub(Path({str(self.root)!r}), {self.source!r}, "
                            f"Path({str(self.remote)!r}))\n"
                            "sys.stdout.write(backend.run('reviewer', sys.argv[1:]))\n")
        provider.chmod(0o700)
        config = dict(self.config, runtime=str(runtime), runtime_sha256=runtime_pin,
                      profile=str(profile), profile_sha256=profile_pin,
                      provider_sha256={"reviewer": hashlib.sha256(provider.read_bytes()).hexdigest()})
        self.backend.env = lambda: {**broker.SYSTEM_ENV, "SB_GITHUB_RETRY_DELAY": "0"}
        with patch.dict(broker.PROVIDERS, reviewer=str(provider)):
            verifier = broker.NativeVerifier(config, self.backend)
            evidence, approval = verifier.evidence("reviewer")
            self.assertEqual(evidence["reason"], "owner_approval_pending")
            self.assertFalse(approval["approved"])
            done = comment(APPROVAL_ID, human, "done", 3)
            self.update(issue_comments=[*issue_comments, done])
            evidence, approval = verifier.evidence("reviewer")
            self.assertEqual((evidence["handoff_id"], evidence["review_id"], evidence["lane"]),
                             (HANDOFF_ID, REVIEW_ID, "standard"))
            self.assertEqual(approval["approvalId"], APPROVAL_ID)
            self.update(reviews=[])
            evidence, approval = verifier.evidence("reviewer")
            self.assertEqual(evidence["reason"], "matching_review_missing")
            self.assertFalse(approval["approved"])

    def test_isolated_native_tree_verification(self):
        probe = subprocess.run(["/usr/bin/bwrap", "--unshare-all", "--ro-bind", "/usr", "/usr",
                                "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
                                "--", "/usr/bin/true"], capture_output=True, check=False) \
            if Path("/usr/bin/bwrap").exists() else None
        if probe is None or probe.returncode:
            self.skipTest("bubblewrap namespace unavailable")
        tests = self.repo / "tests"
        tests.mkdir()
        test = tests / "test_namespace.py"
        test.write_text("from pathlib import Path\nimport unittest\n"
                        "class NamespaceTest(unittest.TestCase):\n"
                        " def test_visibility(self):\n"
                        "  self.assertFalse(Path('/home/kos').exists())\n"
                        "  self.assertFalse(Path('/run/user').exists())\n"
                        f"  self.assertFalse(Path({str(self.sockets)!r}).exists())\n")
        self.prime("review", "Review")
        head = self.commit("synthetic sandbox check")
        git(self.repo, "push", str(self.remote), BRANCH)
        broker.NativeVerifier.verify_checkout(self.remote, head, self.source["base_sha"], self.root)
        test.write_text("raise RuntimeError('synthetic failure inside candidate test')\n")
        head = self.commit("synthetic failing sandbox check")
        git(self.repo, "push", str(self.remote), BRANCH)
        with self.assertRaisesRegex(broker.Held, "provider failed"):
            broker.NativeVerifier.verify_checkout(self.remote, head, self.source["base_sha"], self.root)
