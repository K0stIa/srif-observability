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

from ops.super_board import client_setup, role_broker as broker, role_client as client


NATIVE = Path(os.environ.get("SRIF_SUPER_BOARD_NATIVE",
                          "/home/kos/workspace/catkin_ws_slam/worktrees/srif_vio_project_2/.claude"))
REPO = broker.REPO
BRANCH = "issue-11-evidence-manifest"
PR = 32
APPROVAL_ID = 63
HANDOFF_ID = "qa-head-receipt"
REVIEW_ID = 60
MERGE_SHA = "e" * 40


def git(path, *args):
    return subprocess.check_output(["/usr/bin/git", *args], cwd=path, text=True,
                                   stderr=subprocess.DEVNULL).strip()


def save(path, value):
    path.write_text(json.dumps(value))


class SyntheticGitHub:
    """Offline GitHub responses and a local bare Git remote."""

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
        else:
            raise ValueError("unhandled synthetic query")
        result = {"data": data}
        return [result] if "--slurp" in args else result

    def git_target(self, role, directory):
        return str(self.target), []

    def run(self, role, args, data=None):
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
                       "created_at": "2026-12-07T17:00:00Z", "updated_at": "2026-12-07T17:00:00Z"}
            state["comments"].append(comment)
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
            for path in self.sockets.glob("*.sock"):
                path.unlink()

        self.stop = stop
        self.addCleanup(stop)
        until = time.monotonic() + 4
        while not (self.sockets / "openhands.sock").is_socket():
            self.assertTrue(process.is_alive())
            self.assertLess(time.monotonic(), until)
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
        save(folder / "attempt.json", {"id": folder.name, "phase": "launching", "started": True,
                                      "scope": scope, "source": self.source, "card": card})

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
                      "--title", "evidence test", "--body-file", str(body))
        self.assertEqual(out.stdout.strip(), f"{client.REMOTE}/pull/{PR}")
        self.gh("builder", "pr", "view", str(PR), "--json", "headRefName,headRefOid",
                "-q", '.headRefName + " " + .headRefOid')
        self.gh("builder", "pr", "comment", str(PR), "--body-file", "-", data="Builder evidence")
        self.assertEqual(self.observed()[-1][3], {"body": "Builder evidence"})
        self.gh("builder", "api", "-X", "PATCH", f"repos/{{owner}}/{{repo}}/pulls/{PR}", "--input", "-",
                data=json.dumps({"body": "Closes #11\nUpdated from stdin"}))
        self.assertIn("Updated from stdin", self.backend.state()["body"])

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
