"""Credential boundary for the five native SRIF observability role clients."""
import argparse
from datetime import datetime
import errno
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import resource
import selectors
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode

HERE = Path(__file__).resolve().parent
if __package__:
    from . import role_client as wire
else:
    sys.path.insert(0, str(HERE))
    import role_client as wire

BRANCH, GIT, Held = wire.BRANCH, wire.GIT, wire.Held
MAX_PACK, MAX_TEXT = wire.MAX_PACK, wire.MAX_TEXT
REMOTE, REPOSITORY, ROLES, SHA, SOCKETS = wire.REMOTE, wire.REPOSITORY, wire.ROLES, wire.SHA, wire.SOCKETS
decode, need = wire.decode, wire.need
read_frame, receive, send_frame = wire.read_frame, wire.receive, wire.send_frame


OWNER, NAME = REPOSITORY.split("/")
REPO = "repos/" + REPOSITORY
REPO_ID = 1485421746
REPO_NODE = "R_kgDOWIm8sg"
PROJECT = "PVT_kwHOABHQ2M4Bu-1r"
ITEM = "PVTI_lAHOABHQ2M4Bu-1rzhPPRMM"
ISSUE_NODE = "I_kwDOWIm8ss8AAAABmGctFg"
LINEAR = "5a80598d-8e6a-4ccc-b364-dbf419954167"
BASE = "main"
ISSUE = "11"
BOARD = (1167576, "K0stIa")
PUBLISHER = (358874608, "c0de-b0tik")
ACTORS = {role: BOARD if role in {"board", "builder", "reviewer"} else PUBLISHER for role in ROLES}
PROVIDERS = {role: "/home/kos/.local/bin/" + ("gh" if actor == BOARD else "gh-srif-vio-qa")
             for role, actor in ACTORS.items()}
NATIVE_HASH = "fbde7913edf1448ff1ffb2da0fb04e5aa8eb0c45fbee1e87c63a3a97b3c1428c"
QUERIES = decode((HERE / "clients/queries.json").read_bytes())
QUERY_NAMES = {query: name for name, query in QUERIES.items()}
NUM = re.compile(r"[1-9][0-9]{0,11}")
NODE = re.compile(r"[A-Za-z0-9_=-]{1,256}")
LOGIN = re.compile(r"[A-Za-z0-9_-]{1,64}(?:\[bot\])?")
DONE = re.compile(r"\s*done[.!]?\s*\Z", re.I)
LABEL = re.compile(r"qa|bug|feature|needs-you|needs-you:done|loop:rebuild-[1-9][0-9]{0,5}|loop:rebase|loop:in-progress|loop:halted")
REVIEW_REPORT = "<!-- super-review:report -->"
LANE_REPORT = re.compile(r"^\[(qa|builder|reviewer)\] \[(?:report|blocker)\](?=\s|$)")
QA_MARKER = "<!-- super-board:review-handoff "
OH_MARKER = "<!-- super-board:openhands-review "
QA_BLOCK = re.compile(r"(?m)^<!-- sb:review-handoff -->\n(.*?)\n<!-- /sb:review-handoff -->$", re.S)
MAX_OUTPUT = 2 * 1024 * 1024
SYSTEM_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}
GIT_ENV = {**SYSTEM_ENV, "HOME": "/nonexistent", "GIT_CONFIG_GLOBAL": "/dev/null",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
           "GIT_ASKPASS": "/bin/false", "GIT_NO_REPLACE_OBJECTS": "1"}
GIT_OPTIONS = ("-c", "core.hooksPath=/dev/null", "-c", "credential.helper=",
               "-c", "http.followRedirects=false", "-c", "protocol.ext.allow=never")
TRANSITIONS = {
    "board": {"Backlog": {"Ready"}, "Blocked": {"Review"}, "QA": {"Ready", "Review"}, "Review": {"Done"}},
    "builder": {"Ready": {"Building", "Blocked"}, "Building": {"QA", "Blocked", "Ready"}},
    "reviewer": {"Review": {"QA", "Ready", "Blocked", "Done"}},
}
LANE_COLUMNS = {"builder": {"Ready", "Building", "Blocked", "QA"},
                "qa": {"QA"}, "reviewer": {"Review", "QA", "Ready", "Blocked", "Done"},
                "openhands": {"QA", "Review"}}


def protected_file(path, *, private=False):
    info = path.lstat()
    need(path.is_absolute() and path.resolve() == path and stat.S_ISREG(info.st_mode)
         and info.st_uid in {os.getuid(), 0} and (private or info.st_mode & 0o022 == 0),
         "broker input is redirected or writable by another account")
    return path


def digest(path, *, private=False):
    with protected_file(path, private=private).open("rb") as stream:
        return sha256(stream.read()).hexdigest()


def result(output="", code=0, error=""):
    return {"exit": code, "stdout": output, "stderr": error}


def bounded_run(argv, cwd, env, data=None, *, limit=MAX_OUTPUT, timeout=12,
                disk_limit=None, address_limit=None, return_status=False):
    def limits():
        size = disk_limit or limit + 1
        resource.setrlimit(resource.RLIMIT_FSIZE, (size, size))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        if address_limit is not None:
            resource.setrlimit(resource.RLIMIT_AS, (address_limit, address_limit))

    with tempfile.TemporaryFile(dir=cwd) as output:
        completed = subprocess.run(argv, cwd=cwd, env=env, input=data,
                                   stdin=subprocess.DEVNULL if data is None else None, stdout=output,
                                   stderr=subprocess.DEVNULL, timeout=timeout, preexec_fn=limits,
                                   check=False)
        need(output.tell() <= limit and (return_status or completed.returncode == 0), "broker provider failed")
        output.seek(0)
        data = output.read()
        return (completed.returncode, data) if return_status else data


def options(args, value_flags, switches=(), aliases=None):
    values, positional = {}, []
    pending = iter(args)
    for token in pending:
        flag, equal, value = token.partition("=")
        flag = (aliases or {}).get(flag, flag)
        if flag in value_flags:
            value = value if equal else next(pending, None)
            need(value is not None and flag not in values)
            values[flag] = value
        elif flag in switches:
            need(not equal and flag not in values)
            values[flag] = True
        else:
            need(not token.startswith("-"))
            positional.append(token)
    return positional, values


def parse_api(args):
    endpoint, method, header, fields, page = None, None, None, {}, set()
    pending = iter(args)
    for arg in pending:
        flag, equal, value = arg.partition("=")
        if flag in {"-X", "--method", "-f", "--raw-field", "-F", "--field", "-H", "--header"}:
            value = value if equal else next(pending, "")
            if flag in {"-X", "--method"}:
                need(method is None and value in {"GET", "POST", "PATCH", "DELETE"})
                method = value
            elif flag in {"-H", "--header"}:
                need(header is None and value == "X-Github-Next-Global-ID: 1")
                header = value
            else:
                name, sep, field = value.partition("=")
                need(sep and name and name not in fields)
                if flag in {"-F", "--field"}:
                    need(not field.startswith("@"))
                fields[name] = field
        elif arg in {"--paginate", "--slurp"}:
            need(arg not in page)
            page.add(arg)
        else:
            need(endpoint is None and not arg.startswith("-"))
            endpoint = arg
    need(endpoint and not ("--slurp" in page and "--paginate" not in page))
    return endpoint, method, header, fields, sorted(page)


def api_path(value):
    need(re.fullmatch(r"[A-Za-z0-9._{}/?=&,%\[\]-]{1,512}", value)
         and not any(part in {".", "..", ""} for part in value.split("?")[0].split("/")))
    if value.startswith("repos/{owner}/{repo}"):
        value = REPO + value[len("repos/{owner}/{repo}"):]
    if value.casefold() == REPO.casefold():
        return ""
    prefix = REPO + "/"
    need(value[:len(prefix)].casefold() == prefix.casefold() and "{" not in value and "}" not in value)
    return value[len(prefix):]


def text_field(body, maximum=65536):
    need(isinstance(body, str) and bool(body.strip()) and len(body.encode()) <= maximum
         and not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", body))
    return body


def positive(value):
    need(isinstance(value, str) and NUM.fullmatch(value))
    return int(value)


def actor_is(value, expected):
    return (value["id"], value["login"].casefold()) == (expected[0], expected[1].casefold())


def graph_actor(actor):
    if actor is None or actor["__typename"] != "User":
        return None
    value = actor["databaseId"]
    need(type(value) is int and value > 0, "assignment participant has no user ID")
    return value


class LiveGitHub:
    def __init__(self, config, root):
        self.config, self.root = config, root
        self.home = Path("/home/kos")

    def env(self):
        return {**SYSTEM_ENV, "PATH": "/home/kos/.local/bin:/usr/bin:/bin", "HOME": str(self.home),
                "GH_HOST": "github.com", "GH_REPO": REPOSITORY, "GH_PROMPT_DISABLED": "1",
                "GH_NO_UPDATE_NOTIFIER": "1", "GH_NO_EXTENSION_UPDATE_NOTIFIER": "1",
                "NO_COLOR": "1", "GH_CONFIG_DIR": str(self.home / ".config/gh")}

    def run(self, role, argv, data=None, *, return_status=False):
        path = Path(PROVIDERS[role])
        need(digest(path) == self.config["provider_sha256"][role], "GitHub provider pin changed")
        if role in {"qa", "openhands"}:
            need(digest(Path(PROVIDERS["board"])) == self.config["provider_sha256"]["board"],
                 "stock GitHub provider pin changed")
        output = bounded_run([str(path), *argv], self.root, self.env(), data, return_status=return_status)
        if return_status:
            status, data = output
            return status, data.decode()
        return output.decode()

    def git_target(self, role, directory):
        provider = PROVIDERS[role]
        need(digest(Path(provider)) == self.config["provider_sha256"][role]
             and digest(Path(PROVIDERS["board"])) == self.config["provider_sha256"]["board"],
             "GitHub provider pin changed")
        helper = directory / "git-credential-role"
        helper.write_text("#!/usr/bin/python3 -I\nimport os, sys\n"
                          f"os.execve({provider!r}, [{provider!r}, 'auth', 'git-credential', *sys.argv[1:]], "
                          f"{self.env()!r})\n")
        helper.chmod(0o700)
        need(re.fullmatch(r"/[A-Za-z0-9_./-]+", str(helper)))
        return REMOTE + ".git", ["-c", f"credential.helper={helper}"]


class Broker:
    def __init__(self, config, root, github, *, verifier=None):
        self.config, self.root, self.github = config, root, github
        self.branch = config["branch"]
        self.source = config["source"]
        self.verifier = verifier
        self.pending = root / "uncertain-write.json"
        need(BRANCH.fullmatch(self.branch) and len(self.branch) <= 100)
        need(set(self.source) == {"base_sha", "tree_sha"}
             and all(SHA.fullmatch(value) for value in self.source.values()))

    def run_gh(self, role, argv, payload=None):
        data = json.dumps(payload, ensure_ascii=True).encode() if payload is not None else None
        return self.github.run(role, argv, data)

    def api(self, role, path, method="GET", payload=None, switches=()):
        argv = ["api", *switches, "--method", method, path]
        if payload is not None:
            argv.extend(("--input", "-"))
        if method != "GET":
            return self.write_provider(role, method, path, lambda: decode(self.run_gh(role, argv, payload)))
        return decode(self.run_gh(role, argv, payload))

    def write_provider(self, role, method, target, perform):
        need(not os.path.lexists(self.pending), "previous provider write needs reconciliation")
        atomic_json(self.pending, {"role": role, "operation": method, "target": target})
        value = perform()
        need(not isinstance(value, dict) or not value.get("errors"), "provider write needs reconciliation")
        clear_intent(self.pending)
        return value

    def graphql(self, role, name, variables, page=(), header=False):
        args = ["api", "graphql", *page, "-f", "query=" + QUERIES[name]]
        if header:
            args.extend(("-H", "X-Github-Next-Global-ID: 1"))
        for key, value in variables.items():
            args.extend(("-F" if isinstance(value, int) else "-f", f"{key}={value}"))
        if name in {"move", "resolve"}:
            return self.write_provider(role, "GraphQL", name, lambda: decode(self.run_gh(role, args)))
        return decode(self.run_gh(role, args))

    def identity(self, role):
        user = self.api(role, "user")
        need(actor_is(user, ACTORS[role]), "GitHub actor differs")
        return {"id": user["id"], "login": user["login"], "type": user["type"]}

    def repository(self, role):
        repo = self.api(role, REPO)
        need((repo["id"], repo["node_id"], repo["full_name"], repo["default_branch"])
             == (REPO_ID, REPO_NODE, REPOSITORY, BASE), "repository identity differs")
        return repo

    def issue(self, role):
        issue = self.api(role, f"{REPO}/issues/{ISSUE}")
        need((issue["node_id"], issue["number"]) == (ISSUE_NODE, int(ISSUE))
             and "pull_request" not in issue and f"Linear issue UUID: {LINEAR}" in issue["body"].splitlines(),
             "issue identity differs")
        return issue

    def project(self, role):
        response = self.graphql(role, "project", {"owner": OWNER, "number": 5, "item": ITEM})
        data = response["data"]
        project, item = data["user"]["projectV2"], data["node"]
        link = {"id": REPO_NODE, "nameWithOwner": REPOSITORY}
        need(data["viewer"]["databaseId"] == ACTORS[role][0] and project["id"] == PROJECT
             and project["repositories"] == {"nodes": [link], "pageInfo": {"hasNextPage": False}}
             and project["public"] is False and project["closed"] is False
             and item["id"] == ITEM and item["project"]["id"] == PROJECT and item["isArchived"] is False
             and item["content"] == {"id": ISSUE_NODE, "number": int(ISSUE), "repository": link},
             "project or selected card differs")
        return response, item["fieldValueByName"]["name"]

    def live_source(self, role):
        branch = self.api(role, f"{REPO}/branches/{BASE}")
        need(branch["name"] == BASE and (branch["commit"]["sha"], branch["commit"]["commit"]["tree"]["sha"])
             == (self.source["base_sha"], self.source["tree_sha"]), "base source changed")

    def read_attempts(self, phases):
        folder = Path(self.config["attempts_dir"])
        for path in sorted(folder.glob("run-*/attempt.json")):
            need(path.parent.resolve() == path.parent and not path.parent.stat().st_mode & 0o022)
            attempt = decode(protected_file(path).read_bytes())
            if attempt["phase"] not in phases:
                continue
            scope = attempt["scope"]
            need(attempt["id"] == path.parent.name and attempt["card"]["number"] == int(ISSUE)
                 and (scope["repository"], scope["repository_id"], scope["issue_node"],
                      scope["item_node"], scope["project_node"], scope["base_ref"], scope["linear_uuid"])
                 == (REPOSITORY, REPO_ID, ISSUE_NODE, ITEM, PROJECT, BASE, LINEAR),
                 "attempt has different card scope")
            yield attempt

    def attempt(self, role, pr, *, recovering=None):
        openhands = role == "openhands"
        lane = {"builder": "build", "reviewer": "review", "qa": "qa", "openhands": "qa"}[role]
        candidates = [row for row in self.read_attempts({"launching", "releasing", "release-pending", "settled"}
                                                       if openhands else {"launching"})
                      if row["card"]["lane"] == lane and row["started"] is True]
        if openhands:
            need(pr is not None)
            line = self.latest_qa_line(role, pr)
            marker = decode(line[len(QA_MARKER):-4])
            run = marker["scope"]["qa_run_id"]
            candidates = [row for row in candidates if row["id"] == run]
        need(len(candidates) == 1, "no unique protected lane attempt")
        attempt, = candidates
        card = attempt["card"]
        need(attempt["source"] == self.source
             and attempt["scope"]["profile_sha256"] == self.config["profile_sha256"]
             and attempt["scope"]["runtime_sha256"] == self.config["runtime_sha256"]
             and card["base_sha"] == self.source["base_sha"], "stale lane attempt")
        if role != "builder":
            need(pr and card["pr_number"] == pr["number"], "PR differs from lane attempt")
            heads = {card["head_sha"]}
            saved = None
            witness = self.root / (attempt["id"] + ".push.json")
            if role != "reviewer" and witness.exists():
                saved = decode(protected_file(witness).read_bytes())
                need(saved["pr"] == pr["number"] and saved["base"] == card["base_sha"])
                heads = {saved["head"]}
            if recovering is None:
                need(pr["head"]["sha"] in heads, "PR head differs from lane attempt")
            else:
                need(recovering["old"] in heads or saved == recovering,
                     "pending push does not start from the protected attempt head")
        return attempt

    def current_pr(self, role):
        query = urlencode({"state": "open", "head": f"{OWNER}:{self.branch}", "per_page": 100})
        rows = self.api(role, f"{REPO}/pulls?{query}")
        need(isinstance(rows, list) and len(rows) <= 1, "candidate PR is ambiguous")
        if not rows:
            return None
        return self.valid_pr(rows[0])

    def valid_pr(self, pr):
        need(type(pr["number"]) is int and pr["number"] > 0
             and (pr["base"]["ref"], pr["head"]["ref"]) == (BASE, self.branch)
             and all(pr[side]["repo"]["id"] == REPO_ID and
                     pr[side]["repo"]["full_name"] == REPOSITORY and SHA.fullmatch(pr[side]["sha"])
                     for side in ("head", "base")), "PR has different repository or refs")
        return pr

    def pr(self, role, number):
        number = positive(number)
        current = self.current_pr(role)
        if current and current["number"] == number:
            return current
        if role in {"board", "reviewer"}:
            rows = self.read_attempts({"launching", "releasing", "release-pending", "settled"})
            if any(row["card"].get("pr_number") == number for row in rows):
                pr = self.valid_pr(self.api(role, f"{REPO}/pulls/{number}"))
                need(pr["number"] == number and pr["state"] == "closed" and pr["merged"] is True)
                return pr
        raise Held("PR is outside the selected card")

    def write_scope(self, role, *, pr=None, merged=False, recovering=None):
        need(self.config["writes_enabled"] is True, "live writes are disabled")
        need(recovering is not None or not os.path.lexists(self.pending),
             "previous provider write needs reconciliation")
        self.identity(role)
        need(self.repository(role)["permissions"]["push"] is True, "repository write access missing")
        project, column = self.project(role)
        visible = project["data"]["user"]["projectV2"]
        if role in {"board", "builder", "reviewer"}:
            need(visible["viewerCanUpdate"] is True, "project write access missing")
        issue = self.issue(role)
        if not merged:
            self.live_source(role)
            need(issue["state"] == "open", "card is closed")
        attempt = None
        if role != "board":
            need(column in LANE_COLUMNS[role], "card is outside the lane column")
            current = self.current_pr(role) if not merged else pr
            if pr:
                need(current and (pr["number"], pr["head"]["sha"]) ==
                     (current["number"], current["head"]["sha"]), "PR changed before write")
            attempt = self.attempt(role, current, recovering=recovering)
            if role != "openhands":
                need([value["id"] for value in issue["assignees"]] == [BOARD[0]]
                     and self.owns_assignment(role, attempt["assignment"]),
                     "board claim missing or changed")
        return column, issue, attempt

    def owns_assignment(self, role, stored):
        variables = {"owner": OWNER, "repo": NAME, "number": int(ISSUE)}
        seen = set()
        while True:
            repository = self.graphql(role, "timeline", variables, header=True)["data"]["repository"]
            issue = repository["issue"]
            need(repository["nameWithOwner"].casefold() == REPOSITORY.casefold()
                 and issue["number"] == int(ISSUE), "assignment timeline belongs to another issue")
            timeline = issue["timelineItems"]
            nodes = timeline["nodes"]
            previous, cursor = (timeline["pageInfo"][key] for key in ("hasPreviousPage", "startCursor"))
            need(isinstance(nodes, list) and type(previous) is bool)
            for event in reversed(nodes):
                kind = event["__typename"]
                need(kind in {"AssignedEvent", "UnassignedEvent"})
                if graph_actor(event["assignee"]) != BOARD[0]:
                    continue
                if kind != "AssignedEvent" or graph_actor(event["actor"]) != BOARD[0]:
                    return False
                current = event["id"]
                need(NODE.fullmatch(current))
                if type(stored) is int:
                    legacy = self.legacy_assignment(role, stored)
                    return legacy == current or self.assignment_node(role, legacy)["data"]["node"]["id"] == current
                return stored == {"node_id": current, "event": "assigned", "actor": BOARD[0], "assignee": BOARD[0]}
            if not previous:
                return False
            need(nodes and NODE.fullmatch(cursor) and cursor not in seen, "assignment timeline page is incomplete")
            seen.add(cursor)
            variables["before"] = cursor

    def legacy_assignment(self, role, identifier):
        need(NUM.fullmatch(str(identifier)))
        event = self.api(role, f"{REPO}/issues/events/{identifier}")
        issue = event["issue"]
        need(event["id"] == identifier and event["event"] == "assigned"
             and issue["number"] == int(ISSUE) and issue["node_id"] == ISSUE_NODE
             and issue["repository_url"].casefold() == f"https://api.github.com/{REPO}".casefold()
             and event["actor"]["id"] == event["assignee"]["id"] == BOARD[0]
             and NODE.fullmatch(event["node_id"]), "legacy claim belongs to different work")
        return event["node_id"]

    def assignment_node(self, role, node_id):
        out = self.graphql(role, "assignment", {"id": node_id}, header=True)
        node = out["data"]["node"]
        need(node and node["__typename"] == "AssignedEvent" and NODE.fullmatch(node["id"]),
             "assignment node type or identity differs")
        return out

    def merged(self, role):
        for row in reversed(list(self.read_attempts({"launching", "releasing", "release-pending", "settled"}))):
            card = row["card"]
            if card["lane"] != "review":
                continue
            pr = self.pr(role, str(card["pr_number"]))
            if pr.get("merged") is not True:
                continue
            merge = pr["merge_commit_sha"]
            need(SHA.fullmatch(merge) and pr["head"]["sha"] == card["head_sha"])
            comparison = self.api(role, f"{REPO}/compare/{merge}...{BASE}")
            need(comparison["status"] in {"ahead", "identical"}
                 and comparison["merge_base_commit"]["sha"] == merge, "merge is absent from base")
            return pr
        raise Held("no journaled native merge")

    def thread(self, role, value, pr):
        need(NODE.fullmatch(value))
        data = self.graphql(role, "replies", {"thread": value, "after": ""})["data"]["node"]
        linked = data["pullRequest"]
        need(data["id"] == value and linked["number"] == pr["number"]
             and linked["repository"]["nameWithOwner"] == REPOSITORY
             and linked["headRefOid"] == pr["head"]["sha"], "review thread belongs to another PR")
        comments = data["comments"]["nodes"]
        need(comments and comments[0]["body"].startswith(f"[{role}]"),
             "review thread is outside the role")

    def graph_request(self, role, fields, page, header):
        name = QUERY_NAMES.get(fields.pop("query", "").strip())
        need(name is not None, "GraphQL operation is outside native contract")
        pagination = name in {"items", "dependencies", "linked", "context", "approval"}
        need(set(page) == ({"--paginate", "--slurp"} if pagination else set()))
        need(bool(header) == (name in {"timeline", "assignment"}))
        if name == "project":
            need(set(fields) == {"owner", "number", "item"} and fields["owner"].casefold() == OWNER.casefold()
                 and fields["number"] == "5" and fields["item"] == ITEM)
            return self.project(role)[0]
        if name == "move":
            need(set(fields) == {"p", "i", "f", "o"} and fields["p"] == PROJECT and fields["i"] == ITEM)
            return self.move(role, fields)
        if name in {"fields", "items"}:
            need(set(fields) == {"owner", "number"} and fields["owner"].casefold() == OWNER.casefold()
                 and fields["number"] == "5" and (name != "items" or role == "board"))
            self.project(role)
            out = self.graphql(role, name, {"owner": OWNER, "number": 5}, page)
            if name == "items":
                items = [item["data"]["repositoryOwner"]["projectV2"]["items"] for item in out]
                need(items and not items[-1]["pageInfo"]["hasNextPage"])
                nodes = [node for item in items for node in item["nodes"] if node["id"] == ITEM]
                need(len(nodes) == 1)
                items[0].update(nodes=nodes, totalCount=1, pageInfo={"hasNextPage": False, "endCursor": None})
                return out[:1]
            return out
        if name == "quota":
            need(not fields)
            return self.graphql(role, name, {})
        if name == "assignment":
            need(role == "board" and set(fields) == {"id"} and NODE.fullmatch(fields["id"]))
            phases = {"preflight", "launching", "releasing", "release-pending"}
            legacy = {row.get("assignment") for row in self.read_attempts(phases)
                      if type(row.get("assignment")) is int}
            need(any(self.legacy_assignment(role, event) == fields["id"] for event in sorted(legacy)),
                 "assignment node is outside the protected issue claim")
            return self.assignment_node(role, fields["id"])
        if name in {"resolve", "replies"}:
            pr = self.current_pr(role)
            need(pr is not None)
            if name == "resolve":
                need(role in {"builder", "qa", "reviewer"} and set(fields) == {"threadId"})
                self.write_scope(role, pr=pr)
                self.thread(role, fields["threadId"], pr)
                return self.graphql(role, name, fields)
            need(set(fields) == {"thread", "after"} and NODE.fullmatch(fields["thread"])
                 and NODE.fullmatch(fields["after"]))
            out = self.graphql(role, name, fields)
            node = out["data"]["node"]
            linked = node["pullRequest"]
            need(node["id"] == fields["thread"] and linked["number"] == pr["number"]
                 and linked["repository"]["nameWithOwner"] == REPOSITORY
                 and linked["headRefOid"] == pr["head"]["sha"], "thread is outside the candidate PR")
            return out

        repo_field = "name" if name == "card" else "repo"
        need(fields.pop("owner", "").casefold() == OWNER.casefold()
             and fields.pop(repo_field, "").casefold() == NAME.casefold())
        variables = {"owner": OWNER, repo_field: NAME}
        if name == "card":
            need(fields.pop("issue", None) == ISSUE)
            variables["issue"] = int(ISSUE)
            self.project(role)
        elif name in {"timeline", "linked"}:
            need(fields.pop("number", None) == ISSUE and (name != "timeline" or role == "board"))
            variables["number"] = int(ISSUE)
        elif name in {"context", "approval", "threads"}:
            arg = "pr" if name == "approval" else "number"
            variables[arg] = self.pr(role, fields.pop(arg, ""))["number"]
        elif name in {"short_head", "checks"}:
            arg = "sha" if name == "short_head" else "head"
            value = fields.pop(arg, "")
            pr = self.current_pr(role)
            need(pr and re.fullmatch(r"[0-9a-f]{7,40}", value) and pr["head"]["sha"].startswith(value)
                 and (name == "short_head" or len(value) == 40))
            variables[arg] = value
        else:
            need(name == "dependencies" and role == "board")
        cursor_key = {"timeline": "before", "checks": "endCursor", "threads": "after"}.get(name)
        if cursor_key in fields:
            cursor = fields.pop(cursor_key)
            need(NODE.fullmatch(cursor))
            variables[cursor_key] = cursor
        need(not fields)
        out = self.graphql(role, name, variables, page, bool(header))
        if name == "card":
            nodes = out["data"]["repository"]["issueOrPullRequest"]["projectItems"]["nodes"]
            nodes[:] = [node for node in nodes if node["id"] == ITEM]
        return out

    def move(self, role, fields):
        options = self.graphql(role, "fields", {"owner": OWNER, "number": 5})
        project = options["data"]["repositoryOwner"]["projectV2"]
        field = project["field"]
        names = [entry["name"] for entry in field["options"] if entry["id"] == fields["o"]]
        need(project["id"] == PROJECT and fields["f"] == field["id"] and len(names) == 1)
        target, = names
        merged = self.merged(role) if target == "Done" and role in {"board", "reviewer"} else None
        column, _, _ = self.write_scope(role, pr=merged, merged=bool(merged))
        need(target in TRANSITIONS.get(role, {}).get(column, set()), "role cannot perform board transition")
        return self.graphql(role, "move", fields)

    def get_api(self, role, path, page):
        if path == "":
            need(not page)
            return self.repository(role)
        match = re.fullmatch(r"(issues|pulls)/([1-9][0-9]{0,11})(/(?:comments|reviews|files|labels))?(\?per_page=100)?", path)
        if match:
            kind, number, suffix, query = match.groups()
            if kind != "issues" or number != ISSUE:
                self.pr(role, number)
            else:
                self.issue(role)
                need(suffix in (None, "/comments", "/labels"))
            need(not page or suffix in {"/comments", "/reviews", "/files"})
            need(not query or suffix is not None)
            return self.api(role, f"{REPO}/{path}", switches=page)
        if path in {f"branches/{BASE}", f"branches/{BASE}/protection", f"rules/branches/{BASE}?per_page=100"}:
            need(not page or path.startswith("rules/"))
            return self.api(role, f"{REPO}/{path}", switches=page)
        if path == "pulls?state=open&base=main&per_page=100":
            pr = self.current_pr(role)
            rows = [pr] if pr else []
            return [rows] if "--slurp" in page else rows
        match = re.fullmatch(r"(?:git/commits/([0-9a-f]{40})|compare/([0-9a-f]{40})\.\.\.main)", path)
        if match:
            commit, merge = match.groups()
            pr = self.current_pr(role) if commit else self.merged(role)
            need(not page and pr and (commit == pr["head"]["sha"] if commit else merge == pr["merge_commit_sha"]))
            return self.api(role, f"{REPO}/{path}")
        match = re.fullmatch(r"collaborators/([^/]+)/permission", path)
        if match:
            need(not page and LOGIN.fullmatch(match[1]) and role != "openhands")
            permission = self.api(role, f"{REPO}/collaborators/{match[1]}/permission")
            return {"permission": permission["permission"]}
        match = re.fullmatch(r"issues/events/([1-9][0-9]{0,11})", path)
        if match:
            need(role == "board" and not page)
            event = self.api(role, f"{REPO}/{path}")
            need(event["issue"]["number"] == int(ISSUE) and event["issue"]["node_id"] == ISSUE_NODE)
            return event
        match = re.fullmatch(r"(issues|pulls)/comments/([1-9][0-9]{0,11})", path)
        if match:
            need(not page)
            return self.scoped_comment(role, match[1], match[2])[0]
        raise Held("REST read is outside native contract")

    def scoped_comment(self, role, kind, identifier):
        comment = self.api(role, f"{REPO}/{kind}/comments/{identifier}")
        field = "issue_url" if kind == "issues" else "pull_request_url"
        prefix = f"https://api.github.com/{REPO}/{kind}/"
        url = comment[field]
        need(url[:len(prefix)].casefold() == prefix.casefold())
        number = url[len(prefix):]
        pr = None if kind == "issues" and number == ISSUE else self.pr(role, number)
        return comment, pr

    def allowed_comment(self, role, number, body, pr, attempt, *, conversation=False):
        text_field(body)
        need(not DONE.fullmatch(body), "human approval must come from the human context")
        need("super-board:replace-required-handoff" not in body
             and "super-board:openhands-review" not in body, "reserved human or OpenHands marker")
        on_pr = conversation and pr and number == str(pr["number"])
        if REVIEW_REPORT in body:
            need(role == "reviewer" and on_pr and body.startswith(REVIEW_REPORT + "\n")
                 and body.count(REVIEW_REPORT) == 1, "Reviewer report requires the selected PR and Reviewer socket")
        report = LANE_REPORT.match(body.strip().removeprefix(REVIEW_REPORT).lstrip())
        if report:
            need(role == report[1], "report requires its lane socket")
        if QA_MARKER.rstrip() in body:
            need(role == "qa" and on_pr and body.startswith(QA_MARKER),
                 "QA receipt requires the QA socket")
            self.qa_marker(body.strip(), pr, attempt)
        for lane in ("reviewer", "qa"):
            marker = f"<!-- super-board:{lane}-return"
            lines = [line for line in body.splitlines() if marker in line]
            if lines:
                need(role == lane and conversation and pr and len(lines) == 1
                     and lines[0].startswith(marker + " ") and lines[0].endswith(" -->"),
                     "return receipt requires its lane socket and selected card")
                receipt = decode(lines[0][len(marker) + 1:-4])
                round_label = receipt.get("round", "")
                need(re.fullmatch(r"loop:rebuild-[1-9][0-9]{0,5}", round_label)
                     and receipt == {"project": 5, "issue": int(ISSUE), "pr": pr["number"],
                                     "base": self.source["base_sha"], "head": pr["head"]["sha"],
                                     "round": round_label}, "return receipt has different scope")
        requests = [line.removeprefix("approval-request:") for line in body.splitlines()
                    if line.startswith("approval-request:")]
        if re.search(r"Reason tag:[^\n]*🙋", body):
            need(role == "reviewer" and conversation and pr, "human block requires the Reviewer socket")
        if requests:
            need(role == "reviewer" and conversation and number == ISSUE and pr and len(requests) == 1,
                 "approval request requires the Reviewer socket and issue")
            request = decode(requests[0])
            need(set(request) == {"repo", "pr", "head", "scope"}
                 and (request["repo"], request["pr"], request["head"])
                 == (REPOSITORY.lower(), pr["number"], pr["head"]["sha"])
                 and re.fullmatch(r"[0-9a-f]{64}", request["scope"]), "approval request has different scope")

    def qa_marker(self, line, pr, attempt):
        need(line.startswith(QA_MARKER) and line.endswith(" -->") and "\n" not in line)
        payload = decode(line[len(QA_MARKER):-4])
        need(set(payload) == {"handoff_id", "openhands_review", "scope", "checks"}
             and NODE.fullmatch(payload["handoff_id"]) and payload["openhands_review"] == "required"
             and payload["scope"] == {"repository": REPOSITORY.lower(), "project_number": 5,
                                      "issue_number": int(ISSUE), "pr_number": pr["number"],
                                      "base_ref": BASE, "base_sha": self.source["base_sha"],
                                      "head_sha": pr["head"]["sha"],
                                      "qa_run_id": attempt["card"]["qa_run_id"]}, "QA receipt scope differs")
        return payload

    def latest_qa_line(self, role, pr):
        pages = self.api(role, f"{REPO}/issues/{pr['number']}/comments?per_page=100",
                         switches=("--paginate", "--slurp"))
        matches = [row for page in pages for row in page
                   if row["user"]["id"] == PUBLISHER[0] and QA_MARKER in row["body"]]
        need(matches, "authenticated QA handoff missing")
        latest = max(matches, key=lambda row: (datetime.fromisoformat(row["created_at"]), row["id"]))
        need(latest["created_at"] == latest["updated_at"] and latest["body"].startswith(QA_MARKER),
             "latest QA handoff was edited or has an invalid marker")
        return latest["body"].strip()

    def qa_receipt(self, role, pr, attempt):
        line = self.latest_qa_line(role, pr)
        return line, self.qa_marker(line, pr, attempt)

    def write_api(self, role, path, method, payload):
        need(isinstance(payload, dict))
        if match := re.fullmatch(r"issues/([1-9][0-9]{0,11})/comments", path):
            need(method == "POST" and set(payload) == {"body"} and role != "openhands")
            number = match[1]
            pr = self.current_pr(role) if number == ISSUE else self.pr(role, number)
            report_after_merge = (role == "reviewer" and number != ISSUE and pr.get("merged") is True
                                  and payload["body"].startswith(REVIEW_REPORT + "\n"))
            _, _, attempt = self.write_scope(role, pr=pr, merged=report_after_merge)
            self.allowed_comment(role, number, payload["body"], pr, attempt, conversation=True)
        elif match := re.fullmatch(r"issues/comments/([1-9][0-9]{0,11})", path):
            need(method == "PATCH" and set(payload) == {"body"} and role == "reviewer")
            comment, pr = self.scoped_comment(role, "issues", match[1])
            need(pr and comment["user"]["id"] == BOARD[0] and comment["body"].startswith(REVIEW_REPORT + "\n")
                 and payload["body"].startswith(REVIEW_REPORT + "\n"), "comment is not a native Reviewer report")
            self.write_scope(role, pr=pr, merged=pr.get("merged") is True)
            self.allowed_comment(role, str(pr["number"]), payload["body"], pr, None, conversation=True)
        elif match := re.fullmatch(r"pulls/([1-9][0-9]{0,11})", path):
            need(method == "PATCH" and set(payload) == {"body"} and role in {"builder", "qa", "reviewer"})
            pr = self.pr(role, match[1])
            _, _, attempt = self.write_scope(role, pr=pr)
            self.validate_pr_body(role, pr, payload["body"], attempt)
        elif match := re.fullmatch(r"issues/([1-9][0-9]{0,11})/labels", path):
            need(method == "POST" and payload == {"labels": ["openhands-review"]} and role in {"qa", "board"})
            pr = self.pr(role, match[1])
            _, _, attempt = self.write_scope(role, pr=pr)
            line, _ = self.qa_receipt(role, pr, attempt or self.attempt("openhands", pr))
            need(QA_BLOCK.findall(pr.get("body") or "") == [line], "PR is missing the mirrored QA handoff")
        elif match := re.fullmatch(r"pulls/([1-9][0-9]{0,11})/reviews", path):
            need(method == "POST")
            pr = self.pr(role, match[1])
            _, _, attempt = self.write_scope(role, pr=pr)
            self.validate_review(role, pr, payload, attempt)
        elif match := re.fullmatch(r"pulls/([1-9][0-9]{0,11})/comments", path):
            need(method == "POST" and role in {"builder", "qa", "reviewer"})
            pr = self.pr(role, match[1])
            self.write_scope(role, pr=pr)
            self.validate_inline(role, pr, payload)
        elif match := re.fullmatch(r"pulls/comments/([1-9][0-9]{0,11})", path):
            need(method == "PATCH" and set(payload) == {"body"} and role in {"builder", "qa", "reviewer"})
            comment, pr = self.scoped_comment(role, "pulls", match[1])
            self.write_scope(role, pr=pr)
            author_note = "<!-- super-board:author-note"
            need(pr and comment["user"]["id"] == ACTORS[role][0] and author_note in comment["body"]
                 and author_note in payload["body"], "inline comment is not a native author note")
            self.allowed_comment(role, str(pr["number"]), payload["body"], pr, None)
        else:
            raise Held("REST mutation is outside native contract")
        return self.api(role, f"{REPO}/{path}", method, payload)

    def validate_review(self, role, pr, payload, attempt):
        need(set(payload) <= {"body", "event", "commit_id"} and "body" in payload
             and payload.get("commit_id", pr["head"]["sha"]) == pr["head"]["sha"])
        body = text_field(payload["body"])
        if role != "openhands":
            need(role in {"builder", "qa", "reviewer"} and payload.get("event") == "COMMENT")
            self.allowed_comment(role, str(pr["number"]), body, pr, attempt)
            return
        need(set(payload) == {"body", "event", "commit_id"}
             and payload["event"] in {"COMMENT", "APPROVE", "REQUEST_CHANGES"})
        line, receipt = self.qa_receipt(role, pr, attempt)
        need(QA_BLOCK.findall(pr.get("body") or "") == [line], "PR is missing the mirrored QA handoff")
        labels = self.api(role, f"{REPO}/issues/{pr['number']}")["labels"]
        need("openhands-review" in {label["name"] for label in labels})
        marker, = [line for line in body.splitlines() if "super-board:openhands-review" in line]
        need(marker.startswith(OH_MARKER))
        need(marker.endswith(" -->"))
        review = decode(marker[len(OH_MARKER):-4])
        need(set(review) == {"request_id", "verdict"} and review["request_id"] == receipt["handoff_id"]
             and (payload["event"], review["verdict"]) in {
                 ("APPROVE", "approved"), ("COMMENT", "approved"), ("COMMENT", "reviewed"),
                 ("REQUEST_CHANGES", "changes_requested"), ("COMMENT", "changes_requested"),
             }, "OpenHands review scope differs")

    def validate_inline(self, role, pr, payload):
        need(set(payload) <= {"body", "commit_id", "path", "line", "side", "start_line", "start_side", "subject_type"}
             and {"body", "commit_id", "path"} <= payload.keys() and payload["commit_id"] == pr["head"]["sha"])
        path = text_field(payload["path"], 1024)
        need(not path.startswith("/") and not any(part in {"", ".", ".."} for part in path.split("/")))
        pages = self.api(role, f"{REPO}/pulls/{pr['number']}/files?per_page=100",
                         switches=("--paginate", "--slurp"))
        need(any(file["filename"] == path for page in pages for file in page), "inline comment path outside PR")
        self.allowed_comment(role, str(pr["number"]), payload["body"], pr, None)

    def validate_pr_body(self, role, pr, body, attempt):
        linked_text(body)
        old = pr.get("body") or ""
        old_markers = [line for line in old.splitlines() if QA_MARKER in line]
        markers = [line for line in body.splitlines() if QA_MARKER in line]
        if markers != old_markers or QA_BLOCK.findall(body) != QA_BLOCK.findall(old):
            need(role == "qa" and len(markers) == 1)
            line, _ = self.qa_receipt(role, pr, attempt)
            need(markers == [line] and QA_BLOCK.findall(body) == [line],
                 "QA mirror must match the authenticated receipt")

    def api_command(self, role, args, payload):
        endpoint, method, header, fields, page = parse_api(args)
        if endpoint == "graphql":
            need(method in {None, "POST"} and payload is None)
            value = self.graph_request(role, fields, page, header)
        elif endpoint in {"user", "rate_limit"}:
            need(method in {None, "GET"} and not (payload or header or fields or page))
            value = self.identity(role) if endpoint == "user" else self.api(role, endpoint)
        else:
            need(header is None)
            path = api_path(endpoint)
            method = method or ("POST" if fields or payload is not None else "GET")
            if method == "GET":
                need(payload is None and not fields)
                value = self.get_api(role, path, page)
            else:
                need(not page and (payload is None or not fields))
                if fields == {"labels[]": "openhands-review"}:
                    fields = {"labels": ["openhands-review"]}
                value = self.write_api(role, path, method, fields if payload is None else payload)
        return result(json.dumps(value, ensure_ascii=True) + "\n")

    def github_command(self, role, argv, payload):
        if argv[0] == "api":
            return self.api_command(role, argv[1:], payload)
        need(payload is None)
        if argv == ["auth", "status"] or argv == ["auth", "status", "--hostname", "github.com"]:
            user = self.identity(role)
            return result(error=f"github.com: authenticated as {user['login']} through role broker\n")
        if argv == ["--version"]:
            return result("gh (SRIF scoped role client, protocol 1)\n")
        need(len(argv) >= 2)
        group, verb = argv[:2]
        allowed = CLI_OPTIONS.get((group, verb))
        need(allowed is not None)
        flags, switches = allowed
        pos, values = options(argv[2:], {"--repo", *flags}, switches,
                              {"-R": "--repo", "-b": "--body", "-t": "--title", "-d": "--draft",
                               "-s": "--state", "-L": "--limit", "-l": "--label"})
        need(values.pop("--repo", REPOSITORY).casefold() == REPOSITORY.casefold())
        if verb == "list":
            return self.list_cli(role, group, pos, values)
        if group == "pr" and verb == "create":
            return self.create_pr(role, pos, values)
        if group == "repo" and verb == "view":
            need(pos in ([], [REPOSITORY], [REPOSITORY.lower()]))
            return self.read_cli(role, group, verb, [], values)
        need(len(pos) == 1)
        number, = pos
        if group == "pr" and number == self.branch:
            pr = self.current_pr(role)
            need(pr is not None)
            number = str(pr["number"])
        pr = self.pr(role, number) if group == "pr" else None
        if group == "issue":
            need(number == ISSUE)
            self.issue(role)
        if verb in {"view", "diff", "checks"}:
            return self.read_cli(role, group, verb, [number], values)
        if verb == "comment":
            return result(json.dumps(self.write_api(role, f"issues/{number}/comments", "POST",
                                                    {"body": values["--body"]})) + "\n")
        if verb == "merge":
            return self.merge(role, pr, values)
        if verb == "ready":
            need(role == "reviewer" and not values and pr.get("state") == "open")
            _, _, attempt = self.write_scope(role, pr=pr)
            self.review_evidence(role, pr, attempt, human=False)
            command = ["pr", "ready", number, "--repo", REPOSITORY]
            output = self.write_provider(role, "CLI", f"pr ready {number}", lambda: self.run_gh(role, command))
            return result(output)
        if verb == "close":
            need(role in {"board", "reviewer"} and not values)
            merged = self.merged(role)
            self.write_scope(role, pr=merged, merged=True)
            self.api(role, f"{REPO}/issues/{ISSUE}", "PATCH", {"state": "closed", "state_reason": "completed"})
            return result()
        return self.edit(role, group, number, pr, values)

    def read_cli(self, role, group, verb, pos, values):
        if verb == "view" or "--json" in values:
            fields = values.get("--json", "").split(",")
            allowed = CHECK_FIELDS if verb == "checks" else CLI_FIELDS[group]
            need(set(fields) <= allowed and len(fields) == len(set(fields)))
        if group == "repo":
            self.repository(role)
        command = [group, verb, *pos, "--repo", REPOSITORY]
        if group == "repo":
            command = ["repo", "view", REPOSITORY]
        command += [key if value is True else f"{key}={value}" for key, value in values.items()]
        if verb == "checks":
            code, output = self.github.run(role, command, return_status=True)
            if code != 0:
                expected = {1: "fail", 8: "pending"}.get(code)
                # Stock gh prints the non-JSON check table before returning a check verdict.
                need("--json" not in values and expected is not None
                     and any(line.split("\t")[1:2] == [expected] for line in output.splitlines()),
                     "broker checks provider failed")
            return result(output, code)
        return result(self.run_gh(role, command))

    def list_cli(self, role, group, pos, values):
        need(role in {"board", "builder"} and not pos)
        state = values.get("--state")
        expected = LIST_FIELDS.get((group, state))
        need(expected and values.get("--limit", "30") in {"30", "100"} and "--label" not in values
             and set(values.get("--json", "").split(",")) == set(expected.split(",")),
             "list must use the native preflight form")
        return result(self.run_gh(role, [group, "list", "--repo", REPOSITORY,
                                         "--state", state, "--limit", values.get("--limit", "30"),
                                         "--json", expected]))

    def create_pr(self, role, pos, values):
        need(role == "builder" and not pos and set(values) == {"--draft", "--base", "--head", "--title", "--body"}
             and values["--head"] == self.branch and values["--base"] == BASE)
        self.write_scope(role)
        need(self.current_pr(role) is None, "candidate already has an open PR")
        title = text_field(values["--title"], 256)
        need("\n" not in title and "\r" not in title)
        body = linked_text(values["--body"])
        need(QA_MARKER not in body)
        pr = self.api(role, f"{REPO}/pulls", "POST", {"title": title, "body": body, "draft": True,
                                                     "base": BASE, "head": self.branch})
        self.valid_pr(pr)
        need(pr["html_url"] == f"https://github.com/{REPOSITORY}/pull/{pr['number']}")
        return result(pr["html_url"] + "\n")

    def edit(self, role, group, number, pr, values):
        need(values and set(values) <= {"--add-label", "--remove-label", "--add-assignee", "--remove-assignee", "--body"})
        if set(values) == {"--body"}:
            need(group == "pr")
            return result(json.dumps(self.write_api(role, f"pulls/{number}", "PATCH",
                                                    {"body": values["--body"]})) + "\n")
        if values == {"--add-label": "openhands-review"}:
            need(group == "pr")
            self.write_api(role, f"issues/{number}/labels", "POST", {"labels": ["openhands-review"]})
            return result()
        if values.keys() & {"--add-assignee", "--remove-assignee"}:
            need(role == "board" and group == "issue" and len(values) == 1)
            flag, login = next(iter(values.items()))
            need(login.casefold() == BOARD[1].casefold())
            removing = flag == "--remove-assignee"
            column, issue, _ = self.write_scope(role, merged=removing)
            assignees = [user["id"] for user in issue["assignees"]]
            need(assignees == ([BOARD[0]] if removing else []) and (removing or column != "Done"))
            self.api(role, f"{REPO}/issues/{ISSUE}/assignees", "DELETE" if removing else "POST",
                     {"assignees": [BOARD[1]]})
            return result()
        need(role in {"board", "builder", "reviewer"} and set(values) <= {"--add-label", "--remove-label"})
        self.write_scope(role, pr=pr)
        labels = {key: value.split(",") for key, value in values.items()}
        need(all(len(items) <= 8 and all(LABEL.fullmatch(label) for label in items) for items in labels.values()))
        if "--add-label" in labels:
            self.api(role, f"{REPO}/issues/{number}/labels", "POST", {"labels": labels["--add-label"]})
        for label in labels.get("--remove-label", []):
            self.api(role, f"{REPO}/issues/{number}/labels/{label}", "DELETE")
        return result()

    def review_evidence(self, role, pr, attempt, *, human):
        need(self.verifier is not None, "native review verifier unavailable")
        card = attempt["card"]
        evidence, approval = self.verifier.evidence(role)
        need(evidence["status"] == "eligible" and evidence["lane"] == "standard"
             and evidence["openhands_review"] == "required"
             and evidence["repository"] == REPOSITORY.lower()
             and evidence["issue_number"] == int(ISSUE)
             and (evidence["pr_number"], evidence["base_sha"], evidence["head_sha"],
                  evidence["handoff_id"], str(evidence["review_id"]))
             == (pr["number"], self.source["base_sha"], pr["head"]["sha"],
                 card["handoff_id"], str(card["review_id"])), "native handoff or OpenHands review differs")
        if human:
            need(approval["approved"] is True and approval["request"]["head"] == pr["head"]["sha"]
                 and approval["request"]["pr"] == pr["number"]
                 and approval["request"]["repo"] == REPOSITORY.lower(), "native human approval missing")

    def merge(self, role, pr, values):
        need(role == "reviewer" and values.get("--squash") is True
             and values.get("--delete-branch") is True and values.get("--match-head-commit") == pr["head"]["sha"],
             "merge requires native squash form and the exact reviewed head")
        _, _, attempt = self.write_scope(role, pr=pr)
        need(attempt["card"]["review_lane"] == "standard"
             and pr["state"] == "open" and pr["draft"] is False, "PR is not ready for a standard review merge")
        self.review_evidence(role, pr, attempt, human=True)
        subject = text_field(values.get("--subject", pr["title"]), 256)
        need("\n" not in subject and "\r" not in subject)
        body = linked_text(values.get("--body", f"Closes #{ISSUE}"))
        linked_text(subject, required=False)
        linked_text(pr["body"])
        self.verifier.verify_tree(self.source, pr["head"]["sha"], self.branch)
        _, _, current = self.write_scope(role, pr=pr)
        need(current == attempt, "reviewer attempt changed during verification")
        self.review_evidence(role, pr, attempt, human=True)
        self.live_source(role)
        merged = self.api(role, f"{REPO}/pulls/{pr['number']}/merge", "PUT",
                          {"sha": pr["head"]["sha"], "merge_method": "squash",
                           "commit_title": subject, "commit_message": body})
        need(merged["merged"] is True and SHA.fullmatch(merged["sha"]), "GitHub did not confirm the merge")
        ref = "refs/heads/" + self.branch
        try:
            with tempfile.TemporaryDirectory(prefix="merged-", dir=self.root) as path:
                directory = Path(path)
                git(directory, "init", "--bare", "--template=", ".")
                target, auth = self.github.git_target(role, directory)
                git(directory, *auth, "push", "--no-verify",
                    f"--force-with-lease={ref}:{pr['head']['sha']}", "--", target, ":" + ref)
        except (Held, OSError, subprocess.SubprocessError):
            return result(f"merged {merged['sha']}\n", error="Candidate branch cleanup unconfirmed\n")
        return result(f"merged {merged['sha']}\n")

    def push(self, role, branch, head, pack):
        need(role in {"builder", "qa"} and branch == self.branch and SHA.fullmatch(head))
        recovering = None
        if os.path.lexists(self.pending):
            recovering = decode(protected_file(self.pending).read_bytes())
            need((recovering["operation"], recovering.get("role"), recovering.get("branch"),
                  recovering.get("head")) == ("candidate-push", role, branch, head),
                 "previous provider write needs reconciliation")
        pr = self.current_pr(role)
        column, _, attempt = self.write_scope(role, pr=pr, recovering=recovering)
        need(column == ("Building" if role == "builder" else "QA"), "card cannot push in this column")
        need(role != "qa" or pr is not None, "QA requires an existing candidate PR")
        ref = "refs/heads/" + branch
        with tempfile.TemporaryDirectory(prefix="push-", dir=self.root) as path:
            directory = Path(path)
            target, auth = self.github.git_target(role, directory)
            if recovering is not None:
                old = recovering["old"]
                need((old == "" or SHA.fullmatch(old))
                     and recovering == self.push_intent(role, pr, attempt, old, head),
                     "pending candidate push differs from the selected attempt")
                current = candidate_ref(directory, target, ref)
                need(pr is None or pr["head"]["sha"] in {old, head}, "candidate PR conflicts with the pending push")
                if self.reconcile_push(recovering, current):
                    return result(f"Updated {ref} to {head}\n")
            repo = directory / "quarantine.git"
            git(directory, "init", "--bare", "--template=", str(repo))
            git(repo, "index-pack", "--stdin", "--strict", f"--max-input-size={MAX_PACK}", data=pack)
            base = self.source["base_sha"]
            need(git(repo, "rev-parse", "--verify", f"{base}^{{tree}}").strip().decode() == self.source["tree_sha"])
            need(git(repo, "cat-file", "-t", head).strip() == b"commit")
            git(repo, "merge-base", "--is-ancestor", base, head)
            commits = git(repo, "rev-list", "--max-count=129", head, "^" + base).splitlines()
            need(len(commits) <= 128, "candidate push exceeds 128 commits")
            for commit in commits:
                changed = git(repo, "diff-tree", "-r", "-m", "--root", "--no-commit-id", "--name-only",
                              commit.decode(), "--", ".github")
                need(not changed, "candidate cannot introduce GitHub automation changes")
            if pr:
                git(repo, "merge-base", "--is-ancestor", pr["head"]["sha"], head)
            previous = recovering["old"] if recovering is not None else candidate_ref(repo, target, ref)
            if previous:
                git(repo, "merge-base", "--is-ancestor", previous, head)
            if pr:
                need(previous == pr["head"]["sha"], "candidate ref changed since PR read")
            current_column, _, current_attempt = self.write_scope(role, pr=pr, recovering=recovering)
            need(current_column == column and current_attempt == attempt
                 and (pr is not None or self.current_pr(role) is None), "candidate scope changed before push")
            if previous != head:
                if recovering is None:
                    intent = self.push_intent(role, pr, attempt, previous, head)
                    atomic_json(self.pending, intent)
                else:
                    need(candidate_ref(repo, target, ref) == previous, "candidate ref changed during push validation")
                    intent = recovering
                git(repo, *auth, "push", "--no-verify", f"--force-with-lease={ref}:{previous}",
                    "--", target, f"{head}:{ref}")
                need(self.reconcile_push(intent, candidate_ref(repo, target, ref)),
                     "provider did not apply the candidate push")
        return result(f"Updated {ref} to {head}\n")

    def push_intent(self, role, pr, attempt, old, head):
        return {"operation": "candidate-push", "role": role, "branch": self.branch,
                "pr": pr["number"] if pr else None, "attempt": attempt["id"], "assignment": attempt["assignment"],
                "base": self.source["base_sha"], "runtime": self.config["runtime_sha256"],
                "profile": self.config["profile_sha256"], "old": old, "head": head}

    def reconcile_push(self, intent, current):
        old, head = intent["old"], intent["head"]
        need(current in {old, head}, "candidate ref conflicts with the pending push")
        if intent["role"] == "qa":
            path = self.root / (intent["attempt"] + ".push.json")
            saved = decode(protected_file(path).read_bytes()) if os.path.lexists(path) else None
            if saved == intent:
                need(current == head, "candidate ref moved after its QA push was witnessed")
            else:
                need(saved is None or (saved["pr"], saved["base"], saved["head"]) ==
                     (intent["pr"], intent["base"], old), "pending push conflicts with the QA witness")
                if current == head:
                    atomic_json(path, intent)
        if current != head:
            return False
        clear_intent(self.pending)
        return True

    def request(self, role, request, sock, deadline):
        need(isinstance(request, dict) and "op" in request)
        if request["op"] == "gh":
            need(set(request) in ({"op", "argv"}, {"op", "argv", "input"}))
            argv = request["argv"]
            need(isinstance(argv, list) and 0 < len(argv) <= 64
                 and all(isinstance(arg, str) and "\0" not in arg for arg in argv))
            need(not receive_eof(sock, deadline), "unexpected socket request data")
            return self.github_command(role, argv, request.get("input"))
        need(request["op"] == "push" and set(request) == {"op", "branch", "head", "size"})
        size = request["size"]
        need(role in {"builder", "qa"} and type(size) is int and 12 <= size <= MAX_PACK
             and request["branch"] == self.branch and SHA.fullmatch(request["head"]))
        need(self.config["writes_enabled"] is True, "live writes are disabled")
        pack = receive(sock, size, deadline)
        need(pack.startswith(b"PACK") and not receive_eof(sock, deadline), "invalid socket pack")
        return self.push(role, request["branch"], request["head"], pack)


def git(cwd, *args, data=None, timeout=20):
    return bounded_run([GIT, *GIT_OPTIONS, *args], cwd, GIT_ENV, data, timeout=timeout,
                       disk_limit=MAX_PACK * 2, address_limit=1024 * 1024 * 1024)


def candidate_ref(cwd, target, ref):
    remote = git(cwd, "ls-remote", "--refs", "--", target, ref).decode().strip()
    if not remote:
        return ""
    head, advertised = remote.split("\t")
    need(SHA.fullmatch(head) and advertised == ref, "candidate ref advertisement differs")
    return head


def atomic_json(path, value):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        temp.write(json.dumps(value).encode())
        temp.flush()
        os.fsync(temp.fileno())
    Path(temp.name).replace(path)
    sync_directory(path.parent)


def clear_intent(path):
    path.unlink()
    sync_directory(path.parent)


def sync_directory(directory):
    fd = os.open(directory, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def linked_text(body, required=True):
    text_field(body)
    references = re.findall(r"\b(?:clos(?:e[sd]?|ing)|fix(?:e[sd]|ing)?|resolv(?:e[sd]?|ing))\s*[:]?\s*"
                            r"(?:(?:https?://[^\s<>)]+)|(?:[\w.-]+/[\w.-]+)?#[0-9]+)", body, re.I)
    links = [re.sub(r"^\w+\s*:?\s*", "", ref).casefold() for ref in references]
    allowed = {f"#{ISSUE}", f"{REPOSITORY.lower()}#{ISSUE}",
               f"https://github.com/{REPOSITORY.lower()}/issues/{ISSUE}"}
    need(set(links) <= allowed and (links or not required), "closing references differ from the selected issue")
    return body


def receive_eof(sock, deadline):
    remaining = deadline - time.monotonic()
    need(remaining > 0, "socket request expired")
    sock.settimeout(remaining)
    return sock.recv(1)


CLI_FIELDS = {
    "repo": {"id", "name", "nameWithOwner", "owner", "defaultBranchRef", "viewerPermission", "url", "visibility"},
    "issue": {"number", "title", "body", "url", "state", "stateReason", "labels", "comments",
              "assignees", "author", "closedAt"},
    "pr": {"number", "title", "body", "url", "state", "headRefName", "headRefOid", "baseRefName", "baseRefOid",
           "labels", "files", "additions", "deletions", "changedFiles", "mergeCommit", "comments", "reviews",
           "reviewDecision", "mergeable", "mergeStateStatus", "isDraft", "statusCheckRollup", "closingIssuesReferences"},
}
CHECK_FIELDS = {"name", "state", "bucket", "link", "workflow", "description", "startedAt", "completedAt", "event"}
CLI_OPTIONS = {
    ("repo", "view"): ({"--json"}, set()),
    ("issue", "view"): ({"--json"}, set()),
    ("pr", "view"): ({"--json"}, set()),
    ("pr", "diff"): (set(), set()),
    ("pr", "checks"): ({"--json"}, {"--required"}),
    ("pr", "list"): ({"--state", "--limit", "--json"}, set()),
    ("issue", "list"): ({"--state", "--limit", "--json"}, set()),
    ("pr", "create"): ({"--head", "--base", "--title", "--body"}, {"--draft"}),
    ("issue", "comment"): ({"--body"}, set()),
    ("pr", "comment"): ({"--body"}, set()),
    ("issue", "close"): (set(), set()),
    ("pr", "ready"): (set(), set()),
    ("pr", "merge"): ({"--subject", "--body", "--match-head-commit"}, {"--squash", "--delete-branch"}),
    ("pr", "edit"): ({"--body", "--add-label", "--remove-label"}, set()),
    ("issue", "edit"): ({"--add-label", "--remove-label", "--add-assignee", "--remove-assignee"}, set()),
}
LIST_FIELDS = {("pr", "merged"): "number,title,body,url",
               ("pr", "open"): "number,title,body,url,headRefName,files",
               ("issue", "closed"): "number,title,body,stateReason"}


def verify_release(config):
    runtime = config_dir(Path(config["runtime"]))
    manifest_path = runtime / "manifest.json"
    need(digest(manifest_path) == config["runtime_sha256"], "native runtime pin differs")
    runtime_manifest = decode(manifest_path.read_bytes())
    need(runtime_manifest["source_manifest_sha256"] == NATIVE_HASH, "native manifest source differs")
    files = runtime_manifest["files"]
    template = "broker/clients/broker.example.json"
    need({"native_evidence.py", template} <= files.keys() and "bin/gh" not in files
         and not (runtime / "bin/gh").exists(), "native evidence runtime is incomplete or shadows the provider")
    for relative, fingerprint in files.items():
        path = runtime / relative
        need(not Path(relative).is_absolute() and path.is_relative_to(runtime)
             and ".." not in Path(relative).parts
             and path.stat().st_mode & 0o777 == fingerprint["mode"]
             and digest(path, private=True) == fingerprint["sha256"], "native runtime file pin differs")
    installed = {str(path.relative_to(runtime)) for path in runtime.rglob("*")
                 if path.is_symlink() or not path.is_dir()}
    need(installed == files.keys() | {"manifest.json"}, "unexpected files in native runtime")
    need(config["branch"] == decode((runtime / template).read_bytes())["branch"],
         "broker branch differs from the verified release")
    profile = Path(config["profile"])
    need(digest(profile) == config["profile_sha256"], "native profile pin differs")
    data = decode(profile.read_bytes())
    need(data["repo"]["remote"] == REMOTE and data["base_branch"] == BASE
         and data["project"] == {"owner": OWNER, "number": 5, "title": "SRIF observability"}
         and data["human_approves_merge"] is True and data["merge_policy"] == {"default": "human"}
         and data["openhands_review"] == "required" and data["openhands_review_label"] == "openhands-review"
         and data["bot_identity"] == BOARD[1]
         and data["qa_handoff_author_id"] == data["openhands_review_author_id"] == PUBLISHER[0]
         and data["verify_commands"] == ["PYTHONPATH=src:. python3 -m unittest discover -s tests -v"]
         and not data.get("migrations", {}).get("allowed_envs"), "native profile gates differ")


class NativeVerifier:
    def __init__(self, config, backend):
        self.config, self.backend = config, backend

    def evidence(self, role):
        verify_release(self.config)
        env = self.backend.env()
        with tempfile.TemporaryDirectory(prefix="evidence-", dir=self.backend.root) as temporary:
            scratch = Path(temporary)
            env.update(SB_GITHUB_HALT_FILE=str(scratch / "halt.json"),
                       SB_CARD_CACHE_DIR=str(scratch / "cache"), PYTHONDONTWRITEBYTECODE="1",
                       SB_GITHUB_READ_STRICT="1")
            provider = Path(PROVIDERS[role])
            need(digest(provider) == self.config["provider_sha256"][role], "native evidence provider pin changed")
            env["PATH"] = f"{provider.parent}:/usr/bin:/bin"
            output = bounded_run(["/usr/bin/python3", "-I", "-B",
                                  str(Path(self.config["runtime"]) / "native_evidence.py"),
                                  "review", self.config["profile"], ISSUE, "Review"],
                                 scratch, env, timeout=65).decode()
        evidence, approval = map(decode, output.splitlines())
        return evidence, approval

    def verify_tree(self, source, head, branch):
        with tempfile.TemporaryDirectory(prefix="verify-", dir=self.backend.root) as temporary:
            scratch = Path(temporary)
            repo = scratch / "proof.git"
            git(scratch, "init", "--bare", "--template=", str(repo))
            git(repo, "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
                "fetch", "--no-tags", "--", REMOTE, f"refs/heads/{BASE}:refs/heads/base",
                f"refs/heads/{branch}:refs/heads/candidate", timeout=30)
            need(git(repo, "rev-parse", "refs/heads/base", "refs/heads/base^{tree}",
                     "refs/heads/candidate").decode().splitlines()
                 == [source["base_sha"], source["tree_sha"], head], "base or head moved before verification")
            self.verify_checkout(repo, head, source["base_sha"], scratch)

    @staticmethod
    def verify_checkout(repo, head, base, scratch):
        script = """git clone --no-local --no-checkout -- /input /tmp/repo
cd /tmp/repo
git checkout --detach "$1"
git -c user.name=RoleBroker -c user.email=role-broker@localhost merge --no-edit "$2"
PYTHONPATH=src:. python3 -m unittest discover -s tests -v
"""
        sandbox = ["/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
                   "--ro-bind", "/usr", "/usr", "--tmpfs", "/usr/local", "--symlink", "usr/bin", "/bin",
                   "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
                   "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--ro-bind", str(repo), "/input",
                   "--setenv", "HOME", "/tmp", "--setenv", "PATH", "/usr/bin:/bin",
                   "--setenv", "GIT_CONFIG_NOSYSTEM", "1", "--setenv", "GIT_CONFIG_GLOBAL", "/dev/null",
                   "--setenv", "GIT_CONFIG_COUNT", "1", "--setenv", "GIT_CONFIG_KEY_0", "core.hooksPath",
                   "--setenv", "GIT_CONFIG_VALUE_0", "/dev/null", "--chdir", "/tmp",
                   "--", "/bin/sh", "-eu", "-c", script, "native-proof", head, base]
        bounded_run(sandbox, scratch, SYSTEM_ENV, timeout=105, disk_limit=MAX_PACK * 2)


def socket_inode(path):
    info = path.lstat()
    need(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid(),
         "broker socket entry has unexpected type or owner")
    return info.st_dev, info.st_ino


def reclaim_sockets(sockets):
    stale = {}
    for role in ROLES:
        path = sockets / f"{role}.sock"
        try:
            inode = socket_inode(path)
        except FileNotFoundError:
            continue
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            probe.settimeout(0.2)
            try:
                probe.connect(str(path))
            except OSError as error:
                need(error.errno == errno.ECONNREFUSED, "broker socket may still be live")
            else:
                raise Held("broker socket already has a live listener")
        # Linux also lists bound sockets during a legacy broker's bind/listen window.
        entries = (line.split(maxsplit=7) for line in Path("/proc/net/unix").read_bytes().splitlines()[1:])
        need(not any(len(row) == 8 and row[7] == os.fsencode(path) for row in entries),
             "broker socket is still bound")
        stale[path] = inode
    for path, inode in stale.items():
        need(socket_inode(path) == inode, "broker socket changed during startup")
        path.unlink()


def serve(broker, sockets):
    config_dir(broker.root)
    config_dir(sockets)
    fd = os.open(broker.root / "broker.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        lock = os.fstat(fd)
        need(stat.S_ISREG(lock.st_mode) and lock.st_uid == os.getuid() and stat.S_IMODE(lock.st_mode) == 0o600,
             "broker lock has unexpected type, owner or mode")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        reclaim_sockets(sockets)
        serve_roles(broker, sockets)
    finally:
        os.close(fd)


def serve_roles(broker, sockets):
    with selectors.DefaultSelector() as selector:
        active = []
        try:
            for role in ROLES:
                path = sockets / f"{role}.sock"
                listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    listener.bind(str(path))
                    active.append((listener, path, socket_inode(path)))
                    path.chmod(0o600)
                    listener.listen(8)
                    selector.register(listener, selectors.EVENT_READ, role)
                except BaseException:
                    listener.close()
                    raise
            while True:
                for key, _ in selector.select():
                    conn, _ = key.fileobj.accept()
                    with conn:
                        handle(broker, key.data, conn)
        finally:
            for listener, path, inode in active:
                listener.close()
                try:
                    if socket_inode(path) == inode:
                        path.unlink()
                except FileNotFoundError:
                    pass


def handle(broker, role, conn):
    deadline = time.monotonic() + 8
    try:
        value = decode(read_frame(conn, MAX_TEXT, deadline))
        response = broker.request(role, value, conn, deadline)
    except Held as error:
        response = result(code=75, error=f"Role broker held: {error}\n")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError,
            RecursionError, subprocess.SubprocessError):
        response = result(code=75, error="Role broker held: invalid request or provider result\n")
    try:
        conn.settimeout(3)
        send_frame(conn, response)
    except OSError:
        pass


def config_dir(path):
    need(path.is_absolute() and path.resolve() == path and path.is_dir()
         and path.stat().st_uid == os.getuid() and stat.S_IMODE(path.stat().st_mode) == 0o700,
         "broker directory needs mode 0700 and the service UID")
    return path


def configuration(path):
    data = decode(protected_file(path).read_bytes())
    need(set(data) == {"writes_enabled", "branch", "source", "runtime", "runtime_sha256",
                       "profile", "profile_sha256", "attempts_dir", "provider_sha256"}
         and type(data["writes_enabled"]) is bool
         and set(data["provider_sha256"]) == set(ROLES)
         and all(re.fullmatch(r"[0-9a-f]{64}", value) for value in data["provider_sha256"].values())
         and Path(data["attempts_dir"]) == SOCKETS.parents[1] / "issue-11",
         "invalid pinned broker config")
    need(all(data["provider_sha256"][role] == data["provider_sha256"][group]
             for role, group in (("builder", "board"), ("reviewer", "board"), ("openhands", "qa"))))
    verify_release(data)
    return data


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--config", required=True, type=Path)
    options = args.parse_args()
    config = configuration(options.config)
    root = config_dir(SOCKETS.parent)
    sockets = config_dir(SOCKETS)
    backend = LiveGitHub(config, root)
    broker = Broker(config, root, backend, verifier=NativeVerifier(config, backend))

    def terminate(*_):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, terminate)
    serve(broker, sockets)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (OSError, ValueError, AttributeError, KeyError, TypeError, subprocess.SubprocessError):
        print("Role broker held: startup configuration or socket unavailable", file=sys.stderr)
        sys.exit(75)
