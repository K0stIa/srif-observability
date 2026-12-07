"""Reconcile one SRIF observability card on its dedicated Super Board profile."""
import argparse
from contextlib import contextmanager
import fcntl
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

if __name__ == "__main__" and "VERIFIED_BINDING" not in globals():
    print("Super Board held: use the configured launch entry point", file=sys.stderr)
    sys.exit(75)

sys.dont_write_bytecode = True
from launch import fingerprint
from lane_exec import CODEX_FILES, SYSTEM_PATH, prepare
from qa_transfer import save, transfer_command

RUNTIME = Path(__file__).resolve().parent
BIN = RUNTIME / "bin"
HOME = Path.home()
SLUG = "srif-observability"
CONFIG = HOME / ".config/super-board" / SLUG
STATE = HOME / ".local/state/super-board" / SLUG
RELEASES = HOME / ".local/share/srif-observability-pipeline"
CONTROLLER = HOME / "workspace/srif-observability-pipeline"
SHA = re.compile(r"[a-f0-9]{40}")
PROJECT_QUERY = """query InfraProject($owner:String!, $number:Int!, $item:ID!) {
  viewer { login databaseId }
  user(login:$owner) { projectV2(number:$number) {
    id title public closed viewerCanUpdate
    repositories(first:2) { nodes { id nameWithOwner } pageInfo { hasNextPage } }
  } }
  node(id:$item) { ... on ProjectV2Item {
    id isArchived project { id }
    content { ... on Issue { id number repository { id nameWithOwner } } }
    fieldValueByName(name:"Status") { ... on ProjectV2ItemFieldSingleSelectValue { name } }
  } }
}"""


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def read_json(path):
    return json.loads(path.read_text())


def clean_env(environ):
    keys = {"USER", "LOGNAME", "LANG", "TERM"}
    return {key: value for key, value in environ.items() if key in keys or key.startswith("LC_")}


def board_env(prefix, state, repo):
    return dict(clean_env(os.environ), HOME=str(HOME), PATH=f"{prefix}:{SYSTEM_PATH}",
                GH_HOST="github.com", GH_REPO=repo, GH_PROMPT_DISABLED="1",
                GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0="core.excludesFile",
                GIT_CONFIG_VALUE_0=str(CONFIG / "git-excludes"), GIT_CONFIG_KEY_1="core.hooksPath",
                GIT_CONFIG_VALUE_1="/dev/null", GIT_TERMINAL_PROMPT="0",
                PYTHONDONTWRITEBYTECODE="1", SB_REPO_PATH=str(CONTROLLER),
                SB_GITHUB_HALT_FILE=str(state / "github-halt.json"),
                SB_CARD_CACHE_DIR=str(state / "cache"), SUPER_BOARD_HOST="codex")


def load_native():
    spec = importlib.util.spec_from_file_location("native_dispatch", BIN / "super-board-dispatch.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def installed():
    require(CONFIG.resolve() == CONFIG and STATE.resolve() == STATE, "unexpected config or state path")
    binding = globals().get("VERIFIED_BINDING")
    require(binding is not None, "use the configured launch entry point")
    require(binding == read_json(CONFIG / "binding.json")
            and (binding["runtime"], binding["state"]) == (str(RUNTIME), str(STATE))
            and RUNTIME.parent == RELEASES, "binding belongs to a different installation")
    profile = CONFIG / "profile.json"
    require(fingerprint(profile)["sha256"] == binding["profile_sha256"], "profile digest changed")
    excludes = CONFIG / "git-excludes"
    require(not excludes.is_symlink() and excludes.read_bytes() == b"/.claude/\n", "git excludes changed")
    scope = read_json(RUNTIME / "scope.json")
    config = read_json(profile)
    require(
        (config["repo"], config["project"], config["base_branch"], config["bot_identity"])
        == ({"path": str(CONTROLLER), "remote": "https://github.com/" + scope["repository"]},
            {"owner": scope["board_login"], "number": scope["project_number"],
             "title": scope["project_title"]}, scope["base_ref"], scope["board_login"])
        and config["timezone"] == "Europe/Kiev"
        and config["human_approves_merge"] is True and config["merge_policy"] == {"default": "human"}
        and config["openhands_review"] == "required"
        and config["openhands_review_label"] == "openhands-review"
        and config["qa_handoff_author_id"] == config["openhands_review_author_id"] == scope["publisher_id"]
        and scope["publisher_id"] != scope["board_id"], "profile changes the pinned identity or gates")
    return binding, profile, scope


def git(board, *args):
    return board.cmd(["git", *args], capture=True).strip()


def board_identity(board, scope):
    user = board.read("user")
    require((user["id"], user["login"].casefold()) == (scope["board_id"], scope["board_login"].casefold()),
            "board caller login or numeric ID differs")
    repo = board.read("repos/" + scope["repository"])
    require((repo["id"], repo["node_id"], repo["full_name"], repo["default_branch"])
            == (scope["repository_id"], scope["repository_node"], scope["repository"], scope["base_ref"])
            and repo["permissions"]["push"] is True, "repository or board caller access differs")
    data = board.read("graphql", "-f", "query=" + PROJECT_QUERY,
                      "-f", "owner=" + scope["board_login"], "-F", f"number={scope['project_number']}",
                      "-f", "item=" + scope["item_node"])["data"]
    project = data["user"]["projectV2"]
    item = data["node"]
    link = {"id": scope["repository_node"], "nameWithOwner": scope["repository"]}
    require(data["viewer"]["databaseId"] == scope["board_id"] and project["id"] == scope["project_node"]
            and project["title"] == scope["project_title"] and project["viewerCanUpdate"] is True
            and project["closed"] is False and project["public"] is False
            and project["repositories"] == {"nodes": [link], "pageInfo": {"hasNextPage": False}},
            "private linked project or write authority differs")
    require(item["id"] == scope["item_node"] and item["project"]["id"] == scope["project_node"]
            and item["isArchived"] is False
            and item["content"] == {"id": scope["issue_node"], "number": scope["issue_number"], "repository": link},
            "project item identity differs")
    issue = board.issue_state(scope["issue_number"])
    require(issue["node_id"] == scope["issue_node"] and "pull_request" not in issue
            and f"Linear: {scope['linear_url']}" in issue["body"].splitlines()
            and f"Linear issue UUID: {scope['linear_uuid']}" in issue["body"].splitlines(),
            "issue or Linear mapping differs")
    return item["fieldValueByName"]["name"]


def revision(board, scope):
    root = git(board, "rev-parse", "--show-toplevel")
    require(root == str(CONTROLLER) and git(board, "remote", "get-url", "origin") == board.config["repo"]["remote"]
            and git(board, "remote", "get-url", "--push", "origin") == board.config["repo"]["remote"]
            and git(board, "symbolic-ref", "--short", "HEAD") == scope["base_ref"]
            and git(board, "status", "--porcelain") == "", "controller checkout identity or cleanliness differs")
    require(git(board, "config", "user.name") == scope["board_login"]
            and git(board, "config", "user.email").casefold()
            == f"{scope['board_id']}+{scope['board_login']}@users.noreply.github.com".casefold(),
            "controller git identity differs from the configured board caller")
    branch = board.read(f"repos/{scope['repository']}/branches/{scope['base_ref']}")
    base = branch["commit"]["sha"]
    require(branch["name"] == scope["base_ref"] and SHA.fullmatch(base)
            and git(board, "rev-parse", "HEAD", "refs/remotes/origin/" + scope["base_ref"]).splitlines() == [base, base],
            "controller does not match current remote base")
    tree = git(board, "rev-parse", "HEAD^{tree}")
    require(tree == branch["commit"]["commit"]["tree"]["sha"], "controller tree differs from remote base")
    return {"base_sha": base, "tree_sha": tree}


def pinned_executables(directory, pins, expected):
    require(directory.resolve() == directory and set(pins) == expected
            and {path.name for path in directory.iterdir()} == expected,
            "unexpected executable set at " + str(directory))
    for name, digest in pins.items():
        path = directory / name
        require(fingerprint(path)["sha256"] == digest and os.access(path, os.X_OK),
                f"unverified executable: {path}")
    return directory


def authenticated_client(board, name, activation, actor, *, project=None, write=False):
    repo = board.scope["repository"]
    paths = pinned_executables(CONFIG / "clients" / name, activation["clients"][name], {"gh", "git"})
    env = board_env(paths, STATE / "native/worker", repo)
    if name != "board":
        env.update(HOME="/nonexistent", GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")

    def api(*args):
        return json.loads(subprocess.run([str(paths / "gh"), "api", *args], env=env, cwd=CONFIG,
                                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                         check=True, text=True, timeout=30).stdout)

    identity = api("user")
    require((identity["id"], identity["login"].casefold()) == (actor[0], actor[1].casefold()),
            f"{name} authenticated the wrong GitHub actor")
    data = api(f"repos/{repo}")
    permission = "push" if write else "pull"
    require(data["id"] == board.scope["repository_id"] and data["permissions"][permission] is True,
            f"{name} has no verified {permission} access to the target repository")
    if project:
        data = api("graphql", "-f", "query=" + PROJECT_QUERY, "-f", "owner=" + board.scope["board_login"],
                   "-F", f"number={board.scope['project_number']}", "-f", "item=" + board.scope["item_node"])
        project_data = data["data"]
        visible = project_data["user"]["projectV2"]
        require(project_data["viewer"]["databaseId"] == actor[0]
                and visible["id"] == board.scope["project_node"]
                and (project != "write" or visible["viewerCanUpdate"] is True)
                and project_data["node"]["id"] == board.scope["item_node"],
                f"{name} cannot access the dedicated project/item")
    return paths


def activation_binding(binding):
    activation = CONFIG / "activation.json"
    require(activation.is_file() and not activation.is_symlink(),
            "activation binding absent; infra profile remains inactive")
    data = read_json(activation)
    require(all(data[name] == binding[name] for name in ("runtime_sha256", "profile_sha256")),
            "activation binding has stale profile or runtime identity")
    return data


def execution_envs(board, activation, current):
    require(activation["source"] == current, "activation binding has stale source identity")
    tun = Path("/dev/net/tun")
    require(tun.is_char_device() and os.access(tun, os.R_OK | os.W_OK),
            "private candidate networking requires access to /dev/net/tun")
    scope = board.scope
    board_actor = scope["board_id"], scope["board_login"]
    publisher = scope["publisher_id"], scope["publisher_login"]
    paths = {role: authenticated_client(board, name, activation, actor, project=project, write=True)
             for role, name, actor, project in (("build", "builder", board_actor, "write"),
                                               ("review", "reviewer", board_actor, "write"),
                                               ("qa", "qa", publisher, "read"))}
    authenticated_client(board, "openhands", activation, publisher)
    require(activation["qualification"] == {"lane_clients": True, "openhands_subscription": True},
            "scoped lane clients and OpenHands subscription require operator qualification")
    codex = pinned_executables(CONFIG / "codex/bin", activation["codex"], CODEX_FILES)
    auth = CONFIG / "codex/auth.json"
    require(auth.resolve() == auth and auth.is_file() and auth.stat().st_mode & 0o077 == 0,
            "dedicated Codex model authentication is missing or redirected")
    return {"clients": paths, "codex": codex, "auth": auth}


def native_paths(board):
    root = board.cwd / ".claude"
    for path, expected in ((root / "bin", BIN), (root / "skills", RUNTIME / "skills"),
                           (root / "super-board", STATE / "native")):
        require(path.is_symlink() and path.resolve(strict=True) == expected,
                f"controller must link {path.name} to the dedicated release/state")


@contextmanager
def exclusion(board):
    # The native Workflow runner excludes other owners by marker existence.
    with (STATE / "dispatch.lock").open("a") as held:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        directory = STATE / "native/inflight"
        directory.mkdir(mode=0o700, exist_ok=True)
        marker = directory / "workflow-wave.lock"
        witness = f"infra-dispatch={STATE}\n"
        board.lock = marker
        if marker.exists():
            require(not marker.is_symlink() and marker.read_text() == witness,
                    "a native workflow owns the exclusion marker")
        else:
            with marker.open("x") as stream:
                stream.write(witness)
        board.lock_inode = marker.stat().st_ino
        try:
            board.live_exclusion()
            board.checkpoint()
            yield held.fileno()
        finally:
            if board.owns_lock():
                marker.unlink()


def result_status(board, issue, column, reason):
    print(json.dumps({"issue_number": issue, "column": column, "status": reason}), flush=True)


def planner(board, row):
    with tempfile.TemporaryDirectory() as temporary:
        payload = Path(temporary) / "items.json"
        save(payload, {"items": [row]})
        return json.loads(board.cmd(["bash", str(BIN / "super-board-wave-plan.sh"),
                                     "--config", str(board.path), "--items", str(payload), "--uncapped"],
                                    capture=True))


def rebuild_round(board, issue):
    labels = board.issue_state(issue)["labels"]
    rounds = [label["name"] for label in labels if label["name"].startswith("loop:rebuild-")]
    require(len(rounds) <= 1 and all(re.fullmatch(r"loop:rebuild-[1-9][0-9]*", value) for value in rounds),
            "rebuild round is ambiguous")
    return next(iter(rounds), None)


def review_evidence(board, issue, column):
    output = board.cmd([sys.executable, str(RUNTIME / "native_evidence.py"), "review",
                        str(board.path), str(issue), column], capture=True)
    evidence, approval = map(json.loads, output.splitlines())
    receipt = None
    if approval["approved"]:
        receipt = {key: approval[key] for key in ("request", "requestId", "approvalId", "approver")}
    return evidence, receipt


def reviewer_bounced(attempt, card, handoff):
    previous = attempt["card"]
    outcome = attempt.get("outcome", {})
    round_label = card["rebuild_round"]
    prior_round = previous["rebuild_round"]
    return (attempt["phase"] == "settled" and previous["lane"] == "review"
            and outcome.get("finalStatus") == "bounced" and outcome.get("column") == "QA"
            and round_label is not None and outcome.get("rebuild_round") == round_label
            and int(round_label.rsplit("-", 1)[1]) > (int(prior_round.rsplit("-", 1)[1]) if prior_round else 0)
            and handoff["handoff_id"] == previous["handoff_id"]
            and all(previous[key] == card[key] for key in ("number", "pr_number", "base_sha", "head_sha", "head_tree")))


def plan_card(board, issue, row, source, attempts=()):
    plan = planner(board, row)
    column = row["status"]
    if plan["cards"]:
        card, = plan["cards"]
    elif column == "Blocked" and any(item["number"] == issue for item in plan["resume"]):
        card = {"number": issue, "status": column, "lane": "review", "labels": []}
    elif column == "QA" and any(item["issue_number"] == issue for item in plan.get("reviewHandoffWaiting", [])):
        card = {"number": issue, "status": column, "lane": "qa", "labels": []}
    else:
        return None

    require(card["number"] == issue and card["status"] == column, "native planner scope differs")
    base = source["base_sha"]
    card.update(base_sha=base, rebuild_round=rebuild_round(board, issue))
    if card["lane"] == "build":
        require(column == "Ready" and "qa" not in card["labels"], "invalid Builder assignment")
        return card

    if card["lane"] == "review":
        require(column in {"Review", "Blocked"}, "invalid Reviewer assignment")
        handoff, approval = review_evidence(board, issue, column)
        if (handoff["status"] != "eligible" or handoff["openhands_review"] != "required"
                or handoff["lane"] not in {"standard", "triage"} or not handoff["review_id"]):
            return None
        if column == "Blocked" and (approval is None or handoff["lane"] != "standard"):
            return None
        card.update(handoff_id=handoff["handoff_id"], review_id=handoff["review_id"],
                    review_lane=handoff["lane"], approval=approval)
    else:
        require(card["lane"] == "qa" and column == "QA", "invalid QA assignment")
        handoff = board.handoff(issue)

    require(handoff["repository"] == board.repo and handoff["issue_number"] == issue
            and handoff["base_sha"] == base and SHA.fullmatch(handoff["head_sha"])
            and type(handoff["pr_number"]) is int and handoff["pr_number"] > 0,
            "native handoff scope does not match the current source")
    card.update(head_sha=handoff["head_sha"], pr_number=handoff["pr_number"])
    commit = board.read(f"repos/{board.repo}/git/commits/{card['head_sha']}")
    require(commit["sha"] == card["head_sha"] and SHA.fullmatch(commit["tree"]["sha"]),
            "PR head tree is unverified")
    card["head_tree"] = commit["tree"]["sha"]
    if card["lane"] == "qa":
        if handoff["reason"] not in {"missing_handoff", "handoff_scope_changed"}:
            if (handoff["status"] != "eligible"
                    or not any(reviewer_bounced(attempt, card, handoff) for attempt in attempts)):
                return None
            card["prior_qa_handoff"] = handoff["handoff_id"]
        else:
            require(board.has_current_builder(issue, card["pr_number"], card["head_sha"]),
                    "QA needs the authenticated current-head Builder report")
    return card


def native_outcome(path, card, terminal):
    result = read_json(path)
    rows = result["cards"]
    require(result["halted"] is False and len(rows) == 1
            and (rows[0]["number"], rows[0]["lastLane"]) == (card["number"], card["lane"])
            and rows[0]["finalStatus"] in terminal, "native wave result needs reconciliation")
    return rows[0]


def merged_evidence(board, card):
    if card["lane"] != "review" or card["review_lane"] != "standard":
        return None
    pr = board.read(f"repos/{board.repo}/pulls/{card['pr_number']}")
    if pr["merged"] is not True:
        return None
    merge = pr["merge_commit_sha"]
    scope = board.scope
    require(pr["number"] == card["pr_number"] and pr["head"]["sha"] == card["head_sha"]
            and pr["head"]["repo"]["id"] == pr["base"]["repo"]["id"] == scope["repository_id"]
            and pr["base"]["ref"] == scope["base_ref"] and SHA.fullmatch(merge), "Done lacks an exact merged PR")
    comparison = board.read(f"repos/{board.repo}/compare/{merge}...{scope['base_ref']}")
    require(comparison["status"] in {"identical", "ahead"}
            and comparison["merge_base_commit"]["sha"] == merge, "merged commit is absent from the base branch")
    return {"pr_number": card["pr_number"], "head_sha": card["head_sha"], "merge_sha": merge}


def owned_assignment(board, issue, actor, stored):
    return (board.assignees(issue) == [actor]
            and board.assignment_matches(issue, actor, stored, board.assignment_event(issue, actor)))


def finalize_merge(board, record, path, column, merged):
    issue, actor = board.scope["issue_number"], board.scope["board_id"]
    outcome = {"column": "Done", "merged": merged}
    require(record.get("merged_pr", merged) == merged, "merged PR evidence changed")
    record["merged_pr"] = merged

    def write_once(step, command):
        require(record.get("merge_step") != step, f"merge recovery {step} remains uncertain")
        board.checkpoint()
        require(board.column(issue) == "Review" and owned_assignment(board, issue, actor, record["assignment"]),
                "merged card changed before finalization")
        record["merge_step"] = step
        save(path, record)
        board.cmd(command)

    if board.issue_state(issue)["state"] == "open":
        require(column == "Review" and record.get("merge_step") != "move", "merged issue must be closed before Done")
        write_once("close", ["gh", "issue", "close", str(issue), "--repo", board.repo])
    require(board.issue_state(issue)["state"] == "closed", "merged issue closure remains uncertain")
    if column == "Review":
        write_once("move", [*board.card, "move-once", str(issue), "Done"])
        require(board.column(issue) == "Done", "merged card move remains uncertain")
    return outcome


def finish(board, record, path, native):
    issue = board.scope["issue_number"]
    actor = board.scope["board_id"]
    card = record["card"]
    phase = record["phase"]
    assigned = board.assignees(issue)
    if assigned:
        require(owned_assignment(board, issue, actor, record["assignment"]),
                "assignment no longer belongs to this attempt")
    if phase == "preflight":
        require(record["started"] is False, "preflight journal has ambiguous launch state")
        record["outcome"] = {"column": board.column(issue), "finalStatus": "unlaunched"}
    if phase == "launching":
        require(assigned, "assignment no longer belongs to this attempt")
        column = board.column(issue)
        folder = path.parent
        if card["lane"] == "qa" and (folder / "qa.json").is_file():
            qa = read_json(folder / "qa.json")
            expected = "Ready" if qa["status"] == "bounced" else "Review"
            require(column in {"QA", expected}, "unexpected QA recovery column")
            command = transfer_command(BIN, board.path, issue, qa, card)
            if qa["status"] == "advanced" and "qa_run_id" in card:
                board.cmd([sys.executable, str(RUNTIME / "native_evidence.py"), "qa-run", str(board.path),
                           str(issue), str(card["pr_number"]), qa["qaReceipt"]["handoff_id"], card["qa_run_id"]])
            board.checkpoint()
            require(owned_assignment(board, issue, actor, record["assignment"]), "QA transfer claim changed")
            board.cmd(command)
            require(board.column(issue) == expected, "native QA board transfer remains uncertain")
            outcome = {"finalStatus": qa["status"], "column": expected, "qa": qa}
        elif column in {"Review", "Done"} and (merged := merged_evidence(board, card)):
            outcome = finalize_merge(board, record, path, column, merged)
        else:
            require((folder / "wave.json").is_file(), "launch outcome unknown; preserve the claim and reconcile")
            outcome = native_outcome(folder / "wave.json", card, native.TERMINAL)
            require(outcome["column"] == column and column != "Done",
                    "native wave outcome differs from the board or lacks verified merge evidence")
            require(card["lane"] != "qa" or outcome["finalStatus"] not in {"advanced", "bounced"},
                    "QA wave is missing its native transfer receipt")
            if card["lane"] == "review" and outcome["finalStatus"] == "bounced" and column == "QA":
                outcome["rebuild_round"] = rebuild_round(board, issue)
        record.update(phase="releasing", outcome=outcome)
        save(path, record)

    if assigned:
        require(record["phase"] != "release-pending", "claim release outcome ambiguous")
        board.checkpoint()
        require(owned_assignment(board, issue, actor, record["assignment"]), "claim changed before release")
        record.update(phase="release-pending")
        save(path, record)
        board.edit_claim(issue, "--remove-assignee")
        require(not board.assignees(issue), "claim release unconfirmed")
    record.update(phase="settled")
    save(path, record)


def journal_scope_matches(record, scope, terminal):
    revision_keys = {"base_sha", "tree_sha"} if "source" not in record else set()
    stored = {key: value for key, value in record["scope"].items() if key not in revision_keys}
    if stored == scope:
        return True
    release_keys = {"profile_sha256", "runtime_sha256"}
    return (record["phase"] == terminal
            and all(re.fullmatch(r"[0-9a-f]{64}", stored.get(key, "")) for key in release_keys)
            and {key: value for key, value in stored.items() if key not in release_keys}
            == {key: value for key, value in scope.items() if key not in release_keys})


def attempts_for(root, scope):
    attempts = []
    for path in sorted(root.glob("run-*/attempt.json")):
        record = read_json(path)
        require(journal_scope_matches(record, scope, "settled") and record.get("id", path.parent.name) == path.parent.name,
                "journal belongs to another profile or run")
        source = record.get("source", record["scope"])
        card = record["card"]
        require(card["number"] == scope["issue_number"] and card["base_sha"] == source["base_sha"]
                and all(SHA.fullmatch(source[key]) for key in ("base_sha", "tree_sha")),
                "journal has invalid card or attempt source")
        attempts.append((path, record))
    return attempts


def recover(board, attempts, native):
    pending = [(path, record) for path, record in attempts if record["phase"] != "settled"]
    require(len(pending) <= 1, "multiple unfinished attempts require reconciliation")
    if not pending:
        return False
    path, record = pending[0]
    issue, actor = board.scope["issue_number"], board.scope["board_id"]
    if record["phase"] == "resuming":
        require(board.column(issue) == "Review" and not board.assignees(issue),
                "approved resume outcome ambiguous")
        record.update(phase="settled", outcome={"column": "Review", "approval": record["card"]["approval"]})
        save(path, record)
        return True
    if record["phase"] == "claiming":
        current = board.assignment_event(issue, actor)
        require(current is not None and current != record["prior_assignment"]
                and board.assignees(issue) == [actor] and board.column(issue) == record["card"]["status"],
                "claim write outcome ambiguous; preserve the claim")
        record.update(phase="preflight", assignment=current)
        save(path, record)
    require(record["phase"] in {"preflight", "launching", "releasing", "release-pending"},
            "unknown attempt phase")
    finish(board, record, path, native)
    return True


def assignment_key(card):
    return tuple(card.get(key) for key in ("number", "status", "lane", "base_sha", "head_sha",
                                          "head_tree", "pr_number", "handoff_id", "review_id",
                                          "review_lane", "rebuild_round", "prior_qa_handoff"))


def duplicate(attempt, card):
    previous = attempt["card"]
    if not attempt["started"] or assignment_key(previous) != assignment_key(card):
        return False
    outcome = attempt.get("outcome", {})
    if (card["lane"] == "review" and card["review_lane"] == "standard" and card.get("approval")
            and (not outcome or outcome.get("finalStatus") in {"waiting", "human-gate"})
            and card["approval"] != previous.get("approval")):
        return False
    return True


def refresh_card(board, card, source, attempts, assignment=None):
    issue, actor = card["number"], board.scope["board_id"]
    rows = board.items()
    require(len(rows) == 1 and rows[0]["id"] == board.scope["item_node"], "selected planner item differs")
    row = rows[0]
    expected = [actor] if assignment else []
    require(row["status"] == card["status"] and board.assignees(issue) == expected,
            "card moved or claim changed before preflight")
    row = dict(row, content=dict(row["content"], assignees=[]))
    fresh = plan_card(board, issue, row, source, attempts)
    require(fresh is not None and assignment_key(fresh) == assignment_key(card)
            and fresh.get("approval") == card.get("approval"), "native eligibility changed before mutation")
    require(revision(board, board.scope) == source, "source changed before mutation")
    board.checkpoint()
    require(board.issue_state(issue)["state"] == "open" and board.column(issue) == card["status"]
            and (owned_assignment(board, issue, actor, assignment) if assignment else not board.assignees(issue)),
            "card moved or claim changed after preflight")


def transact(board, scope, source, card, lock_fd, native, lanes, root, attempts, authorize):
    issue, actor = scope["issue_number"], scope["board_id"]
    if card is None or any(duplicate(attempt, card) for attempt in attempts):
        result_status(board, issue, board.column(issue), "waiting")
        return
    require(board.column(issue) == card["status"] and not board.assignees(issue)
            and board.issue_state(issue)["state"] == "open", "card moved or was claimed")
    folder = Path(tempfile.mkdtemp(prefix="run-", dir=root))
    path = folder / "attempt.json"
    if card["lane"] == "qa":
        card = dict(card, qa_run_id=folder.name)
    record = {"id": folder.name, "scope": scope, "source": source, "card": card,
              "assignment": None, "started": False}
    if card["status"] == "Blocked":
        refresh_card(board, card, source, attempts)
        authorize()
        record.update(phase="resuming")
        save(path, record)
        board.cmd([*board.card, "move-once", str(issue), "Review"])
        recover(board, [(path, record)], native)
        result_status(board, issue, "Review", "resumed")
        return

    lane = prepare(folder, board.cwd, board.path, RUNTIME, source, board.scope)
    env = board_env(lanes["clients"][card["lane"]], lane / "state", board.scope["repository"])
    env.update(HOME=str(lane / "home"), GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1",
               SB_INFRA_LANE=str(lane), SB_INFRA_CODEX=str(lanes["codex"]), SB_INFRA_CODEX_AUTH=str(lanes["auth"]),
               SB_INFRA_TRANSFER=str(folder / "qa.json"))
    board.checkpoint()
    authorize()
    before = board.assignment_event(issue, actor)
    require(board.column(issue) == card["status"] and not board.assignees(issue), "card moved before claim")
    record.update(phase="claiming", prior_assignment=before)
    save(path, record)
    board.edit_claim(issue, "--add-assignee")
    assignment = board.assignment_event(issue, actor)
    require(assignment is not None and assignment != before and board.assignees(issue) == [actor],
            "native board claim unconfirmed")
    record.update(phase="preflight", assignment=assignment)
    save(path, record)
    argv = ["bash", str(BIN / "super-board-codex-wave.sh"), "--config", str(board.path),
            "--cards", json.dumps([card]), "--single-stage", "--codex=gpt-6.2-sol",
            "--output", str(folder / "wave.json")]
    refresh_card(board, card, source, attempts, assignment)
    authorize()
    record.update(phase="launching", started=True)
    save(path, record)
    # The wave keeps the dispatcher flock if its parent crashes.
    subprocess.run(argv, cwd=board.cwd, env=env, pass_fds=(lock_fd,),
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    finish(board, record, path, native)


def admission_eligible(board, issue):
    return (board.dependency_graph().get(str(issue), {}).get("runnable") is True
            and board.issue_state(issue)["state"] == "open"
            and board.column(issue) == "Backlog" and not board.assignees(issue))


def admit(board, issue, journal, scope, requested, source=None, authorize=None):
    if journal.exists():
        record = read_json(journal)
        require(journal_scope_matches(record, scope, "confirmed") and record["phase"] in {"pending", "confirmed"},
                "admission journal has different profile or phase")
        if record["phase"] == "confirmed":
            return True
    else:
        if not requested:
            return False
        require(admission_eligible(board, issue),
                "admission requires the selected open, runnable Backlog card")
        if source is not None:
            require(revision(board, board.scope) == source, "source changed before admission")
            authorize()
        board.checkpoint()
        require(admission_eligible(board, issue), "card changed before admission")
        save(journal, {"scope": scope, "source": source, "phase": "pending"})
        board.cmd([*board.card, "move-once", str(issue), "Ready"])
    require(board.column(issue) == "Ready" and not board.assignees(issue), "Ready admission write outcome ambiguous")
    record = read_json(journal)
    save(journal, dict(record, phase="confirmed"))
    return True


def run(action, binding, board, native):
    scope = board.scope
    issue = scope["issue_number"]
    native_paths(board)
    if action == "check":
        board.env = board_env(RUNTIME / "github", STATE / "native/worker", scope["repository"])
        column = board_identity(board, scope)
        source = revision(board, scope)
        print(json.dumps({"profile": SLUG, "repository": scope["repository"], "project": scope["project_number"],
                          "issue": issue, "item": scope["item_node"], "column": column,
                          "board_actor": scope["board_id"], "source": source,
                          "runtime_sha256": binding["runtime_sha256"], "profile_sha256": binding["profile_sha256"]}))
        activation = activation_binding(binding)
        authenticated_client(board, "board", activation, (scope["board_id"], scope["board_login"]),
                             project="write", write=True)
        execution_envs(board, activation, source)
        print("Lane actor reach and activation binding verified.")
        return

    activation = activation_binding(binding)
    client = authenticated_client(board, "board", activation, (scope["board_id"], scope["board_login"]),
                                  project="write", write=True)
    board.env = board_env(client, STATE / "native/worker", scope["repository"])
    def authorize():
        require(activation == activation_binding(binding), "activation changed during tick")
        require(binding == read_json(CONFIG / "binding.json"), "installation changed during tick")

    with exclusion(board) as lock_fd:
        authorize()
        column = board_identity(board, scope)
        require(board.authenticated() == scope["board_id"], "board actor changed")
        attempt_scope = dict(scope, profile_sha256=binding["profile_sha256"], runtime_sha256=binding["runtime_sha256"])
        root = STATE / f"issue-{issue}"
        indexed = attempts_for(root, attempt_scope)
        if action == "tick" and recover(board, indexed, native):
            result_status(board, issue, board.column(issue), "recovered")
            return
        require(all(record["phase"] == "settled" for _, record in indexed), "an attempt needs recovery")
        source = revision(board, scope)
        lanes = execution_envs(board, activation, source)
        board.env["PATH"] += ":" + str(lanes["codex"])
        board.preflight()
        root.mkdir(mode=0o700, exist_ok=True)
        if not admit(board, issue, root / "admission.json", attempt_scope, action == "admit", source, authorize):
            result_status(board, issue, column, "awaiting-admission")
            return
        if action == "admit":
            result_status(board, issue, board.column(issue), "admitted")
            return
        rows = board.items()
        require(len(rows) == 1 and rows[0]["id"] == scope["item_node"], "selected planner item differs")
        attempts = [record for _, record in indexed]
        card = plan_card(board, issue, rows[0], source, attempts)
        transact(board, attempt_scope, source, card, lock_fd, native, lanes, root, attempts, authorize)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "admit", "tick"))
    args = parser.parse_args()
    binding, profile, scope = installed()
    native = load_native()
    board = native.Board(profile, scope["issue_number"])
    board.scope = scope
    try:
        run(args.action, binding, board, native)
    except (native.review_apply.Busy, native.review_apply.Halted) as error:
        raise ValueError(str(error)) from error


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        detail = str(error) if type(error) is ValueError else type(error).__name__
        print(f"Super Board held: {detail}", file=sys.stderr)
        sys.exit(75)
