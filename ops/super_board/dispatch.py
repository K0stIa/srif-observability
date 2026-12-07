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

sys.dont_write_bytecode = True
from install import fingerprint, verify_runtime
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
    # Ambient GH/Git and native board overrides take precedence over a local
    # client binding. Start with only the host settings these commands need.
    keys = {"USER", "LOGNAME", "LANG", "TERM", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"}
    return {key: value for key, value in environ.items() if key in keys or key.startswith("LC_")}


def board_env(prefix, state, repo):
    return dict(clean_env(os.environ), HOME=str(HOME), PATH=f"{prefix}:{HOME}/.local/bin:/usr/bin:/bin",
                GH_HOST="github.com", GH_REPO=repo, GH_PROMPT_DISABLED="1",
                GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0="core.excludesFile",
                GIT_CONFIG_VALUE_0=str(CONFIG / "git-excludes"), GIT_CONFIG_KEY_1="core.hooksPath",
                GIT_CONFIG_VALUE_1="/dev/null", GIT_TERMINAL_PROMPT="0",
                PYTHONDONTWRITEBYTECODE="1", SB_REPO_PATH=str(CONTROLLER),
                SB_GITHUB_HALT_FILE=str(state / "native/worker/github-halt.json"),
                SB_CARD_CACHE_DIR=str(state / "native/worker/cache"), SUPER_BOARD_HOST="codex")


def load_native():
    spec = importlib.util.spec_from_file_location("native_dispatch", BIN / "super-board-dispatch.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def installed():
    require(CONFIG.resolve() == CONFIG and STATE.resolve() == STATE, "unexpected config or state path")
    binding = read_json(CONFIG / "binding.json")
    require((binding["runtime"], binding["state"]) == (str(RUNTIME), str(STATE))
            and RUNTIME.parent == RELEASES, "binding belongs to a different installation")
    verify_runtime(RUNTIME, binding["runtime_sha256"])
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


def authenticated_client(board, name, binding, actor, repo, *, project=None):
    entry = binding[name]
    path = Path(entry["gh"])
    require(path.is_absolute() and path.resolve() == path and path.name == "gh"
            and path.is_relative_to(CONFIG / "clients" / name)
            and fingerprint(path)["sha256"] == entry["sha256"] and os.access(path, os.X_OK),
            f"{name} must be a pinned trusted gh client outside candidate and state directories")
    env = board_env(path.parent, STATE, repo)
    def api(*args):
        return json.loads(subprocess.run([str(path), "api", *args], env=env, cwd=CONFIG,
                                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                         check=True, text=True, timeout=30).stdout)
    identity = api("user")
    require((identity["id"], identity["login"].casefold()) == (actor[0], actor[1].casefold()),
            f"{name} authenticated the wrong GitHub actor")
    data = api(f"repos/{repo}")
    permission = "pull" if name == "openhands" else "push"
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
    return env


def execution_envs(board, binding, current):
    activation = CONFIG / "activation.json"
    require(activation.is_file() and not activation.is_symlink(),
            "activation binding absent; infra profile remains inactive")
    data = read_json(activation)
    require(data["runtime_sha256"] == binding["runtime_sha256"]
            and data["profile_sha256"] == binding["profile_sha256"]
            and data["source"] == current, "activation binding has stale profile, runtime or source identity")
    scope = board.scope
    board_actor = scope["board_id"], scope["board_login"]
    publisher = scope["publisher_id"], scope["publisher_login"]
    primary = authenticated_client(board, "board", data, board_actor, scope["repository"], project="write")
    qa = authenticated_client(board, "qa", data, publisher, scope["repository"], project="read")
    authenticated_client(board, "openhands", data, publisher, scope["repository"])
    return primary, qa


def native_paths(board):
    root = board.cwd / ".claude"
    for path, expected in ((root / "bin", BIN), (root / "skills", RUNTIME / "skills"),
                           (root / "super-board", STATE / "native")):
        require(path.is_symlink() and path.resolve(strict=True) == expected,
                f"controller must link {path.name} to the dedicated release/state")


@contextmanager
def exclusion(board):
    # A persistent lock serializes this profile. Native entry points also
    # respect the ordinary workflow-wave.lock existence marker.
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


def plan_card(board, issue, row, source):
    plan = planner(board, row)
    if len(plan["cards"]) != 1:
        return None
    card = plan["cards"][0]
    require(card["number"] == issue and card["status"] == row["status"], "native planner scope differs")
    base = source["base_sha"]
    card.update(base_sha=base)
    issue_meta = board.issue_state(issue)
    rounds = [label["name"] for label in issue_meta["labels"] if label["name"].startswith("loop:rebuild-")]
    require(len(rounds) <= 1 and all(re.fullmatch(r"loop:rebuild-[1-9][0-9]*", value) for value in rounds),
            "rebuild round is ambiguous")
    card["rebuild_round"] = next(iter(rounds), None)
    if card["lane"] == "build":
        require(card["status"] == "Ready" and "qa" not in card["labels"], "invalid Builder assignment")
        return card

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
    if card["lane"] == "qa" and card["status"] == "QA":
        if handoff["reason"] not in {"missing_handoff", "handoff_scope_changed"}:
            return None
        require(board.has_current_builder(issue, card["pr_number"], card["head_sha"]),
                "QA needs the authenticated current-head Builder report")
        return card
    require(card["lane"] == "review" and card["status"] == "Review", "invalid downstream assignment")
    if (handoff["status"] != "eligible" or handoff["openhands_review"] != "required"
            or handoff["lane"] not in {"standard", "triage"} or not handoff["review_id"]):
        return None
    card.update(handoff_id=handoff["handoff_id"], review_id=handoff["review_id"], review_lane=handoff["lane"])
    return card


def native_outcome(path, card, terminal):
    result = read_json(path)
    rows = result["cards"]
    require(result["halted"] is False and len(rows) == 1
            and (rows[0]["number"], rows[0]["lastLane"]) == (card["number"], card["lane"])
            and rows[0]["finalStatus"] in terminal, "native wave result needs reconciliation")
    return rows[0]


def verify_done(board, card):
    require(card["lane"] == "review", "only the native Reviewer can reach Done")
    pr = board.read(f"repos/{board.repo}/pulls/{card['pr_number']}")
    merge = pr["merge_commit_sha"]
    require(pr["merged"] is True and pr["head"]["sha"] == card["head_sha"]
            and pr["base"]["ref"] == board.scope["base_ref"]
            and pr["base"]["repo"]["id"] == board.scope["repository_id"] and SHA.fullmatch(merge)
            and board.issue_state(card["number"])["state"] == "closed", "Done lacks an exact merged PR")
    comparison = board.read(f"repos/{board.repo}/compare/{merge}...{board.scope['base_ref']}")
    require(comparison["status"] in {"identical", "ahead"}
            and comparison["merge_base_commit"]["sha"] == merge, "merged commit is absent from the base branch")


def finish(board, record, path, native, *, recovering=False):
    issue = board.scope["issue_number"]
    actor = board.scope["board_id"]
    column = board.column(issue)
    folder = path.parent
    card = record["card"]
    assignees = board.assignees(issue)
    if assignees or record["phase"] == "launching":
        require(assignees == [actor] and board.assignment_matches(
            issue, actor, record["assignment"], board.assignment_event(issue, actor)),
            "assignment no longer belongs to this attempt")
    if record["phase"] == "launching":
        if (folder / "wave.json").is_file():
            outcome = native_outcome(folder / "wave.json", card, native.TERMINAL)
            require(outcome["column"] == column, "native wave outcome differs from the board")
            if column == "Done":
                verify_done(board, card)
        elif recovering and card["lane"] == "qa" and (folder / "qa.json").is_file():
            qa = read_json(folder / "qa.json")
            expected = "Ready" if qa["status"] == "bounced" else "Review"
            require(column in {"QA", expected}, "unexpected QA recovery column")
            board.checkpoint()
            board.cmd(transfer_command(BIN, board.path, issue, qa, card))
            require(board.column(issue) == expected, "native QA board transfer remains uncertain")
        else:
            raise ValueError("launch outcome unknown; preserve the claim and reconcile")
        record.update(phase="releasing")
        save(path, record)
    if assignees:
        require(record["phase"] != "release-pending", "claim release outcome ambiguous")
        record.update(phase="release-pending")
        save(path, record)
        board.edit_claim(issue, "--remove-assignee")
        require(not board.assignees(issue), "claim release unconfirmed")
    record.update(phase="settled")
    save(path, record)


def transact(board, scope, card, lock_fd, native, qa_env, root):
    issue = scope["issue_number"]
    actor = scope["board_id"]
    folders = sorted(root.glob("run-*"))
    for folder in folders:
        if not (folder / "attempt.json").is_file():
            continue                       # Crash before the durable write intent.
        path = folder / "attempt.json"
        record = read_json(path)
        require(record["scope"] == scope, "journal belongs to another profile or source")
        if record["phase"] == "claiming":
            current = board.assignment_event(issue, actor)
            require(current is not None and current != record["prior_assignment"]
                    and board.assignees(issue) == [actor] and board.column(issue) == record["card"]["status"],
                    "claim write outcome ambiguous; preserve the claim")
            record.update(phase="releasing", assignment=current)
            save(path, record)
        if record["phase"] in {"launching", "releasing", "release-pending"}:
            finish(board, record, path, native, recovering=True)
            return
        require(record["phase"] == "settled", "claim write outcome ambiguous; preserve the claim")
        if card is not None and record["started"] and assignment_key(record["card"]) == assignment_key(card):
            card = None                    # The unchanged native assignment already ran.
    if card is None:
        result_status(board, issue, board.column(issue), "waiting")
        return
    require(board.column(issue) == card["status"] and not board.assignees(issue)
            and board.issue_state(issue)["state"] == "open", "card moved or was claimed")
    folder = Path(tempfile.mkdtemp(prefix="run-", dir=root))
    path = folder / "attempt.json"
    before = board.assignment_event(issue, actor)
    record = {"scope": scope, "phase": "claiming", "card": card, "assignment": None,
              "prior_assignment": before, "started": False}
    save(path, record)
    board.edit_claim(issue, "--add-assignee")
    assignment = board.assignment_event(issue, actor)
    require(assignment is not None and assignment != before and board.assignees(issue) == [actor]
            and board.column(issue) == card["status"], "native board claim unconfirmed")
    # Assignment and candidate remain pinned across the claim write.
    require(revision(board, board.scope)["base_sha"] == card["base_sha"], "source base changed before launch")
    if card["lane"] != "build":
        evidence = board.handoff(issue)
        require(all(evidence[name] == card[name] for name in ("base_sha", "head_sha", "pr_number")),
                "PR changed before launch")
        if card["lane"] == "review":
            require(evidence["status"] == "eligible" and evidence["openhands_review"] == "required"
                    and all(evidence[name] == card[name] for name in ("handoff_id", "review_id"))
                    and evidence["lane"] == card["review_lane"], "native review changed before launch")
    board.checkpoint()
    record.update(phase="launching", assignment=assignment, started=True)
    save(path, record)
    env = dict(board.env, SB_INFRA_PROFILE=SLUG)
    if card["lane"] == "qa":
        env = dict(qa_env, SB_INFRA_PROFILE=SLUG, SB_INFRA_BOARD_PATH=board.env["PATH"],
                   SB_INFRA_TRANSFER=str(folder / "qa.json"))
    argv = ["bash", str(BIN / "super-board-codex-wave.sh"), "--config", str(board.path),
            "--cards", json.dumps([card]), "--single-stage", "--codex=gpt-6.2-sol",
            "--output", str(folder / "wave.json")]
    # Keep the dispatcher flock through a parent crash until the native wave exits.
    # Worker stdout/stderr stays out of the dispatcher journal.
    subprocess.run(argv, cwd=board.cwd, env=env, pass_fds=(lock_fd,),
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    finish(board, record, path, native)


def assignment_key(card):
    return tuple(card.get(key) for key in ("number", "status", "lane", "base_sha", "head_sha",
                                          "pr_number", "handoff_id", "review_id", "rebuild_round"))


def admit(board, issue, journal, scope, requested):
    if journal.exists():
        record = read_json(journal)
        require(record["scope"] == scope and record["phase"] in {"pending", "confirmed"},
                "admission journal has different source, profile or phase")
        if record["phase"] == "confirmed":
            return True
    else:
        if not requested:
            return False
        require(board.column(issue) == "Backlog" and not board.assignees(issue)
                and board.issue_state(issue)["state"] == "open"
                and board.dependency_graph().get(str(issue), {}).get("runnable") is True,
                "admission requires the selected open, runnable Backlog card")
        save(journal, {"scope": scope, "phase": "pending"})
        board.checkpoint()
        board.cmd([*board.card, "move-once", str(issue), "Ready"])
    require(board.column(issue) == "Ready" and not board.assignees(issue), "Ready admission write outcome ambiguous")
    save(journal, {"scope": scope, "phase": "confirmed"})
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "admit", "tick"))
    args = parser.parse_args()
    binding, profile, scope = installed()
    native = load_native()
    issue = scope["issue_number"]
    board = native.Board(profile, issue)
    board.scope = scope
    board.env = board_env(RUNTIME / "github", STATE, scope["repository"])
    column = board_identity(board, scope)
    source = revision(board, scope)
    native_paths(board)
    if args.action == "check":
        print(json.dumps({"profile": SLUG, "repository": scope["repository"], "project": scope["project_number"],
                          "issue": issue, "item": scope["item_node"], "column": column,
                          "board_actor": scope["board_id"], "source": source,
                          "runtime_sha256": binding["runtime_sha256"], "profile_sha256": binding["profile_sha256"]}))
        execution_envs(board, binding, source)
        print("Actor reach verified. The OpenHands subscription requires separate operational verification.")
        return
    board.env, qa_env = execution_envs(board, binding, source)
    require(board_identity(board, scope) == column and revision(board, scope) == source,
            "board or source changed during actor checks")
    board.preflight()
    with exclusion(board) as lock_fd:
        board.authenticated()
        expected = dict(scope, **source, profile_sha256=binding["profile_sha256"],
                        runtime_sha256=binding["runtime_sha256"])
        root = STATE / f"issue-{issue}"
        root.mkdir(mode=0o700, exist_ok=True)
        if not admit(board, issue, root / "admission.json", expected, args.action == "admit"):
            result_status(board, issue, column, "awaiting-admission")
            return
        if args.action == "admit":
            result_status(board, issue, board.column(issue), "admitted")
            return
        rows = board.items()
        require(len(rows) == 1 and rows[0]["id"] == scope["item_node"], "selected planner item differs")
        card = plan_card(board, issue, rows[0], source)
        transact(board, expected, card, lock_fd, native, qa_env, root)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        # Native commands and the actor client can carry service data. Keep
        # their raw output out of logs and avoid echoing command arguments.
        detail = str(error) if isinstance(error, ValueError) and not isinstance(error, json.JSONDecodeError) else type(error).__name__
        print(f"Super Board held: {detail}", file=sys.stderr)
        sys.exit(75)
