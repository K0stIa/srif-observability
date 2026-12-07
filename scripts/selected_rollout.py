#!/usr/bin/env python3
"""Selected Codex metadata -> Nasiko 0.3.0 native queue. Never sends network requests.

Wire/state contract: Nasiko-Labs/nasiko@983e2188a75e8e6e20d113b4e02f06aba8421801
types/src/coding_agent.rs; cli/src/commands/integration/{queue,state,report}.rs.
This is an explicit SRIF adapter, not a stock Nasiko CLI import option.
"""
import argparse
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass
from urllib.parse import urlsplit
import uuid

INTEGRATIONS = Path.home() / ".nasiko/integrations"
ROLLOUTS = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex") / "sessions"
SIDECARS = Path.home() / ".local/state/srif-observability/session-bindings"
RUN_BINDINGS = Path.home() / ".local/state/srif-observability/run-bindings"
NAMESPACE = uuid.UUID("e8c6fef8-5fe4-4dc2-9b48-47466355ced7")
MAX_BYTES = 128 * 1024 * 1024
LOCK_SECONDS = 5
U64 = 2**64 - 1
USAGE = ("input_tokens", "output_tokens", "cached_input_tokens", "cache_write_input_tokens")


@dataclass(frozen=True)
class Binding:
    repo_root: str
    repo_remote: str
    task_id: str
    run_id: str
    candidate_sha: str  # Compatibility name: initial revision or unchanged audited head, never a test result.
    fixture: bool = False


def _text(value, limit=512):
    if not isinstance(value, str) or not value.strip() or value != value.strip() or "\0" in value or len(value.encode()) > limit:
        raise ValueError("missing or invalid metadata string")
    return value


def _json(data):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=unique)


def _encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _digest(value):
    return hashlib.sha256(_encoded(value)).hexdigest()


def _remote(value):
    value = _text(value, 4096)
    if "://" not in value:
        match = re.fullmatch(r"(?:[^@/:]+@)?([^/:]+):(.+)", value)
        if not match:
            raise ValueError("repository remote must be an explicit URL or SSH remote")
        value = "ssh://" + match[1] + "/" + match[2]
    parsed = urlsplit(value)
    parts = parsed.path.strip("/").removesuffix(".git").split("/")
    if parsed.scheme not in {"https", "http", "ssh"} or not parsed.hostname or len(parts) != 2:
        raise ValueError("unsupported repository remote")
    if parsed.query or parsed.fragment or any(not re.fullmatch(r"[A-Za-z0-9_.-]+", p) for p in parts):
        raise ValueError("ambiguous repository remote")
    return "/".join([parsed.hostname.lower(), *parts]).lower()


def _git(root, *args):
    try:
        return subprocess.run(["git", "-c", "core.fsmonitor=false", "-C", str(root), *args],
                              capture_output=True, text=True, timeout=2, check=True).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        raise ValueError("repository identity could not be verified") from None


def _binding(binding, meta):
    if not Path(binding.repo_root).is_absolute():
        raise ValueError("repository root must be absolute")
    root = Path(binding.repo_root).resolve(strict=True)
    remote = _remote(binding.repo_remote)
    sha = _text(binding.candidate_sha).lower()
    if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", sha):
        raise ValueError("candidate SHA must be a full object ID")
    if Path(_git(root, "rev-parse", "--show-toplevel")).resolve() != root:
        raise ValueError("binding root is not a repository root")
    if _remote(_git(root, "remote", "get-url", "origin")) != remote:
        raise ValueError("binding remote differs from repository origin")
    _git(root, "cat-file", "-e", sha + "^{commit}")
    _check_cwd(meta["cwd"], root)
    bound = dict(repo_root=str(root), repo_remote=remote, candidate_sha=sha,
                 task_id=_text(binding.task_id), run_id=_text(binding.run_id), fixture=binding.fixture)
    if meta["repository_url"] is not None and _remote(meta["repository_url"]) != remote:
        raise ValueError("rollout repository differs from binding")
    if meta["commit_hash"] is not None and meta["commit_hash"].lower() != sha:
        raise ValueError("rollout recorded SHA differs from binding")
    if meta["repository_url"] is not None and meta["commit_hash"] is not None:
        bound["revision_basis"] = "native_git_metadata"
        bound["revision_scope"] = "session_initial_revision"
        return bound
    receipt_path = RUN_BINDINGS / (_component(bound["run_id"]) + ".json")
    receipt = _load(receipt_path)
    if not receipt or receipt_path.stat().st_mode & 0o077:
        raise ValueError("missing private pre/post run binding for rollout without git metadata")
    expected = dict(schema="srif.codex-readonly-run.v1", source_session_id=meta["id"],
                    task_id=bound["task_id"], run_id=bound["run_id"], head_before=sha, head_after=sha)
    if any(receipt.get(key) != value for key, value in expected.items()):
        raise ValueError("pre/post run receipt does not match selected session and binding")
    if Path(receipt["repo_root"]).resolve() != root or _remote(receipt["repo_remote"]) != remote:
        raise ValueError("pre/post run receipt has a different repository")
    start, end = _stamp(receipt["started_at"]), _stamp(receipt["ended_at"])
    if end[1] < start[1]:
        raise ValueError("invalid run receipt interval")
    bound.update(revision_basis="pre_post_run_receipt", revision_scope="invocation_pre_post_head",
                 started_at=start[0], ended_at=end[0])
    return bound


def _check_cwd(value, root):
    cwd = Path(_text(value, 4096))
    if not cwd.is_absolute():
        raise ValueError("rollout working directory must be absolute")
    cwd = cwd.resolve(strict=True)
    if not cwd.is_relative_to(root) or Path(_git(cwd, "rev-parse", "--show-toplevel")).resolve() != root:
        raise ValueError("foreign or ambiguous rollout working directory")


def _meta(payload):
    if not isinstance(payload, dict):
        raise ValueError("invalid native session metadata")
    git = payload.get("git") or {}
    if not isinstance(git, dict):
        raise ValueError("invalid native git metadata")
    optional = lambda value, limit=512: _text(value, limit) if value is not None else None
    return {"id": _text(payload.get("id")), "cwd": _text(payload.get("cwd"), 4096),
            "repository_url": optional(git.get("repository_url"), 4096),
            "commit_hash": optional(git.get("commit_hash")),
            "model_provider": optional(payload.get("model_provider"), 256)}


def _stamp(value):
    value = _text(value, 64)
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)", value)
    if not match:
        raise ValueError("timestamp must be recorded RFC3339")
    base = dt.datetime.fromisoformat(match[1] + match[3].replace("Z", "+00:00"))
    delta = base - dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
    nanos = (delta.days * 86400 + delta.seconds) * 10**9 + int((match[2] or "").ljust(9, "0"))
    return value, nanos


def _time(payload, key, outer):
    value = payload.get(key)
    if type(value) is int:
        value = dt.datetime.fromtimestamp(value, dt.timezone.utc).isoformat().replace("+00:00", "Z")
    else:
        value = outer
    return _stamp(value)


def _usage(value):
    if not isinstance(value, dict):
        return None
    parsed = {key: value.get(key) if type(value.get(key)) is int and 0 <= value[key] <= U64 else None
              for key in USAGE}
    return parsed if parsed["input_tokens"] is not None and parsed["output_tokens"] is not None else None


def _turn(turns, value):
    key = _text(value)
    return turns.setdefault(key, {"id": key, "model": None, "tools": {}, "quality": []})


def _observe(raw, meta, root):
    turns, current, cumulative, seen_cwds = {}, None, None, {meta["cwd"]}
    lines = raw.splitlines(keepends=True)
    for number, line in enumerate(lines):
        if not line.endswith(b"\n") and number == len(lines) - 1:
            break  # An active writer's incomplete final record is not evidence.
        entry = _json(line)
        if not isinstance(entry, dict):
            raise ValueError("invalid rollout record")
        payload = entry.get("payload", {})
        if not isinstance(payload, dict):
            continue
        kind, event = entry.get("type"), payload.get("type")
        outer = entry.get("timestamp")
        if kind == "session_meta":
            if _meta(payload) != meta:
                raise ValueError("conflicting session metadata")
        elif kind == "turn_context":
            if "cwd" in payload and payload["cwd"] not in seen_cwds:
                _check_cwd(payload["cwd"], root)
                seen_cwds.add(payload["cwd"])
            turn = _turn(turns, payload.get("turn_id"))
            model = payload.get("model")
            if model is not None:
                model = _text(model, 256)
                if turn["model"] not in (None, model):
                    raise ValueError("multiple models in one native aggregate turn")
                turn["model"] = model
            current = turn
        elif kind == "event_msg" and event == "task_started":
            turn = _turn(turns, payload.get("turn_id"))
            at = _time(payload, "started_at", outer)
            if "start" in turn and turn["start"] != at:
                raise ValueError("conflicting turn start")
            turn["start"] = at
            try:
                turn["start_event"] = _stamp(outer)
            except ValueError:
                turn["start_event"] = None
            turn["start_seconds"] = type(payload.get("started_at")) is int
            if cumulative is not None:
                turn["baseline"] = cumulative.copy()
                turn["quality"].append("cumulative_baseline_observed")
            elif next(iter(turns)) == turn["id"]:
                turn["baseline"] = {key: 0 for key in USAGE}
                turn["quality"].append("session_start_zero_baseline")
            else:
                turn["baseline"] = None
                turn["quality"].append("cumulative_baseline_unknown")
            current = turn
        elif kind == "event_msg" and event == "token_count":
            info = payload.get("info") or {}
            value = info.get("total_token_usage") if isinstance(info, dict) else None
            observed = _usage(value or payload.get("total_token_usage"))
            if observed is not None:
                cumulative = observed
                if current is not None:
                    current["end_usage"] = observed
        elif kind == "token_usage_record":
            turn = _turn(turns, payload.get("turn_id"))
            usage = _usage(payload.get("usage"))
            old = turn.get("recorded", {key: 0 for key in USAGE})
            turn["recorded"] = {key: old[key] + usage[key] if usage and old[key] is not None
                                and usage[key] is not None and old[key] + usage[key] <= U64 else None
                                for key in USAGE}
        elif kind == "event_msg" and event == "task_complete":
            turn = _turn(turns, payload.get("turn_id"))
            at = _time(payload, "completed_at", outer)
            if "end" in turn and turn["end"] != at:
                raise ValueError("conflicting turn completion")
            turn["end"] = at
            try:
                turn["end_event"] = _stamp(outer)
            except ValueError:
                turn["end_event"] = None
            turn["end_seconds"] = type(payload.get("completed_at")) is int
        elif kind == "response_item" and event in {"function_call", "custom_tool_call"} and current is not None:
            call_id, name = payload.get("call_id"), payload.get("name")
            if isinstance(call_id, str) and isinstance(name, str):
                current["tools"][_text(call_id)] = {"call_id": call_id, "name": _text(name, 256),
                                                  "status": "unknown", "output_record_observed": False}
        elif kind == "response_item" and event in {"function_call_output", "custom_tool_call_output"}:
            for turn in turns.values():
                tool = turn["tools"].get(payload.get("call_id"))
                if tool:
                    tool["output_record_observed"] = True
    return list(turns.values())


def project(rollout, binding, *, expected_file_identity=None, expected_header_sha256=None):
    path = Path(rollout).resolve(strict=True)
    if not path.is_relative_to(ROLLOUTS.resolve()) or not path.name.startswith("rollout-") or path.suffix != ".jsonl":
        raise ValueError("select an actual file inside the configured Codex sessions directory")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_size > MAX_BYTES:
            raise ValueError("unsupported rollout file ownership, kind or size")
        if expected_file_identity is not None and (info.st_dev, info.st_ino) != expected_file_identity:
            raise ValueError("rollout parser opened a different observed file identity")
        meta = None
        for _ in range(16):
            line = source.readline(4 * 1024 * 1024 + 1)
            if not line or len(line) > 4 * 1024 * 1024:
                break
            entry = _json(line)
            if not isinstance(entry, dict):
                raise ValueError("invalid rollout header record")
            if entry.get("type") == "session_meta":
                if expected_header_sha256 is not None and hashlib.sha256(line).hexdigest() != expected_header_sha256:
                    raise ValueError("rollout parser read a different observed session header")
                meta = _meta(entry.get("payload", {}))
                break
        if meta is None:
            raise ValueError("native session metadata missing from rollout header")
        bound = _binding(binding, meta)
        source.seek(0)
        raw = source.read(info.st_size)
        if len(raw) != info.st_size:
            raise ValueError("rollout changed while reading")
    turns = _observe(raw, meta, Path(bound["repo_root"]))
    if bound["revision_basis"] == "pre_post_run_receipt":
        start, end = _stamp(bound["started_at"])[1], _stamp(bound["ended_at"])[1]
        if any((turn[key][1] + (10**9 - 1 if turn.get(key + "_seconds") else 0)) < start
               or turn[key][1] > end for turn in turns for key in ("start", "end") if key in turn):
            raise ValueError("turn timestamps fall outside the bound invocation")
    return {"session_id": meta["id"], "provider": meta["model_provider"], "binding": bound,
            "source": {"rollout": str(path), "prefix_bytes": len(raw),
                       "prefix_sha256": hashlib.sha256(raw).hexdigest()}, "turns": turns}


def _event(projection, turn, agent_name):
    if "start" not in turn or "end" not in turn:
        return None
    if turn["end"][1] < turn["start"][1]:
        raise ValueError("recorded turn end precedes start")
    session, turn_id = projection["session_id"], turn["id"]
    identity = "v1|" + "|".join(f"{len(value.encode())}:{value}" for value in ("codex", session, turn_id))
    event_id = str(uuid.uuid5(NAMESPACE, identity))
    baseline, end = turn.get("baseline"), turn.get("end_usage")
    delta = {key: end[key] - baseline[key] if baseline and end and baseline[key] is not None
             and end[key] is not None and end[key] >= baseline[key] else None for key in USAGE}
    usage = delta if any(v is not None and v > 0 for v in delta.values()) else turn.get("recorded", delta)
    quality = sorted(set(turn["quality"] + ["tool_spans_omitted", "aggregate_turn_not_provider_request"]))
    quality.append("git_head_does_not_attest_dirty_worktree")
    quality.extend(key + "_time_epoch_seconds" for key in ("start", "end") if turn.get(key + "_seconds"))
    provider = {"openai": "openai", "amazon-bedrock": "aws-bedrock"}.get(projection["provider"])
    if not provider:
        quality.append("provider_unknown")
    if not turn["model"]:
        quality.append("model_unknown")
    if any(value is None for value in usage.values()):
        quality.append("usage_incomplete")
    calls = []
    if provider and turn["model"] and all(value is not None for value in usage.values()):
        fresh = usage["input_tokens"] - usage["cached_input_tokens"] - usage["cache_write_input_tokens"]
        if fresh < 0:
            quality.append("usage_inconsistent")
        else:
            calls = [dict(id=_text(f"{session}:{turn_id}:llm"), provider=provider, model=turn["model"],
                          input_tokens=fresh, output_tokens=usage["output_tokens"],
                          cache_read_tokens=usage["cached_input_tokens"],
                          cache_creation_tokens=usage["cache_write_input_tokens"],
                          started_at=turn["start"][0], ended_at=turn["end"][0])]
    event = dict(version=1, event_id=event_id, captured_at=turn["end"][0],
                 source={"agent_id": "codex", "agent_name": agent_name},
                 session={"id": _text("codex:" + session), "source_id": session},
                 turn={"id": turn_id, "started_at": turn["start"][0], "ended_at": turn["end"][0],
                       "llm_calls": calls, "tool_calls": []}, capture_policy="metadata_only")
    sidecar = dict(schema="srif.selected-rollout.v1", binding=projection["binding"], source=projection["source"],
                   session_id=session, turn_id=turn_id, event_id=event_id, event_sha256=_digest(event),
                   source_kind="codex-rollout-adapter",
                   started_at=turn["start"][0], ended_at=turn["end"][0],
                   quality=quality, observed_usage=usage, observed_model=turn["model"],
                   observed_provider=projection["provider"], observed_tools=list(turn["tools"].values()))
    return event, sidecar


def _directory(path):
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or path.stat().st_uid != os.getuid() or not path.is_dir():
        raise ValueError("unsafe state directory")
    path.chmod(0o700)


def _atomic(path, value):
    _directory(path.parent)
    fd, temp = tempfile.mkstemp(prefix=".capture-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(_encoded(value))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def _load(path, default=None):
    if not path.exists():
        return default
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_size > 16 * 1024 * 1024:
            raise ValueError("unsafe native state file")
        return _json(stream.read())


def _component(value):
    safe = "".join(c if c.isascii() and c.isalnum() else "-" for c in value)
    return safe if safe == value and safe else safe + "-" + hashlib.sha256(value.encode()).hexdigest()[:12]


@contextlib.contextmanager
def _locked(path):
    _directory(path.parent)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode) or os.fstat(fd).st_uid != os.getuid():
            raise ValueError("unsafe native lock file")
        os.fchmod(fd, 0o600)
        deadline = time.monotonic() + LOCK_SECONDS
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ValueError("native session lock is busy") from None
                time.sleep(0.025)
        yield
    finally:
        os.close(fd)


def capture(projection):
    config = _load(INTEGRATIONS / "config.json")
    agent = config["agents"]["codex"]
    if agent.get("capture_content") is not False or agent.get("chat_history", False) is not False:
        raise ValueError("Codex integration must have content capture disabled")
    name = _text(agent.get("agent_name"), 256)
    binding = agent.get("binding") or {}
    destination = {key: _text(binding.get(key)) for key in ("cluster_name", "cluster_url", "principal_id")}
    destination["principal_id"] = str(uuid.UUID(destination["principal_id"]))
    url = urlsplit(destination["cluster_url"])
    if url.scheme not in {"http", "https"} or not url.hostname or url.username or url.query or url.fragment:
        raise ValueError("invalid configured delivery destination")
    cluster = "\0".join([destination["cluster_name"], destination["cluster_url"].rstrip("/"), destination["principal_id"]])
    cluster_hash = hashlib.sha256(cluster.encode()).hexdigest()[:24]
    destination_key = destination["cluster_url"].rstrip("/") + "#" + destination["principal_id"]
    sidecar_dir = SIDECARS / hashlib.sha256(destination_key.encode()).hexdigest()[:24]
    watermark = INTEGRATIONS / "watermarks/codex" / (_component(projection["session_id"]) + ".json")
    prepared = [pair for turn in projection["turns"] if (pair := _event(projection, turn, name))]
    results = []
    with _locked(watermark.with_suffix(".lock")):
        state = _load(watermark, {"exported_turns": 0, "uploaded_messages": 0,
                                 "exported_turn_ids": [], "uploaded_turn_ids": [], "captured": {}})
        captured = state.setdefault("captured", {}).setdefault(destination_key, [])
        if not isinstance(captured, list) or any(not isinstance(value, str) for value in captured):
            raise ValueError("invalid native captured watermark")
        pending = []
        for event, sidecar in prepared:
            event_id, turn_id = event["event_id"], event["turn"]["id"]
            queue_path = INTEGRATIONS / "queue" / cluster_hash / (event_id + ".json")
            sidecar_path = sidecar_dir / (event_id + ".json")
            existing = _load(sidecar_path)
            if existing and (existing["event_sha256"] != sidecar["event_sha256"] or existing["binding"] != sidecar["binding"]):
                raise ValueError("captured event or SRIF binding differs; original retained")
            if turn_id in captured:
                results.append({"event_id": event_id, "status": "already_captured" if existing else "already_captured_native"})
                continue
            queued = _load(queue_path)
            if queued and (queued["event"] != event or queued["destination"] != destination):
                raise ValueError("native queued event differs; original retained")
            pending.append((event, sidecar, queue_path, sidecar_path, existing, queued))
        for event, sidecar, queue_path, sidecar_path, existing, queued in pending:
            if not existing:
                _atomic(sidecar_path, sidecar)  # Immutable provenance, not another delivery queue.
            if not queued:
                now = dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")
                _atomic(queue_path, dict(destination=destination, delivery_state="pending", created_at=now,
                                         updated_at=now, attempts=0, event=event, chat_history=False))
            captured.append(event["turn"]["id"])
            _atomic(watermark, state)  # The durable native queue must exist first.
            results.append({"event_id": event["event_id"], "status": "queued"})
    return {"source_session_id": projection["session_id"], "turns": results,
            "incomplete_turns": len(projection["turns"]) - len(prepared), "sync_invoked": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("rollout", "repo-root", "repo-remote", "task-id", "run-id"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--candidate-sha", required=True,
                        help="native session initial Git revision, or unchanged pre/post audit head; not a tested SHA")
    parser.add_argument("--enqueue", action="store_true")
    args = parser.parse_args()
    try:
        projection = project(args.rollout, Binding(args.repo_root, args.repo_remote, args.task_id,
                                                   args.run_id, args.candidate_sha))
        result = capture(projection) if args.enqueue else {"source_session_id": projection["session_id"],
                   "observed_turns": len(projection["turns"]), "enqueue": False}
        print(json.dumps(result))
    except (ValueError, KeyError, TypeError, OSError, OverflowError):
        parser.exit(1, "capture refused: source, binding, state or format validation failed\n")


if __name__ == "__main__":
    main()
