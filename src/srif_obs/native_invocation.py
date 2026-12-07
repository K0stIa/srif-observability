"""Validate a pinned, passive native-dispatch observation; never run or own tasks.

The receipt is a local observation, not a signature or scientific result. Its
independently configured byte pin is the trust boundary. A caller task label,
session directory, timestamp, or human-readable Codex banner cannot create a join.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any

SCHEMA = "srif.native-dispatch-invocation.v1"
REPOSITORY = "K0stIa/srif_vio"
REMOTE = "github.com/k0stia/srif_vio"
LAUNCHER_SHA256 = "b7dab5da59f3b5e94e30d453243dee2f190be3f12ec1002f9c66add15b311630"
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
SHA40 = re.compile(r"[0-9a-f]{40}")
SHA64 = re.compile(r"[0-9a-f]{64}")
MAX_BYTES = 2 * 1024 * 1024


def require(ok: Any, message: str) -> None:
    if not ok:
        raise ValueError(message)


def json_unique(raw: bytes) -> Any:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))


def read_regular(path: Path, limit: int = MAX_BYTES) -> bytes:
    require(path.is_absolute() and path.resolve(strict=True) == path, "noncanonical source path")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode), "source is not a regular file")
        raw = stream.read(limit + 1)
    require(len(raw) <= limit, "source exceeds bound")
    return raw


def _time(value):
    require(isinstance(value, str), "missing observation clock")
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(stamp.tzinfo is not None, "observation clock has no timezone")
    return stamp


def validate_receipt(doc: dict, *, expected_host: str, expected_project_id: str) -> dict:
    require(isinstance(doc, dict) and doc.get("schema") == SCHEMA
            and doc.get("fixture") is False, "wrong invocation receipt schema")
    require(doc.get("host") == expected_host and expected_host, "unexpected invocation host")
    run_id = doc.get("invocation_id")
    require(isinstance(run_id, str) and UUID.fullmatch(run_id), "invalid invocation identity")
    require(doc.get("observation_complete") is True, "incomplete process observation")
    require(doc.get("coverage_basis") == "observed_open_fds_only", "unsupported process coverage claim")
    require(type(doc.get("exit_code")) is int, "missing dispatcher outcome")
    start, end = _time(doc.get("started_at")), _time(doc.get("ended_at"))
    require(start <= end, "reversed invocation interval")
    scope, launch, root = doc.get("canonical_scope"), doc.get("launch"), doc.get("root_process")
    require(isinstance(scope, dict) and scope.get("repository") == REPOSITORY
            and scope.get("project_number") == 2 and type(scope.get("project_number")) is int
            and scope.get("project_id") == expected_project_id and expected_project_id
            and scope.get("dispatcher") == "Super Board", "wrong canonical invocation scope")
    issue = scope.get("issue_number")
    require(type(issue) is int and issue > 0, "invalid selected issue")
    for key in ("item_id", "content_id"):
        require(isinstance(scope.get(key), str) and 0 < len(scope[key]) <= 200, "missing canonical identity")
    require(SHA64.fullmatch(str(scope.get("capture_sha256", ""))), "missing board capture identity")
    require(isinstance(launch, dict) and launch.get("launcher_sha256") == LAUNCHER_SHA256
            and SHA64.fullmatch(str(launch.get("manifest_sha256", "")))
            and SHA40.fullmatch(str(launch.get("checkout_head", "")))
            and type(launch.get("admit")) is bool, "invalid pinned launch")
    for key in ("launcher", "manifest", "checkout"):
        path = launch.get(key)
        require(isinstance(path, str) and Path(path).is_absolute() and ".." not in Path(path).parts,
                "invalid invocation source path")
    argv = ["/usr/bin/python3", launch["launcher"], "run", launch["manifest"],
            launch["manifest_sha256"], "--issue", str(issue)]
    if launch["admit"]:
        argv.append("--admit")
    require(launch.get("argv") == argv and launch.get("sources_unchanged") is True,
            "selected launch or source identity changed")
    require(isinstance(root, dict) and type(root.get("pid")) is int and root["pid"] > 0
            and type(root.get("start_ticks")) is int and root["start_ticks"] > 0,
            "missing native root process")
    rows = doc.get("sessions")
    require(isinstance(rows, list) and len(rows) <= 64, "invocation session bound exceeded")
    seen = set()
    for row in rows:
        require(isinstance(row, dict), "invalid process-session row")
        sid, meta = row.get("session_id"), row.get("native_meta")
        require(isinstance(sid, str) and UUID.fullmatch(sid) and sid not in seen,
                "missing or ambiguous native session identity")
        seen.add(sid)
        require(row.get("source") == "kernel_process_open_rollout_fd"
                and row.get("role") == "selected_dispatch_descendant"
                and row.get("nested_codex") is False, "unqualified session source")
        require(isinstance(meta, dict) and meta.get("id") == sid
                and meta.get("cwd") == launch["checkout"]
                and meta.get("repository") == REMOTE
                and meta.get("initial_sha") == launch["checkout_head"], "native metadata mismatch")
        require(start <= _time(row.get("observed_at")) <= end, "FD observation outside invocation")
        chain = row.get("process_chain")
        require(isinstance(chain, list) and 2 <= len(chain) <= 32
                and all(isinstance(item, dict) for item in chain), "missing process ancestry")
        require({key: chain[0].get(key) for key in ("pid", "start_ticks")} == root,
                "ancestry belongs to a different invocation")
        process_ids = set()
        for i, process in enumerate(chain):
            require(isinstance(process, dict)
                    and all(type(process.get(k)) is int and process[k] > 0 for k in ("pid", "start_ticks"))
                    and SHA64.fullmatch(str(process.get("argv_sha256", ""))), "invalid kernel process identity")
            require(process["pid"] not in process_ids, "cyclic process ancestry")
            process_ids.add(process["pid"])
            if i:
                require(process.get("ppid") == chain[i - 1]["pid"], "broken process ancestry")
        require(chain[-1].get("comm") == "codex" and row.get("codex_exec") is True,
                "session FD was not owned by native codex exec")
        wave = row.get("wave_scope")
        require(isinstance(wave, dict) and wave.get("issue_number") == issue
                and type(wave.get("issue_number")) is int
                and wave.get("script") == launch["checkout"] + "/.claude/bin/super-board-codex-wave.sh"
                and wave.get("script_sha256") == launch.get("wave_sha256")
                and SHA64.fullmatch(str(wave.get("script_sha256", "")))
                and SHA64.fullmatch(str(wave.get("cards_sha256", "")))
                and any(p["pid"] == wave.get("pid") and p["start_ticks"] == wave.get("start_ticks")
                        for p in chain[:-1]), "missing native selected-wave source binding")
        fd = row.get("rollout_fd")
        require(isinstance(fd, dict)
                and all(type(fd.get(k)) is int and fd[k] >= 0 for k in ("fd", "device", "inode"))
                and SHA64.fullmatch(str(fd.get("session_meta_sha256", ""))), "missing rollout FD identity")
        flags = fd.get("owner_flags")
        require(type(flags) is int and flags & os.O_ACCMODE in (os.O_WRONLY, os.O_RDWR)
                and flags & os.O_APPEND, "rollout FD was not an observed append writer")
        readback, turns = row.get("rollout_readback"), row.get("native_turns")
        require(isinstance(readback, dict) and type(readback.get("prefix_bytes")) is int
                and 0 < readback["prefix_bytes"] <= 128 * 1024 * 1024
                and SHA64.fullmatch(str(readback.get("prefix_sha256", ""))), "missing native turn readback")
        require(isinstance(turns, list) and len(turns) <= 256, "native turn bound exceeded")
        turn_ids = set()
        for turn in turns:
            require(isinstance(turn, dict) and isinstance(turn.get("turn_id"), str)
                    and UUID.fullmatch(turn["turn_id"]) and turn["turn_id"] not in turn_ids,
                    "missing or ambiguous native turn identity")
            turn_ids.add(turn["turn_id"])
            require(_time(turn["started_at"]) <= _time(turn["ended_at"]), "reversed native turn clock")
            require(start <= _time(turn["start_event_at"]) <= _time(turn["end_event_at"]) <= end,
                    "native turn events outside observed invocation")
    return doc


def load_receipts(directory: Path | None, pins: dict, host: str | None,
                  project_id: str | None) -> tuple[dict[str, tuple[dict, dict, str]], list[str]]:
    """Bounded explicit pin map; ambiguity removes a session instead of choosing."""
    result, reasons, conflicts = {}, [], set()
    if directory is None and not pins:
        return result, reasons
    if not directory or not isinstance(pins, dict) or len(pins) > 128 or not host or not project_id:
        return {}, ["invalid native invocation configuration"]
    for run, digest in pins.items():
        try:
            require(isinstance(run, str) and UUID.fullmatch(run)
                    and isinstance(digest, str) and SHA64.fullmatch(digest), "invalid invocation pin")
            raw = read_regular(directory / (run + ".json"))
            require(hashlib.sha256(raw).hexdigest() == digest, "native invocation digest mismatch")
            doc = validate_receipt(json_unique(raw), expected_host=host, expected_project_id=project_id)
            require(doc["invocation_id"] == run, "invocation filename mismatch")
            for row in doc["sessions"]:
                sid = row["session_id"]
                if sid in result:
                    conflicts.add(sid)
                result[sid] = (doc, row, digest)
        except (OSError, ValueError, TypeError, KeyError, RecursionError, AttributeError):
            reasons.append("native invocation receipt rejected: " + str(run)[:100])
    for sid in conflicts:
        result.pop(sid, None)
        reasons.append("native session appears in multiple invocation receipts: " + sid)
    return result, reasons


def canonical_link(sidecar: dict, observation: tuple | None, tasks: list) -> dict | None:
    if observation is None:
        return None
    doc, row, digest = observation
    scope, bound, meta = doc["canonical_scope"], sidecar["binding"], row["native_meta"]
    # Exact completed native turn identity and original clocks are in the pinned
    # invocation receipt. Precise event-envelope clocks qualified containment at
    # capture time; integer epoch-second clocks are preserved without rounding up.
    turns = [t for t in row["native_turns"] if t["turn_id"] == sidecar.get("turn_id")
             and t["started_at"] == sidecar.get("started_at") and t["ended_at"] == sidecar.get("ended_at")]
    if not (sidecar["session_id"] == row["session_id"]
            and len(turns) == 1
            and bound.get("run_id") == doc["invocation_id"]
            and bound.get("repo_remote") == REMOTE and bound.get("repo_root") == meta["cwd"]
            and bound.get("candidate_sha") == meta["initial_sha"]
            and bound.get("revision_scope") == "session_initial_revision"
            and bound.get("task_id") == f"https://github.com/{REPOSITORY}/issues/{scope['issue_number']}"):
        return None
    matches = []
    for task in tasks:
        src = task.source_observation
        if (task.namespace == "canonical_board" and task.repository == REPOSITORY
                and task.owner == "Super Board" and task.card_number == scope["issue_number"]
                and task.task_id == scope["item_id"] == src.get("item_id")
                and src.get("project_id") == scope["project_id"] and src.get("project_number") == 2
                and src.get("content_kind") == "Issue" and src.get("content_id") == scope["content_id"]):
            matches.append(task)
    if len(matches) != 1:
        return None
    return {"task_id": matches[0].task_id, "issue_number": scope["issue_number"],
            "invocation_id": doc["invocation_id"], "invocation_receipt_sha256": digest,
            "host": doc["host"], "role": row["role"],
            "basis": "pinned_selected_dispatch_process_lineage_and_open_rollout_fd"}
