"""Read the private, metadata-only Blade capture; never read native transcripts.

The exporter owns native-file qualification. This consumer checks the paired byte
receipt, scope, identity bindings and clocks, and preserves last-good observations
when a bounded collection cannot see them. No scientific evidence is created here.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, replace
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from typing import Any

from .contracts import (
    ExecutionStatus, Provenance, SessionObservation, SourceCoverage, SourceHealth,
    SourceStatus, TaskObservation, Timestamps,
)

NAMESPACE = "blade_native"
HARNESS = "blade-native-metadata"
MAX_CAPTURE_BYTES = 4_194_304
MAX_RESULT_BYTES = 65_536
MAX_SESSIONS = 512
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_SHA1 = re.compile(r"[0-9a-f]{40}\Z")
_USAGE_KEYS = (
    "input_tokens", "cached_input_tokens", "cache_write_input_tokens",
    "output_tokens", "reasoning_output_tokens", "total_tokens",
)
_COVERAGE_KEYS = (
    "entries_observed", "reservations_observed", "reservations_qualified",
    "admission_directories_observed", "admissions_processed", "sessions_emitted",
    "failed_admissions", "rejected_reservations", "unreadable_entries",
    "files_read", "bytes_read", "incomplete_sessions",
)


class CaptureError(ValueError):
    """A bounded diagnostic code, without source contents or private paths."""


@dataclass(frozen=True)
class BladeScope:
    repository: str
    project_number: int
    project_id: str | None
    host: str | None
    target_branch: str | None


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise CaptureError(code)


def _count(value: Any) -> bool:
    return type(value) is int and 0 <= value <= 2**63 - 1


def _identifier(value: Any) -> bool:
    return isinstance(value, str) and _IDENTIFIER.fullmatch(value) is not None


def _clock(value: Any) -> datetime | None:
    if value is None:
        return None
    _require(isinstance(value, str) and len(value) <= 64, "invalid_clock")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise CaptureError("invalid_clock") from exc
    _require(parsed.tzinfo is not None and parsed.utcoffset() is not None, "naive_clock")
    return parsed


def _object(raw: bytes) -> dict[str, Any]:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            _require(key not in result, "duplicate_json_key")
            result[key] = value
        return result

    def invalid_constant(_: str) -> None:
        raise CaptureError("nonfinite_json")

    try:
        obj = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_constant)
    except (ValueError, UnicodeError, RecursionError) as exc:
        if isinstance(exc, CaptureError):
            raise
        raise CaptureError("invalid_json") from exc
    _require(isinstance(obj, dict), "expected_json_object")
    return obj


def _regular_bytes(path: Path, limit: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        _require(stat.S_ISREG(before.st_mode), "nonregular_artifact")
        _require(before.st_size <= limit, "artifact_limit_exceeded")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw = handle.read(limit + 1)
        after = os.fstat(fd)
        _require(len(raw) <= limit, "artifact_limit_exceeded")
        _require(
            (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
            and len(raw) == after.st_size,
            "artifact_changed_during_read",
        )
        return raw
    finally:
        os.close(fd)


def read_capture(capture_path: Path, result_path: Path, scope: BladeScope) -> tuple[dict[str, Any], str]:
    """Resolve a current-attempt directory once, then read its two fixed files."""
    _require(capture_path.parent == result_path.parent, "capture_result_parent_mismatch")
    parent = capture_path.parent.resolve(strict=True)
    result = _object(_regular_bytes(parent / result_path.name, MAX_RESULT_BYTES))
    _require(result.get("schema") == "srif.blade-native-result.v1", "result_schema_mismatch")
    _require(result.get("fixture") is not True, "fixture_is_not_native_observation")
    outcome = result.get("outcome")
    _require(outcome in {"complete", "partial"}, "source_unavailable")
    _require(result.get("replacement_allowed") is (outcome == "complete"), "replacement_marker_mismatch")
    _require(result.get("merge_allowed") is True, "merge_marker_missing")
    _require(result.get("artifact") == capture_path.name, "capture_name_mismatch")
    raw = _regular_bytes(parent / capture_path.name, MAX_CAPTURE_BYTES)
    digest = hashlib.sha256(raw).hexdigest()
    _require(result.get("artifact_sha256") == digest, "capture_hash_mismatch")
    _require(type(result.get("artifact_bytes")) is int and result["artifact_bytes"] == len(raw), "capture_size_mismatch")
    capture = _object(raw)
    _require(capture.get("schema") == "srif.blade-native-capture.v1", "capture_schema_mismatch")
    _require(capture.get("fixture") is not True, "fixture_is_not_native_observation")
    _require(capture.get("metadata_only") is True and capture.get("raw_content_exported") is False, "privacy_marker_mismatch")
    _require(bool(scope.host) and capture.get("host") == scope.host, "host_mismatch")
    source_scope = capture.get("scope")
    _require(isinstance(source_scope, dict), "missing_scope")
    _require(
        source_scope.get("repository") == scope.repository
        and type(source_scope.get("project_number")) is int
        and source_scope["project_number"] == scope.project_number
        and source_scope.get("dispatcher") == "Super Board",
        "scope_mismatch",
    )
    if scope.target_branch and scope.target_branch != "unknown":
        _require(source_scope.get("target_branch") == scope.target_branch, "branch_mismatch")
    start, finish = _clock(capture.get("capture_started_at")), _clock(capture.get("capture_finished_at"))
    _require(start is not None and finish is not None and finish >= start, "capture_interval_invalid")
    _require(capture.get("health") in {"ok", "partial"}, "source_unavailable")
    _require(type(capture.get("enumeration_complete")) is bool and type(capture.get("truncated")) is bool, "coverage_marker_missing")
    if outcome == "complete":
        _require(capture["health"] == "ok" and capture["enumeration_complete"] and not capture["truncated"], "complete_marker_conflict")
    else:
        _require(capture["health"] == "partial", "partial_marker_conflict")
    rows, cov = capture.get("sessions"), capture.get("coverage")
    _require(isinstance(rows, list) and len(rows) <= MAX_SESSIONS, "sessions_limit_exceeded")
    _require(isinstance(cov, dict) and all(_count(cov.get(key)) for key in _COVERAGE_KEYS), "coverage_invalid")
    _require(cov["sessions_emitted"] == len(rows), "session_count_mismatch")
    if outcome == "complete":
        _require(not any(cov[key] for key in ("failed_admissions", "rejected_reservations", "unreadable_entries", "incomplete_sessions")), "complete_coverage_conflict")
    return capture, digest


def _task_link(row: dict[str, Any], tasks: list[TaskObservation], scope: BladeScope) -> tuple[str | None, str]:
    matches: list[TaskObservation] = []
    for task in tasks:
        source = task.source_observation
        if (
            task.namespace == "canonical_board" and task.repository == scope.repository
            and task.owner == "Super Board" and task.card_number == row["issue_number"]
            and source.get("project_id") == scope.project_id and scope.project_id
            and source.get("project_number") == scope.project_number
            and source.get("content_kind") == "Issue" and source.get("content_id")
            and source.get("item_id") == task.task_id
        ):
            matches.append(task)
    if len(matches) != 1:
        return None, "unlinked: exact repository/project/issue must identify one canonical Issue item"
    return matches[0].task_id, "linked: exact repository/project/issue and unique canonical Issue content/item identity"


def _session(row: Any, capture: dict[str, Any], digest: str, scope: BladeScope,
             tasks: list[TaskObservation], now: str) -> SessionObservation:
    _require(isinstance(row, dict), "invalid_session_object")
    sid, run_id = row.get("session_id"), row.get("run_id")
    _require(_identifier(sid) and _identifier(run_id), "invalid_native_identity")
    _require(row.get("role") == "admission_reviewer", "unknown_native_role")
    _require(
        row.get("repository") == scope.repository
        and type(row.get("project_number")) is int and row["project_number"] == scope.project_number
        and type(row.get("issue_number")) is int and row["issue_number"] > 0
        and row.get("target_branch") == capture["scope"].get("target_branch"),
        "session_scope_mismatch",
    )
    base_sha = row.get("base_sha")
    _require(isinstance(base_sha, str) and _SHA1.fullmatch(base_sha) is not None, "invalid_base_sha")
    admission, binding = row.get("admission"), row.get("binding")
    _require(isinstance(admission, dict) and isinstance(binding, dict), "missing_native_binding")
    _require(
        binding.get("qualified") is True
        and binding.get("packet_run_id") == binding.get("run_id_file") == run_id
        and binding.get("reviewer_thread_id") == binding.get("admission_session_id")
        == row.get("native_thread_id") == admission.get("session") == sid,
        "native_binding_mismatch",
    )
    match = binding.get("reservation_match")
    reservations, reservation_hashes = binding.get("reservation_run_ids"), binding.get("reservation_artifact_sha256s")
    _require(match in {"matched", "absent"} and isinstance(reservations, list) and isinstance(reservation_hashes, list), "reservation_binding_invalid")
    _require(len(reservations) == len(reservation_hashes) <= 512, "reservation_binding_invalid")
    _require(all(value == run_id for value in reservations), "reservation_run_mismatch")
    _require(all(isinstance(value, str) and _SHA256.fullmatch(value) for value in reservation_hashes), "reservation_digest_invalid")
    _require(bool(reservations) == (match == "matched"), "reservation_marker_conflict")
    artifacts = row.get("artifacts")
    _require(isinstance(artifacts, list) and 0 < len(artifacts) <= 16, "native_artifacts_invalid")
    clean_artifacts: list[dict[str, Any]] = []
    for artifact in artifacts:
        _require(isinstance(artifact, dict), "native_artifact_invalid")
        name, size, sha = artifact.get("name"), artifact.get("bytes"), artifact.get("sha256")
        _require(_identifier(name) and _count(size) and isinstance(sha, str) and _SHA256.fullmatch(sha) is not None, "native_artifact_invalid")
        clean_artifacts.append({"name": name, "bytes": size, "sha256": sha})
    _require(len({art["name"] for art in clean_artifacts}) == len(clean_artifacts), "duplicate_native_artifact")
    _require({"run-id", "packet.json", "admission.json", "reviewer-turn.jsonl"}
             <= {art["name"] for art in clean_artifacts}, "native_binding_artifact_missing")
    execution = row.get("execution")
    _require(execution in {"completed", "unknown"}, "invalid_native_execution")
    turn = row.get("turn_summary")
    _require(isinstance(turn, dict) and all(_count(turn.get(key)) for key in (
        "thread_started", "turn_started", "turn_completed", "turn_failed")), "native_turn_summary_invalid")
    if execution == "completed":
        _require(turn["thread_started"] == turn["turn_started"] == turn["turn_completed"] == 1
                 and turn["turn_failed"] == 0, "completed_turn_binding_invalid")
    clocks = row.get("timestamps")
    _require(isinstance(clocks, dict), "missing_native_clock_declarations")
    clock_keys = ("session_started_at", "session_ended_at", "heartbeat_at", "execution_at")
    _require(all(key in clocks for key in clock_keys), "missing_native_clock_declarations")
    parsed = {key: _clock(clocks[key]) for key in clock_keys}
    basis = clocks.get("basis")
    if any(value is not None for value in parsed.values()):
        _require(basis == "native_codex_rollout", "unqualified_native_clock_basis")
    else:
        _require(basis is None, "clock_basis_without_native_clock")
    if parsed["session_started_at"] and parsed["session_ended_at"]:
        _require(parsed["session_ended_at"] >= parsed["session_started_at"], "native_interval_invalid")
    _require(clocks["heartbeat_at"] is None, "historical_capture_is_not_heartbeat")
    usage_raw = row.get("native_usage")
    _require(isinstance(usage_raw, dict), "native_usage_invalid")
    usage = {key: usage_raw.get(key) for key in _USAGE_KEYS}
    _require(all(value is None or _count(value) for value in usage.values()), "native_usage_invalid")
    if any(value is not None for value in usage.values()):
        _require(row.get("usage_basis") == "single_native_turn_completed", "native_usage_basis_invalid")
    inp, out, total = usage["input_tokens"], usage["output_tokens"], usage["total_tokens"]
    _require(total is None or (inp is not None and out is not None and total == inp + out), "native_usage_total_invalid")
    if inp is not None:
        _require(usage["cached_input_tokens"] is None or usage["cached_input_tokens"] <= inp, "cached_tokens_exceed_input")
    if out is not None:
        _require(usage["reasoning_output_tokens"] is None or usage["reasoning_output_tokens"] <= out, "reasoning_tokens_exceed_output")
    usage["basis"] = row.get("usage_basis") if any(value is not None for value in usage.values()) else None
    task_id, link_reason = _task_link(row, tasks, scope)
    end = clocks["session_ended_at"] or clocks["execution_at"]
    missing = {
        key: reason for key, value, reason in (
            ("source_at", clocks["session_started_at"], "native session start unavailable; collection clock is separate"),
            ("execution_at", end, "native completion time unavailable; completed turn is not a timed run"),
            ("heartbeat_at", None, "historical native capture does not establish a live heartbeat"),
        ) if value is None
    }
    return SessionObservation(
        session_id=sid, namespace=NAMESPACE, source_kind=HARNESS,
        repository=scope.repository, task_id=task_id, worktree=None, sha=None,
        linked=task_id is not None, execution=ExecutionStatus(execution), provenance=Provenance.VERIFIED,
        timestamps=Timestamps(collection_at=now, source_at=clocks["session_started_at"], execution_at=end,
                              heartbeat_at=None, missing_reasons=missing),
        link_reason=link_reason, host=scope.host, role="admission_reviewer", run_id=run_id, base_sha=base_sha,
        note="Historical native admission session; base SHA is not tested SHA; source identity verification is not scientific verification; Nasiko delivery not observed",
        source_observation={
            "provider": HARNESS, "project_number": scope.project_number, "issue_number": row["issue_number"],
            "capture_host": scope.host, "first_observed_host": scope.host,
            "capture_sha256": digest, "capture_started_at": capture["capture_started_at"],
            "capture_finished_at": capture["capture_finished_at"], "native_clock_basis": basis,
            "native_usage": usage, "artifacts": clean_artifacts,
            "reservation_match": match, "native_identity_qualified": True,
            "metadata_only": True, "raw_content_exported": False, "nasiko_delivery_observed": False,
        },
    )


def collect_blade_sessions(*, capture_path: Path | None, result_path: Path | None,
                           scope: BladeScope, tasks: list[TaskObservation],
                           previous: dict[str, SessionObservation], occupied_ids: set[str],
                           now: str) -> tuple[list[SessionObservation], SourceStatus, SourceCoverage]:
    """Merge qualified records and retain unseen sessions with their original clocks."""
    current: dict[str, SessionObservation] = {}
    reasons: list[str] = []
    failed = 0
    capture: dict[str, Any] | None = None
    try:
        _require(capture_path is not None and result_path is not None, "source_not_configured")
        capture, digest = read_capture(capture_path, result_path, scope)
        counts = Counter(row["session_id"] for row in capture["sessions"]
                         if isinstance(row, dict) and isinstance(row.get("session_id"), str))
        repeated = {sid for sid, count in counts.items() if count > 1}
        for row in capture["sessions"]:
            try:
                session = _session(row, capture, digest, scope, tasks, now)
                _require(session.session_id not in repeated, "duplicate_native_session_id")
                _require(session.session_id not in occupied_ids, "session_id_already_observed_from_other_source")
                prior = previous.get(session.session_id)
                if prior:
                    _require((prior.repository, prior.run_id, prior.role, prior.base_sha)
                             == (session.repository, session.run_id, session.role, session.base_sha),
                             "native_session_identity_changed")
                    prior_capture_host = prior.source_observation.get("capture_host", prior.host)
                    if prior_capture_host != scope.host:
                        artifact_key = lambda artifact: (artifact["name"], artifact["bytes"], artifact["sha256"])
                        _require(sorted(map(artifact_key, prior.source_observation.get("artifacts", [])))
                                 == sorted(map(artifact_key, session.source_observation["artifacts"])),
                                 "native_transfer_artifact_mismatch")
                    session = replace(session, host=prior.host, source_observation={
                        **session.source_observation,
                        "first_observed_host": prior.source_observation.get("first_observed_host", prior.host),
                    })
                current[session.session_id] = session
            except (CaptureError, KeyError, TypeError, ValueError) as exc:
                failed += 1
                reasons.append(str(exc) if isinstance(exc, CaptureError) else "native_record_invalid")
    except (CaptureError, OSError, TypeError, ValueError) as exc:
        reasons.append(str(exc) if isinstance(exc, CaptureError) else "capture_read_unavailable")
        capture = None
    handled = len(current)
    for sid, prior in previous.items():
        if sid not in current and sid not in occupied_ids:
            current[sid] = prior
    retained = len(current) - handled
    if retained:
        reasons.append(f"retained {retained} prior sessions with original clocks")
    cov = capture["coverage"] if capture else {}
    if capture:
        health = SourceHealth.TRUNCATED if capture["truncated"] else (
            SourceHealth.PARTIAL if capture["health"] == "partial" or failed or retained else SourceHealth.OK)
        reasons.append(
            f"qualified sessions={handled}; reservations={cov['reservations_qualified']}/{cov['reservations_observed']}; "
            f"failed admissions={cov['failed_admissions']}; incomplete sessions={cov['incomplete_sessions']}; "
            "collection time is not native activity time"
        )
    else:
        health = SourceHealth.UNAVAILABLE
    reason = "; ".join(dict.fromkeys(reasons))
    return list(current.values()), SourceStatus(
        namespace=NAMESPACE, health=health, collection_at=now,
        source_at=capture["capture_finished_at"] if capture else None,
        reason=reason, record_count=len(current),
    ), SourceCoverage(
        family=NAMESPACE, observed=cov.get("admission_directories_observed", 0), handled=handled,
        skipped=max(0, cov.get("admissions_processed", 0) - handled),
        inaccessible=cov.get("unreadable_entries", 0) if capture else 1,
        retained=retained, failed=failed + cov.get("failed_admissions", 0), note=reason,
    )


def project_blade_sessions_to_ecc_db(path: Path, sessions: list[SessionObservation], now: str) -> SourceStatus:
    """Project metadata into the existing derived ECC replica, with nullable clocks.

    Never alter schema to manufacture clock support. An incompatible replica is
    reported separately while the SRIF observation remains available.
    """
    eligible = [s for s in sessions if s.namespace == NAMESPACE and s.provenance == Provenance.VERIFIED]
    projected, skipped = 0, 0
    reasons: list[str] = []
    conn: sqlite3.Connection | None = None
    try:
        _require(path.is_file(), "derived_ecc_replica_unavailable")
        conn = sqlite3.connect(f"file:{path}?mode=rw", uri=True, timeout=2.0)
        info = {row[1]: row for row in conn.execute("PRAGMA table_info(sessions)")}
        required = {
            "id", "task", "project", "agent_type", "harness", "state", "worktree_base",
            "input_tokens", "output_tokens", "tokens_used", "created_at", "updated_at", "last_heartbeat_at",
        }
        _require(required <= info.keys(), "derived_ecc_schema_incompatible")
        for session in eligible:
            usage = session.source_observation.get("native_usage") or {}
            task = session.task_id or f"issue-{session.source_observation.get('issue_number')} (canonical link unavailable)"
            values = {
                "id": session.session_id, "task": f"{task} [historical admission; native time may be unavailable; cost/tools/duration unmeasured]",
                "project": session.repository, "agent_type": HARNESS, "harness": HARNESS,
                "state": session.execution.value, "worktree_base": session.base_sha,
                "input_tokens": usage.get("input_tokens"), "output_tokens": usage.get("output_tokens"),
                "tokens_used": usage.get("total_tokens"), "created_at": session.timestamps.source_at,
                "updated_at": session.timestamps.execution_at, "last_heartbeat_at": None,
            }
            if any(row[3] and not row[5] and (name in values and values[name] is None
                   or name not in values and row[4] is None) for name, row in info.items()):
                skipped += 1
                reasons.append("ECC schema requires missing metadata; native clocks were not fabricated")
                continue
            existing = conn.execute("SELECT harness FROM sessions WHERE id=?", (session.session_id,)).fetchone()
            if existing and existing[0] != HARNESS:
                skipped += 1
                reasons.append("existing ECC session belongs to a different source")
                continue
            cols = list(values)
            assignments = ", ".join(f"{col}=excluded.{col}" for col in cols if col != "id")
            conn.execute(
                f"INSERT INTO sessions ({', '.join(cols)}) VALUES ({', '.join('?' for _ in cols)}) "
                f"ON CONFLICT(id) DO UPDATE SET {assignments}", list(values.values()),
            )
            projected += 1
        conn.commit()
        health = SourceHealth.PARTIAL if skipped else SourceHealth.OK
    except (CaptureError, sqlite3.Error, OSError) as exc:
        if conn is not None:
            conn.rollback()
        projected = 0
        health = SourceHealth.UNAVAILABLE
        reasons.append(str(exc) if isinstance(exc, CaptureError) else "derived_ecc_projection_failed")
    finally:
        if conn is not None:
            conn.close()
    reasons.insert(0, f"metadata rows projected={projected}/{len(eligible)}; no live heartbeat or Nasiko delivery inferred")
    return SourceStatus(namespace="blade_ecc_projection", health=health, collection_at=now,
                        reason="; ".join(dict.fromkeys(reasons)), record_count=projected)
