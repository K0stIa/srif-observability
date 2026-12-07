"""Read metadata-only proof-factory receipts without creating scientific evidence.

The native exporter compares original bytes. This consumer verifies its paired
capture receipt, pins the source scope/host, and projects an explicit allowlist.
Reported PASS, exit codes, review verdicts and GitHub outcomes remain separate.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat
from typing import Any
from urllib.parse import urlsplit

from .contracts import RuntimeRecord, SourceCoverage, SourceHealth, SourceStatus, Timestamps

NAMESPACE = "blade_proof_factory"
DOMAIN = "linear-proof"
PRODUCER = "srif-proof-factory"
CAPTURE_SCHEMA = "srif.blade-proof-runtime-capture.v1"
RESULT_SCHEMA = "srif.blade-proof-runtime-result.v1"
MAX_CAPTURE_BYTES = 8 * 1024 * 1024
MAX_RESULT_BYTES = 65536
MAX_RECORDS = 1024
BINDING_KEYS = (
    "review_identity_matches", "replay_identity_matches", "dossier_identity_matches",
    "dossier_sha256_matches", "review_binding_sha256_matches",
    "ticket_digest_declaration_matches", "lean_log_sha256_matches",
    "openhands_log_sha256_matches", "qa_source_sha256_matches",
    "replay_receipt_identity_matches",
)
REQUIRED_BINDINGS = BINDING_KEYS[:7] + ("replay_receipt_identity_matches",)
CANONICAL_BINDING_BASIS = "dossier.review_material UTF-8 plus replay-request stage; producer sorted compact JSON (ensure_ascii=true, no newline)"
COVERAGE_KEYS = (
    "entries_observed", "queue_directories_observed", "records_processed", "records_emitted",
    "failed_records", "incomplete_records", "files_read", "bytes_read",
)


class ProofCaptureError(ValueError):
    """Only bounded, fixed diagnostics; never native text or host paths."""


@dataclass(frozen=True)
class ProofScope:
    repository: str
    host: str | None
    task_prefix: str = "WOR"


def _need(condition: bool, code: str) -> None:
    if not condition:
        raise ProofCaptureError(code)


def _count(value: Any) -> bool:
    return type(value) is int and 0 <= value <= 2 ** 63 - 1


def _text(value: Any, field: str, limit: int = 256, nullable: bool = True) -> str | None:
    if value is None and nullable:
        return None
    _need(isinstance(value, str) and 0 < len(value) <= limit
          and all(ord(char) >= 32 and ord(char) != 127 for char in value), "invalid_" + field)
    return value


def _digest(value: Any, size: int, field: str) -> str | None:
    if value is None:
        return None
    _need(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{" + str(size) + "}", value) is not None,
          "invalid_" + field)
    return value


def _clock(value: Any) -> datetime:
    _text(value, "collection_clock", 64, nullable=False)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ProofCaptureError("invalid_collection_clock") from None
    _need(parsed.tzinfo is not None and parsed.utcoffset() is not None, "naive_collection_clock")
    return parsed


def _issue(value: Any, scope: ProofScope) -> str:
    _need(isinstance(value, str) and re.fullmatch(re.escape(scope.task_prefix) + r"-[1-9][0-9]{0,11}", value)
          is not None, "invalid_linear_task_id")
    return value


def _relative(value: Any, field: str) -> str | None:
    if value is None:
        return None
    _text(value, field, 1024, nullable=False)
    path = PurePosixPath(value)
    _need(bool(path.parts) and not path.is_absolute() and path.as_posix() == value
          and all(part not in (".", "..") and re.fullmatch(r"[A-Za-z0-9_.:@+ -]+", part)
                  for part in path.parts), "invalid_" + field)
    return value


def _exit(value: Any) -> int | None:
    _need(value is None or type(value) is int and -(2 ** 31) <= value <= 2 ** 31 - 1, "invalid_exit_code")
    return value


def _object(raw: bytes) -> dict[str, Any]:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            _need(key not in result, "duplicate_json_key")
            result[key] = value
        return result
    def invalid(_):
        raise ProofCaptureError("nonfinite_json")
    try:
        value = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)
    except (UnicodeError, ValueError, RecursionError) as exc:
        if isinstance(exc, ProofCaptureError):
            raise
        raise ProofCaptureError("invalid_json") from None
    _need(isinstance(value, dict), "expected_json_object")
    return value


def _read_bytes(path: Path, limit: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        _need(stat.S_ISREG(before.st_mode), "nonregular_artifact")
        _need(before.st_size <= limit, "artifact_limit_exceeded")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(limit + 1)
        after = os.fstat(fd)
        _need(len(raw) <= limit, "artifact_limit_exceeded")
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        _need(all(getattr(before, key) == getattr(after, key) for key in fields)
              and len(raw) == after.st_size, "artifact_changed_during_read")
        return raw
    finally:
        os.close(fd)


def _queue(raw: Any, task_id: str, scope: ProofScope) -> dict[str, Any]:
    _need(isinstance(raw, dict) and _issue(raw.get("issue"), scope) == task_id, "queue_identity_mismatch")
    epoch, attempt_at = raw.get("last_attempt_epoch"), raw.get("last_attempt_at")
    _need((epoch is None) == (attempt_at is None), "queue_attempt_clock_pair_mismatch")
    if epoch is not None:
        _need(type(epoch) in (int, float) and math.isfinite(epoch) and 0 <= epoch <= 253402300799,
              "invalid_queue_attempt_epoch")
        parsed = _clock(attempt_at)
        _need(parsed.utcoffset().total_seconds() == 0 and abs(parsed.timestamp() - epoch) <= 0.000001,
              "queue_attempt_clock_mismatch")
    return {
        "issue": task_id, "base_sha": _digest(raw.get("base_sha"), 40, "queue_base_sha"),
        "head_sha": _digest(raw.get("head_sha"), 40, "queue_head_sha"),
        "status": _text(raw.get("status"), "queue_status", 128), "exit_code": _exit(raw.get("exit_code")),
        "last_attempt_epoch": epoch, "last_attempt_at": attempt_at,
        "ref": _text(raw.get("ref"), "queue_ref", 256),
        "workspace_relative": _relative(raw.get("workspace_relative"), "workspace_relative"),
        "review_relative_path": _relative(raw.get("review_relative_path"), "review_relative_path"),
    }


def _github(raw: Any, scope: ProofScope) -> dict[str, Any] | None:
    if raw is None:
        return None
    _need(isinstance(raw, dict), "invalid_github_receipt")
    url = _text(raw.get("pr_url"), "pr_url", 2048)
    if url is not None:
        parsed = urlsplit(url)
        _need(parsed.scheme == "https" and parsed.hostname == "github.com"
              and not parsed.username and not parsed.password and parsed.port in (None, 443)
              and not parsed.query and not parsed.fragment
              and re.fullmatch("/" + re.escape(scope.repository) + r"/pull/[1-9][0-9]*", parsed.path)
              is not None, "github_receipt_scope_mismatch")
    return {"status": _text(raw.get("status"), "github_status", 128), "pr_url": url,
            "merge_sha": _digest(raw.get("merge_sha"), 40, "merge_sha"),
            "remote_head": _digest(raw.get("remote_head"), 40, "remote_head")}


def _completion(raw: Any, task_id: str, scope: ProofScope) -> dict[str, Any] | None:
    if raw is None:
        return None
    _need(isinstance(raw, dict), "invalid_completion_receipt")
    _need(_issue(raw.get("issue"), scope) == task_id, "completion_task_mismatch")
    return {"issue": _issue(raw.get("issue"), scope),
            "base_sha": _digest(raw.get("base_sha"), 40, "completion_base_sha"),
            "head_sha": _digest(raw.get("head_sha"), 40, "completion_head_sha"),
            "status": _text(raw.get("status"), "completion_status", 128),
            "linear_state_id": _text(raw.get("linear_state_id"), "linear_state_id", 128),
            "integration_head": _digest(raw.get("integration_head"), 40, "integration_head"),
            "github": _github(raw.get("github"), scope)}


def _replay(raw: Any) -> dict[str, Any] | None:
    if raw is None:
        return None
    _need(isinstance(raw, dict), "invalid_replay_receipt")
    clean = {key: _digest(raw.get(key), 40, key) for key in ("base_sha", "head_sha", "mathlib_sha")}
    clean.update({key: _digest(raw.get(key), 64, key) for key in ("checker_sha256", "log_sha256")})
    clean.update({key: _text(raw.get(key), key, 256) for key in ("run_id", "status", "lean_version")})
    clean["log_name"] = _relative(raw.get("log_name"), "log_name")
    clean["exit_code"] = _exit(raw.get("exit_code"))
    value = raw.get("checkout_clean")
    _need(value is None or type(value) is bool, "invalid_checkout_clean")
    clean["checkout_clean"] = value
    clean["lean_jobs"] = _exit(raw.get("lean_jobs"))
    return clean


def _review(raw: Any, scope: ProofScope) -> dict[str, Any] | None:
    if raw is None:
        return None
    _need(isinstance(raw, dict), "invalid_review_receipt")
    reporter = raw.get("model_reporter")
    _need(reporter is None or (isinstance(reporter, str) and len(reporter) <= 256
          and all(ord(char) >= 32 and ord(char) != 127 for char in reporter)), "invalid_model_reporter")
    clean = {"issue": _issue(raw.get("issue"), scope), "model_reporter": reporter}
    clean.update({key: _digest(raw.get(key), 40, key) for key in ("base_sha", "head_sha")})
    clean.update({key: _text(raw.get(key), key, 256)
                  for key in ("run_id", "conversation_id", "model", "execution_status", "verdict")})
    clean.update({key: _digest(raw.get(key), 64, key)
                  for key in ("binding_sha256", "dossier_sha256", "ticket_sha256")})
    clean["replay"] = _replay(raw.get("replay"))
    return clean


def _bindings(raw: Any, status: Any, basis_known: bool) -> dict[str, bool | None]:
    _need(isinstance(raw, dict) and all(key in raw for key in BINDING_KEYS[:-1]), "missing_byte_bindings")
    clean = {key: raw.get(key) for key in BINDING_KEYS}
    _need(all(value is None or type(value) is bool for value in clean.values()), "invalid_byte_binding")
    _need(status in {"matched", "partial", "mismatched", "not_available"}, "invalid_byte_binding_status")
    if status == "matched" and basis_known:
        _need(all(clean[key] is True for key in REQUIRED_BINDINGS)
              and not any(value is False for value in clean.values()),
              "byte_binding_status_mismatch")
    elif status == "mismatched":
        _need(any(value is False for value in clean.values()), "byte_binding_status_mismatch")
    elif status == "not_available":
        _need(all(value is None for value in clean.values()), "byte_binding_status_mismatch")
    if not basis_known:
        # Older metadata does not establish whether this was the canonical
        # semantic computation or an unrelated raw-file digest comparison.
        clean["review_binding_sha256_matches"] = None
    return clean


def _binding_status(bindings: dict[str, bool | None]) -> str:
    if any(value is False for value in bindings.values()):
        return "mismatched"
    if all(value is None for value in bindings.values()):
        return "not_available"
    if all(bindings[key] is True for key in REQUIRED_BINDINGS):
        return "matched"
    return "partial"


def _artifacts(raw: Any) -> list[dict[str, Any]]:
    _need(isinstance(raw, list) and 0 < len(raw) <= 128, "invalid_runtime_artifacts")
    result, seen = [], set()
    for artifact in raw:
        _need(isinstance(artifact, dict), "invalid_runtime_artifact")
        name = _relative(artifact.get("name"), "artifact_name")
        _need(name is not None and name not in seen and _count(artifact.get("bytes")), "invalid_runtime_artifact")
        digest = _digest(artifact.get("sha256"), 64, "artifact_sha256")
        _need(digest is not None, "missing_artifact_sha256")
        seen.add(name)
        result.append({"name": name, "bytes": artifact["bytes"], "sha256": digest})
    return result


def _runtime(row: Any, capture: dict[str, Any], digest: str, scope: ProofScope) -> RuntimeRecord:
    _need(isinstance(row, dict), "invalid_runtime_record")
    task_id = _issue(row.get("task_id"), scope)
    _need(row.get("record_id") == "proof-factory:" + task_id and row.get("task_domain") == DOMAIN
          and row.get("repository") == scope.repository, "runtime_identity_mismatch")
    queue = _queue(row.get("queue_result"), task_id, scope)
    completion, review = _completion(row.get("completion"), task_id, scope), _review(row.get("review"), scope)
    basis_raw = row.get("byte_binding_basis")
    basis_known = isinstance(basis_raw, dict) and basis_raw.get("review_binding_sha256_matches") == CANONICAL_BINDING_BASIS
    bindings = _bindings(row.get("byte_bindings"), row.get("byte_binding_status"), basis_known)
    binding_status = _binding_status(bindings)
    binding_basis = {"review_binding_sha256_matches": CANONICAL_BINDING_BASIS if basis_known else None}
    if review is not None and bindings["review_identity_matches"] is True:
        _need(all(review[key] == queue[key] for key in ("issue", "base_sha", "head_sha")),
              "review_identity_claim_mismatch")
    if review is not None and review["replay"] is not None and bindings["replay_identity_matches"] is True:
        _need(all(review["replay"][key] == queue[key] for key in ("base_sha", "head_sha"))
              and review["replay"]["run_id"] == review["run_id"],
              "replay_identity_claim_mismatch")
    missing = {
        "native_execution_clocks": "queue last_attempt is an attempt clock; native execution and heartbeat are unavailable",
        "scientific_assessment": "runtime-reported statuses and original-byte comparisons supply no new scientific verdict",
    }
    if completion is None:
        missing["completion"] = "completion receipt unavailable in this capture"
    if review is None:
        missing["review"] = "review receipt unavailable in this capture"
    if queue["last_attempt_at"] is None:
        missing["queue_attempt_at"] = "queue attempt timestamp unavailable"
    if bindings["review_binding_sha256_matches"] is None:
        missing["review_binding_sha256_matches"] = "canonical review binding unavailable; raw replay-file digest is a separate artifact identity"
    return RuntimeRecord(
        record_id=row["record_id"], namespace=NAMESPACE, task_domain=DOMAIN, task_id=task_id,
        repository=scope.repository, reported_receipts={"queue_result": queue, "completion": completion, "review": review},
        byte_bindings=bindings, byte_binding_status=binding_status, artifacts=_artifacts(row.get("artifacts")),
        timestamps=Timestamps(collection_at=capture["capture_finished_at"], source_at=None,
                              heartbeat_at=None, execution_at=None,
                              missing_reasons={"source_at": "native runtime status time unavailable; queue attempt clock is separate"}),
        missing_reasons=missing,
        source_observation={"provider": PRODUCER, "host": scope.host, "capture_host": scope.host,
                            "first_observed_host": scope.host, "task_prefix": scope.task_prefix,
                            "capture_sha256": digest, "capture_started_at": capture["capture_started_at"],
                            "capture_finished_at": capture["capture_finished_at"],
                            "metadata_only": True, "raw_content_exported": False,
                            "byte_comparisons_basis": "native source identity checks, semantic binding recomputation and separate artifact-byte digests",
                            "reported_byte_binding_status": row.get("byte_binding_status")},
        byte_binding_basis=binding_basis,
    )


def _validate_scope(scope: ProofScope) -> None:
    _need(isinstance(scope.repository, str) and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", scope.repository)
          is not None and isinstance(scope.task_prefix, str)
          and re.fullmatch(r"[A-Z][A-Z0-9]{0,20}", scope.task_prefix) is not None, "invalid_expected_scope")
    _text(scope.host, "expected_host", 256, nullable=False)


def read_capture(capture_path: Path, result_path: Path, scope: ProofScope) -> tuple[dict[str, Any], str]:
    _validate_scope(scope)
    _need(capture_path.name == "capture.json" and result_path.name == "result.json"
          and capture_path.parent == result_path.parent, "capture_result_path_mismatch")
    parent = capture_path.parent.resolve(strict=True)
    result = _object(_read_bytes(parent / "result.json", MAX_RESULT_BYTES))
    _need(result.get("schema") == RESULT_SCHEMA, "result_schema_mismatch")
    _need(result.get("fixture") is not True, "fixture_is_not_runtime_observation")
    outcome = result.get("outcome")
    _need(outcome in {"complete", "partial"}, "source_unavailable")
    _need(result.get("merge_allowed") is True
          and result.get("replacement_allowed") is (outcome == "complete"), "result_marker_mismatch")
    _need(result.get("artifact") == "capture.json", "capture_name_mismatch")
    raw = _read_bytes(parent / "capture.json", MAX_CAPTURE_BYTES)
    digest = hashlib.sha256(raw).hexdigest()
    _need(result.get("artifact_sha256") == digest, "capture_hash_mismatch")
    _need(type(result.get("artifact_bytes")) is int and result["artifact_bytes"] == len(raw), "capture_size_mismatch")
    capture = _object(raw)
    _need(capture.get("schema") == CAPTURE_SCHEMA, "capture_schema_mismatch")
    _need(capture.get("fixture") is not True, "fixture_is_not_runtime_observation")
    _need(capture.get("metadata_only") is True and capture.get("raw_content_exported") is False,
          "privacy_marker_mismatch")
    _need(capture.get("host") == scope.host, "host_mismatch")
    source_scope = capture.get("scope")
    _need(isinstance(source_scope, dict) and source_scope.get("repository") == scope.repository
          and source_scope.get("task_domain") == DOMAIN and source_scope.get("producer") == PRODUCER
          and source_scope.get("task_prefix") == scope.task_prefix, "scope_mismatch")
    started, finished = _clock(capture.get("capture_started_at")), _clock(capture.get("capture_finished_at"))
    _need(started <= finished, "invalid_capture_interval")
    _need(type(capture.get("enumeration_complete")) is bool and type(capture.get("truncated")) is bool,
          "invalid_coverage_flags")
    _need(capture.get("health") == ("ok" if outcome == "complete" else "partial"), "outcome_health_mismatch")
    rows, coverage = capture.get("records"), capture.get("coverage")
    _need(isinstance(rows, list) and len(rows) <= MAX_RECORDS and isinstance(coverage, dict)
          and all(_count(coverage.get(key)) for key in COVERAGE_KEYS), "invalid_runtime_coverage")
    _need(coverage["records_emitted"] == len(rows)
          and coverage["records_processed"] >= len(rows)
          and coverage["queue_directories_observed"] >= coverage["records_processed"]
          and coverage["incomplete_records"] <= len(rows), "runtime_coverage_mismatch")
    if outcome == "complete":
        _need(capture["enumeration_complete"] is True and capture["truncated"] is False
              and coverage["failed_records"] == coverage["incomplete_records"] == 0
              and capture.get("errors") == [] and capture.get("errors_omitted", 0) == 0,
              "incomplete_capture_claim")
    return capture, digest


def hydrate_runtime(raw: dict[str, Any]) -> RuntimeRecord | None:
    """Revalidate the allowlisted prior projection before retaining it."""
    try:
        _need(raw.get("namespace") == NAMESPACE and raw.get("task_domain") == DOMAIN, "invalid_cached_domain")
        obs, reported, clocks = raw["source_observation"], raw["reported_receipts"], raw["timestamps"]
        _need(isinstance(obs, dict) and isinstance(reported, dict) and isinstance(clocks, dict), "invalid_cached_runtime")
        _need(all(clocks.get(key) is None for key in ("source_at", "heartbeat_at", "execution_at")), "invalid_cached_clocks")
        scope = ProofScope(raw["repository"], obs["host"], obs["task_prefix"])
        _validate_scope(scope)
        _need(_clock(obs["capture_started_at"]) <= _clock(obs["capture_finished_at"]), "invalid_cached_capture_interval")
        _need(obs.get("provider") == PRODUCER and obs.get("metadata_only") is True
              and obs.get("raw_content_exported") is False, "invalid_cached_source")
        _need(clocks.get("collection_at") == obs["capture_finished_at"], "invalid_cached_collection_clock")
        digest = _digest(obs["capture_sha256"], 64, "capture_sha256")
        _need(digest is not None, "missing_capture_sha256")
        row = {key: raw[key] for key in ("record_id", "task_domain", "task_id", "repository",
                                       "byte_bindings", "byte_binding_status", "artifacts")}
        row["byte_binding_basis"] = raw.get("byte_binding_basis")
        row.update({key: reported.get(key) for key in ("queue_result", "completion", "review")})
        record = _runtime(row, obs, digest, scope)
        first_host = obs.get("first_observed_host", scope.host)
        _text(first_host, "first_observed_host", 256, nullable=False)
        _need(obs.get("capture_host", scope.host) == scope.host, "invalid_cached_capture_host")
        return replace(record, source_observation={**record.source_observation, "first_observed_host": first_host})
    except (ProofCaptureError, KeyError, TypeError, ValueError, AttributeError):
        return None


def collect_proof_runtime(*, capture_path: Path | None, result_path: Path | None, scope: ProofScope,
                          previous: dict[str, RuntimeRecord], now: str
                          ) -> tuple[list[RuntimeRecord], SourceStatus, SourceCoverage]:
    """Merge observed runtime rows; preserve unseen prior rows and their clocks."""
    current, reasons, failed = {}, [], 0
    capture = None
    try:
        _need(capture_path is not None and result_path is not None, "source_not_configured")
        capture, digest = read_capture(capture_path, result_path, scope)
        counts = Counter(row.get("record_id") for row in capture["records"]
                         if isinstance(row, dict) and isinstance(row.get("record_id"), str))
        for row in capture["records"]:
            try:
                record = _runtime(row, capture, digest, scope)
                _need(counts[record.record_id] == 1, "duplicate_runtime_record")
                prior = previous.get(record.record_id)
                if prior is not None:
                    _need((prior.repository, prior.task_domain, prior.task_id)
                          == (record.repository, record.task_domain, record.task_id),
                          "runtime_identity_changed")
                    if prior.source_observation.get("host") != scope.host:
                        artifact_key = lambda artifact: (artifact["name"], artifact["bytes"], artifact["sha256"])
                        _need(sorted(map(artifact_key, prior.artifacts)) == sorted(map(artifact_key, record.artifacts)),
                              "runtime_transfer_artifact_mismatch")
                    record = replace(record, source_observation={
                        **record.source_observation,
                        "first_observed_host": prior.source_observation.get(
                            "first_observed_host", prior.source_observation.get("host")),
                    })
                    loses_receipt = any(prior.reported_receipts.get(key) is not None
                                        and record.reported_receipts.get(key) is None for key in ("review", "completion"))
                    loses_binding = any(prior.byte_bindings.get(key) is True and record.byte_bindings.get(key) is None
                                        for key in REQUIRED_BINDINGS)
                    if (capture["health"] == "partial" and record.byte_binding_status != "mismatched"
                            and (loses_receipt or loses_binding)):
                        # Keep one coherent earlier observation; never splice its review
                        # into a different queue revision or relabel its original clock.
                        reasons.append("incomplete_runtime_companions_retained")
                        continue
                current[record.record_id] = record
            except (ProofCaptureError, KeyError, TypeError, ValueError, AttributeError) as exc:
                failed += 1
                reasons.append(str(exc) if isinstance(exc, ProofCaptureError) else "invalid_runtime_record")
    except (ProofCaptureError, OSError, KeyError, TypeError, ValueError, AttributeError) as exc:
        reasons.append(str(exc) if isinstance(exc, ProofCaptureError) else "capture_read_unavailable")
        capture = None
    handled = len(current)
    for record_id, record in previous.items():
        if record_id not in current:
            current[record_id] = replace(record, missing_reasons={
                **record.missing_reasons,
                "retained": "earlier runtime observation retained; current attempt did not qualify a complete replacement",
            })
    retained = len(current) - handled
    if retained:
        reasons.append(f"retained {retained} prior runtime records with original clocks")
    cov = capture["coverage"] if capture else {}
    if capture:
        incomplete_qualification = any(record.byte_binding_status != "matched" for record in current.values())
        health = SourceHealth.TRUNCATED if capture["truncated"] else (
            SourceHealth.PARTIAL if capture["health"] == "partial" or failed or retained or incomplete_qualification else SourceHealth.OK)
        reasons.append(f"runtime records={handled}; source failures={cov['failed_records']}; "
                       f"incomplete={cov['incomplete_records']}; reported receipts remain outside scientific evidence")
    else:
        health = SourceHealth.UNAVAILABLE
    reason = "; ".join(dict.fromkeys(reasons))
    return list(current.values()), SourceStatus(
        namespace=NAMESPACE, health=health, collection_at=now,
        source_at=capture["capture_finished_at"] if capture else None,
        reason=reason, record_count=len(current),
    ), SourceCoverage(
        family=NAMESPACE, observed=cov.get("queue_directories_observed", 0), handled=handled,
        skipped=max(0, cov.get("records_processed", 0) - handled), inaccessible=0 if capture else 1,
        retained=retained, failed=failed + cov.get("failed_records", 0), note=reason,
    )
