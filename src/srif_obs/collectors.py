"""Bounded read-only collectors for SRIF, Lean/QA TAR, correspondence audits, EuRoC quals, ECC2, and Nasiko."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import hashlib
import itertools
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
from typing import Any
from urllib.parse import urlparse

from . import board_projection, frozen_importer, qa_archive

from .contracts import (
    Applicability,
    ContractViolationError,
    EvaluationEpisode,
    EvidenceLane,
    EvidenceRecord,
    ExecutionStatus,
    HistoricalReceipt,
    LearningProposal,
    ProjectProfile,
    Provenance,
    RuntimeRecord,
    SCHEMA_VERSION,
    SessionObservation,
    Snapshot,
    SourceCoverage,
    SourceHealth,
    SourceStatus,
    TaskObservation,
    Timestamps,
    Verdict,
    VerificationAssessment,
    compute_applicability,
    link_session_to_task,
    validate_owner_join,
)
from .publisher import ImmutableEvidenceStore
from .blade_observation import BladeScope, collect_blade_sessions
from .proof_runtime import ProofScope, collect_proof_runtime, hydrate_runtime

ALLOWED_LINK_SCHEMES = {"https", "http"}
DEFAULT_MAX_JSON_BYTES = 1_048_576
DEFAULT_MAX_EVIDENCE_BYTES = 4_194_304


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _mtime_iso(path: Path) -> str | None:
    try:
        ts = path.stat().st_mtime
        return datetime.fromtimestamp(ts, tz=timezone.utc).replace(microsecond=0).isoformat()
    except OSError:
        return None


def _read_bytes_bounded(
    path: Path,
    allowed_root: Path,
    max_bytes: int = DEFAULT_MAX_EVIDENCE_BYTES,
) -> tuple[bytes | None, bool, str | None]:
    """Read up to max_bytes from a regular file resolved inside allowed_root."""
    try:
        resolved = path.resolve(strict=True)
        root_resolved = allowed_root.resolve(strict=True)
        if not resolved.is_relative_to(root_resolved):
            return None, False, f"path escapes allowed root: {path}"
        st = os.stat(resolved)
        if not stat.S_ISREG(st.st_mode):
            return None, False, f"non-regular file: {path}"
        with resolved.open("rb") as handle:
            data = handle.read(max_bytes + 1)
        if len(data) > max_bytes:
            return None, True, f"truncated: {path} exceeds {max_bytes} bytes"
        return data, False, None
    except PermissionError:
        return None, False, f"permission denied: {path}"
    except FileNotFoundError:
        return None, False, f"missing: {path}"
    except OSError as exc:
        return None, False, f"unreadable ({type(exc).__name__}): {path}"


def _read_json_object_bounded(
    path: Path,
    allowed_root: Path,
    max_bytes: int = DEFAULT_MAX_JSON_BYTES,
) -> tuple[dict[str, Any] | None, bytes | None, bool, str | None]:
    """Capture regular file once into (parsed_dict, raw_bytes, truncated, err)."""
    raw, truncated, err = _read_bytes_bounded(path, allowed_root, max_bytes=max_bytes)
    if err or raw is None:
        return None, None, truncated, err
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, None, False, f"invalid JSON ({type(exc).__name__}): {path}"
    if not isinstance(parsed, dict):
        return None, None, False, f"non-object JSON (expected dict): {path}"
    return parsed, raw, False, None


def _git_rev_parse(repo_dir: Path, ref: str = "HEAD") -> tuple[str | None, str | None]:
    try:
        sha = subprocess.check_output(
            ["git", "-C", str(repo_dir), "rev-parse", ref],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        ).strip()
        branch = subprocess.check_output(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        ).strip()
        return sha, branch
    except (OSError, subprocess.SubprocessError):
        return None, None


def _parse_verdict(raw: Any) -> Verdict | None:
    if isinstance(raw, Verdict):
        return raw
    if isinstance(raw, str) and raw in {v.value for v in Verdict}:
        return Verdict(raw)
    return None


def _map_ecc_state(raw_state: Any) -> ExecutionStatus:
    val = str(raw_state or "").strip().lower()
    if val in {"active", "running", "in_progress"}:
        return ExecutionStatus.RUNNING
    if val in {"completed", "done", "finished"}:
        return ExecutionStatus.COMPLETED
    if val in {"failed", "error"}:
        return ExecutionStatus.FAILED
    if val in {"timed_out", "timeout"}:
        return ExecutionStatus.TIMED_OUT
    if val in {"canceled", "cancelled", "aborted"}:
        return ExecutionStatus.CANCELED
    if val in {"not_run", "pending"}:
        return ExecutionStatus.NOT_RUN
    return ExecutionStatus.UNKNOWN


def _hydrate_timestamps(raw: Any) -> Timestamps:
    if not isinstance(raw, dict):
        return Timestamps()
    return Timestamps(
        collection_at=raw.get("collection_at"),
        source_at=raw.get("source_at"),
        heartbeat_at=raw.get("heartbeat_at"),
        execution_at=raw.get("execution_at"),
        missing_reasons=dict(raw.get("missing_reasons") or {}),
    )


def _hydrate_task(raw: dict[str, Any]) -> TaskObservation | None:
    try:
        c_state = raw.get("canonical_state")
        return TaskObservation(
            task_id=str(raw["task_id"]),
            namespace=str(raw["namespace"]),
            repository=str(raw["repository"]),
            owner=str(raw["owner"]),
            target_branch=str(raw["target_branch"]),
            tested_sha=raw.get("tested_sha"),
            current_sha=raw.get("current_sha"),
            execution=ExecutionStatus(raw["execution"]),
            applicability=Applicability(raw["applicability"]),
            provenance=Provenance(raw["provenance"]),
            timestamps=_hydrate_timestamps(raw.get("timestamps")),
            canonical_state=str(c_state) if c_state is not None else None,
            pr_number=raw.get("pr_number"),
            card_number=raw.get("card_number"),
            missing_reasons=dict(raw.get("missing_reasons") or {}),
            source_observation=dict(raw.get("source_observation") or {}),
        )
    except (KeyError, ValueError, TypeError):
        return None


def _hydrate_evidence(raw: dict[str, Any]) -> EvidenceRecord | None:
    try:
        return EvidenceRecord(
            evidence_id=str(raw["evidence_id"]),
            namespace=str(raw["namespace"]),
            lane=EvidenceLane(raw["lane"]),
            repository=str(raw["repository"]),
            owner=str(raw["owner"]),
            sha256=str(raw["sha256"]),
            byte_length=int(raw["byte_length"]),
            source_path=raw.get("source_path"),
            tested_sha=raw.get("tested_sha"),
            assumptions=list(raw.get("assumptions") or []),
            scope=raw.get("scope"),
            checker=raw.get("checker"),
            recorded_verdict=_parse_verdict(raw.get("recorded_verdict")),
            applicability=Applicability(raw.get("applicability", "unknown")),
            provenance=Provenance(raw.get("provenance", "unverified")),
            correspondence_gaps=list(raw.get("correspondence_gaps") or []),
            timestamps=_hydrate_timestamps(raw.get("timestamps")),
        )
    except (KeyError, ValueError, TypeError):
        return None


def _hydrate_episode(raw: dict[str, Any]) -> EvaluationEpisode | None:
    try:
        return EvaluationEpisode(
            episode_id=str(raw["episode_id"]),
            namespace=str(raw["namespace"]),
            repository=str(raw["repository"]),
            task_id=raw.get("task_id"),
            execution=ExecutionStatus(raw["execution"]),
            verdict=_parse_verdict(raw.get("verdict")),
            applicability=Applicability(raw["applicability"]),
            provenance=Provenance(raw["provenance"]),
            timestamps=_hydrate_timestamps(raw.get("timestamps")),
            summary=raw.get("summary"),
        )
    except (KeyError, ValueError, TypeError):
        return None


def _hydrate_session(raw: dict[str, Any]) -> SessionObservation | None:
    try:
        return SessionObservation(
            session_id=str(raw["session_id"]),
            namespace=str(raw["namespace"]),
            source_kind=str(raw["source_kind"]),
            repository=raw.get("repository"),
            task_id=raw.get("task_id"),
            worktree=raw.get("worktree"),
            sha=raw.get("sha"),
            linked=bool(raw.get("linked", False)),
            execution=ExecutionStatus(raw["execution"]),
            provenance=Provenance(raw["provenance"]),
            timestamps=_hydrate_timestamps(raw.get("timestamps")),
            link_reason=raw.get("link_reason"),
            note=raw.get("note"),
            host=raw.get("host"),
            role=raw.get("role"),
            run_id=raw.get("run_id"),
            base_sha=raw.get("base_sha"),
            source_observation=dict(raw.get("source_observation") or {}),
        )
    except (KeyError, ValueError, TypeError):
        return None


def _retain_unobserved(
    current: dict[str, Any],
    prior: dict[str, Any],
    reasons: list[str],
    label: str,
) -> int:
    retained = 0
    for record_id, previous in prior.items():
        if record_id not in current:
            current[record_id] = previous
            retained += 1
    if retained:
        reasons.append(
            f"{label}: retained {retained} prior observations not observed in the current bounded scan; "
            "original timestamps preserved"
        )
    return retained


def _bounded_dirs(root: Path, limit: int, *, prefix: str | None = None) -> tuple[list[Path], bool, list[str]]:
    found: list[Path] = []
    reasons: list[str] = []
    try:
        with os.scandir(root) as entries:
            for entry in entries:
                if prefix is not None and not entry.name.startswith(prefix):
                    continue
                if not entry.is_dir():
                    continue
                found.append(Path(entry.path))
                if len(found) == limit + 1:
                    break
    except OSError as exc:
        reasons.append(f"directory enumeration failed ({type(exc).__name__}): {root}")
    truncated = len(found) > limit
    if truncated:
        reasons.append(f"directory coverage truncated after {limit} entries: {root}; total count unknown")
    return sorted(found[:limit]), truncated, reasons


def _prior_by_id(previous_snapshot: dict[str, Any] | None, section: str, namespace: str, id_field: str, hydrator: Any) -> dict[str, Any]:
    if not isinstance(previous_snapshot, dict):
        return {}
    items = previous_snapshot.get(section, [])
    if not isinstance(items, list):
        return {}
    out: dict[str, Any] = {}
    for item in items:
        if isinstance(item, dict) and item.get("namespace") == namespace:
            obj = hydrator(item)
            if obj is not None:
                out[getattr(obj, id_field)] = obj
    return out


@dataclass(frozen=True)
class CollectorConfig:
    repo_root: Path
    srif_vio_checkout: Path
    rc003_accept_dir: Path
    qa_profile_path: Path
    qa_admission_live_path: Path
    qa_results_dir: Path
    srif_fleet_dir: Path
    lean_replay_dir: Path
    ecc_db_path: Path
    nasiko_status_path: Path | None
    evidence_dir: Path
    links: dict[str, str]
    board_facts_path: Path | None = None
    ecc_linkage_path: Path | None = None
    qa_consume_path: Path | None = None
    qa_consume_git_blob: str | None = None
    c001_freeze_dir: Path | None = None
    frozen_inventory_path: Path | None = None
    frozen_git_dir: Path | None = None
    frozen_state_dir: Path | None = None
    frozen_extras_receipt_path: Path | None = None
    pr149_archive_path: Path | None = None
    c000_receipt_path: Path | None = None
    fleet_runtime_receipt_path: Path | None = None
    native_sessions_dir: Path | None = None
    native_delivery_dir: Path | None = None
    frozen_extras_receipt_sha256: str | None = None
    c000_receipt_sha256: str | None = None
    fleet_runtime_receipt_sha256: str | None = None
    native_delivery_receipt_sha256: str | None = None
    native_delivery_receipts: dict[str, str] = field(default_factory=dict)
    native_invocation_dir: Path | None = None
    native_invocation_receipts: dict[str, str] = field(default_factory=dict)
    native_invocation_host: str | None = None
    github_history_projection_path: Path | None = None
    github_history_capture_path: Path | None = None
    github_history_projection_sha256: str | None = None
    github_history_capture_sha256: str | None = None
    board_capture_path: Path | None = None
    board_capture_result_path: Path | None = None
    board_expected_project_id: str | None = None
    blade_capture_path: Path | None = None
    blade_result_path: Path | None = None
    blade_expected_host: str | None = None
    max_evidence_bytes: int = DEFAULT_MAX_EVIDENCE_BYTES
    proof_capture_path: Path | None = None
    proof_result_path: Path | None = None
    proof_expected_host: str | None = None
    proof_task_prefix: str = "WOR"


def _validate_links(links: dict[str, str]) -> dict[str, str]:
    clean: dict[str, str] = {}
    for key, val in links.items():
        parsed = urlparse(val)
        if parsed.scheme not in ALLOWED_LINK_SCHEMES or not parsed.netloc:
            raise ContractViolationError(f"Unsafe link URL for {key!r}: {val!r}")
        clean[key] = val
    return clean


_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)


def _parse_tz_iso(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt


def _validate_usage(usage: Any) -> tuple[int, int, int, int] | None:
    """Return (total, fresh, cached, output) if usage dict has valid non-negative ints with cached<=input."""
    if not isinstance(usage, dict):
        return None
    in_tok = usage.get("input_tokens")
    cached_tok = usage.get("cached_input_tokens")
    out_tok = usage.get("output_tokens")
    if (
        type(in_tok) is not int
        or type(cached_tok) is not int
        or type(out_tok) is not int
        or in_tok < 0
        or cached_tok < 0
        or out_tok < 0
        or cached_tok > in_tok
    ):
        return None
    return in_tok + out_tok, in_tok - cached_tok, cached_tok, out_tok


def _native_revision_scope(binding: dict[str, Any]) -> str:
    scope = binding.get("revision_scope")
    return scope if scope in ("session_initial_revision", "invocation_pre_post_head") else "legacy_unspecified"


def _native_usage_metadata(usage: Any) -> dict[str, int | None] | None:
    if not isinstance(usage, dict):
        return None
    return {
        key: value if type(value) is int and 0 <= value < 2**64 else None
        for key in ("input_tokens", "output_tokens", "cached_input_tokens", "cache_write_input_tokens")
        for value in (usage.get(key),)
    }


def _scan_native_sidecars_and_deliveries(
    cfg: CollectorConfig,
) -> tuple[list[tuple[dict[str, Any], dict[str, Any] | None]], bool, int, int, int, list[str]]:
    """Bounded scan & strict validation of codex-rollout-adapter sidecars + pinned delivery receipts."""
    reasons: list[str] = []
    trunc = False
    obs = skipped = inacc = 0
    results: list[tuple[dict[str, Any], dict[str, Any] | None]] = []

    delivery_pins = cfg.native_delivery_receipts
    if not isinstance(delivery_pins, dict):
        reasons.append("invalid native_delivery_receipts event-to-digest mapping")
        delivery_pins = {}
    oversized_pins = len(delivery_pins) > 1024
    if oversized_pins:
        reasons.append("native_delivery_receipts mapping exceeds 1024 events")
    elif any(
        not isinstance(key, str) or not _UUID_RE.fullmatch(key)
        or not isinstance(value, str) or not _HEX64_RE.fullmatch(value)
        for key, value in delivery_pins.items()
    ):
        reasons.append("invalid native_delivery_receipts event-to-digest mapping")

    delivery_by_key: dict[tuple[str, str, str, str, str, str], dict[str, Any]] = {}
    if cfg.native_delivery_dir and cfg.native_delivery_dir.exists():
        try:
            with os.scandir(cfg.native_delivery_dir) as it:
                raw_all_d = list(itertools.islice(it, 65))
        except OSError as exc:
            raw_all_d = []
            reasons.append(f"native_delivery_dir unreadable: {exc}")
        if len(raw_all_d) > 64:
            trunc = True
            raw_all_d = raw_all_d[:64]
        raw_d = [e for e in raw_all_d if e.is_file(follow_symlinks=False) and e.name.endswith(".json")]
        if len(raw_d) > 20:
            trunc = True
            raw_d = raw_d[:20]
        for entry in sorted(raw_d, key=lambda e: e.name):
            dp = Path(entry.path)
            nd, nd_raw, nd_trunc, nd_err = _read_json_object_bounded(dp, cfg.native_delivery_dir)
            if nd_trunc:
                trunc = True
            if nd is None or nd_raw is None:
                if nd_err:
                    reasons.append(nd_err)
                continue
            if (
                nd.get("schema") != "srif.native-delivery-readback.v1"
                or nd.get("verified_delivery") is not True
                or nd.get("fixture") is not False
            ):
                continue
            event_id = nd.get("event_id")
            scoped_pin = isinstance(event_id, str) and event_id in delivery_pins
            if scoped_pin and oversized_pins:
                # Keep key ownership even for an invalid scope: never fall back
                # from an explicit event pin to the independent legacy pin.
                continue
            expected_pin = (delivery_pins[event_id]
                            if scoped_pin
                            else cfg.native_delivery_receipt_sha256)
            if not expected_pin:
                reasons.append("native delivery receipt pin missing; cannot qualify receipt as VERIFIED")
                continue
            if not isinstance(expected_pin, str) or not _HEX64_RE.fullmatch(expected_pin):
                reasons.append(f"invalid native delivery receipt pin: {dp.name}")
                continue
            nd_sha = hashlib.sha256(nd_raw).hexdigest()
            if nd_sha != expected_pin.lower():
                reasons.append(f"native-delivery sha mismatch: {dp.name}")
                continue
            nb = nd.get("binding") if isinstance(nd.get("binding"), dict) else {}
            d_key = (
                str(nd.get("event_id") or ""),
                str(nd.get("source_session_id") or ""),
                str(nd.get("turn_id") or ""),
                str(nb.get("run_id") or ""),
                str(nb.get("candidate_sha") or ""),
                str(nd.get("event_sha256") or ""),
            )
            if all(d_key):
                delivery_by_key[d_key] = nd

    allowed_remotes = {"github.com/k0stia/srif_vio"}
    if cfg.native_sessions_dir and cfg.native_sessions_dir.exists():
        sub_dirs, dir_trunc, dir_reasons = _bounded_dirs(cfg.native_sessions_dir, 20)
        if dir_trunc:
            trunc = True
        reasons.extend(dir_reasons)
        for sdir in sub_dirs:
            try:
                with os.scandir(sdir) as it:
                    raw_all_sc = list(itertools.islice(it, 65))
            except OSError as exc:
                inacc += 1
                reasons.append(f"unreadable {sdir}: {exc}")
                continue
            if len(raw_all_sc) > 64:
                trunc = True
                raw_all_sc = raw_all_sc[:64]
            raw_sc = sorted(
                (e for e in raw_all_sc if e.is_file(follow_symlinks=False) and e.name.endswith(".json")),
                key=lambda e: e.name,
            )
            if len(raw_sc) > 20:
                trunc = True
                raw_sc = raw_sc[:20]
            for entry in raw_sc:
                sc_path = Path(entry.path)
                obs += 1
                sc, _, sc_trunc, sc_err = _read_json_object_bounded(sc_path, cfg.native_sessions_dir)
                if sc_trunc:
                    trunc = True
                if sc is None:
                    skipped += 1
                    if sc_err:
                        reasons.append(sc_err)
                    continue
                if sc.get("schema") != "srif.selected-rollout.v1" or sc.get("source_kind") != "codex-rollout-adapter":
                    skipped += 1
                    reasons.append(f"rejected sidecar {sc_path.name}: invalid schema or source_kind")
                    continue
                binding = sc.get("binding") if isinstance(sc.get("binding"), dict) else {}
                remote = str(binding.get("repo_remote") or "").lower()
                cand_sha = str(binding.get("candidate_sha") or "")
                run_id = str(binding.get("run_id") or "")
                sid = str(sc.get("session_id") or "")
                turn_id = str(sc.get("turn_id") or "")
                event_id = str(sc.get("event_id") or "")
                event_sha = str(sc.get("event_sha256") or "")
                dt_start = _parse_tz_iso(sc.get("started_at"))
                dt_end = _parse_tz_iso(sc.get("ended_at"))
                if (
                    remote not in allowed_remotes
                    or not _HEX40_RE.fullmatch(cand_sha)
                    or not run_id
                    or not _UUID_RE.fullmatch(sid)
                    or not _UUID_RE.fullmatch(turn_id)
                    or not _UUID_RE.fullmatch(event_id)
                    or not _HEX64_RE.fullmatch(event_sha)
                    or dt_start is None
                    or dt_end is None
                    or dt_end < dt_start
                    or sc.get("canonical_vio_task_id") is not None
                ):
                    skipped += 1
                    reasons.append(f"rejected sidecar {sc_path.name}: failed UUID/SHA/timestamp/remote/binding validation")
                    continue

                d_match = delivery_by_key.get((event_id, sid, turn_id, run_id, cand_sha, event_sha))
                if d_match is not None:
                    if (
                        d_match.get("binding") != binding
                        or d_match.get("native_started_at") != sc.get("started_at")
                        or d_match.get("native_ended_at") != sc.get("ended_at")
                        or d_match.get("observed_usage") != sc.get("observed_usage")
                    ):
                        reasons.append(f"delivery receipt conflict for {event_id}")
                        d_match = None

                results.append((sc, d_match))
    elif cfg.native_sessions_dir is not None:
        inacc = 1
        reasons.append(f"missing native_sessions_dir: {cfg.native_sessions_dir}")
    return results, trunc, obs, skipped, inacc, reasons


def _native_link_matches_delivery(session: SessionObservation, sidecar: dict[str, Any]) -> bool:
    """A session-level snapshot cannot lend a different turn its canonical link."""
    source, binding = session.source_observation, sidecar["binding"]
    link = source.get("task_link")
    return (
        session.namespace == "nasiko_srif" and session.linked and bool(session.task_id)
        and session.session_id == source.get("source_session_id") == sidecar["session_id"]
        and source.get("turn_id") == sidecar["turn_id"]
        and source.get("event_id") == sidecar["event_id"]
        and session.run_id == binding["run_id"]
        and isinstance(link, dict) and link.get("invocation_id") == binding["run_id"]
        and link.get("task_id") == session.task_id
    )


def project_native_sessions_to_ecc_db(cfg: CollectorConfig, observed_sessions=()) -> int:
    """Durably upsert validated codex-rollout-adapter sessions into derived scoped ECC replica."""
    if not cfg.ecc_db_path.parent.exists():
        cfg.ecc_db_path.parent.mkdir(parents=True, exist_ok=True)
    items, _, _, _, _, _ = _scan_native_sidecars_and_deliveries(cfg)
    observed_sessions = tuple(observed_sessions)
    unlinked_ids = {s.session_id for s in observed_sessions if s.namespace == "nasiko_srif" and not s.linked}
    if not items and not unlinked_ids:
        return 0
    conn = sqlite3.connect(str(cfg.ecc_db_path), timeout=2.0)
    try:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS sessions (
              id TEXT PRIMARY KEY, task TEXT, project TEXT, task_group TEXT, agent_type TEXT,
              harness TEXT, detected_harnesses_json TEXT, working_dir TEXT, state TEXT, pid INTEGER,
              worktree_path TEXT, worktree_branch TEXT, worktree_base TEXT,
              input_tokens INTEGER, output_tokens INTEGER, tokens_used INTEGER, tool_calls INTEGER,
              files_changed INTEGER, duration_secs REAL, cost_usd REAL,
              created_at TEXT, updated_at TEXT, last_heartbeat_at TEXT
            )"""
        )
        # A missing sidecar still leaves a historical ECC row. Remove only its
        # current canonical label when the snapshot can no longer qualify it;
        # preserve the delivered turn's identity, clocks, usage and other fields.
        for sid in unlinked_ids:
            row = conn.execute(
                "SELECT task FROM sessions WHERE id=? AND harness='codex-rollout-adapter' "
                "AND task_group='github-project-2'", (sid,),
            ).fetchone()
            if row is not None:
                title = re.sub(r"(?<=\| )canonical_vio_task=[^ |]*", "canonical_vio_task=null", str(row[0] or ""))
                title = title.replace("[github-project-2 |", "[unknown |")
                conn.execute(
                    "UPDATE sessions SET task=?, task_group='unknown' WHERE id=? "
                    "AND harness='codex-rollout-adapter' AND task_group='github-project-2' AND task IS ?",
                    (title, sid, row[0]),
                )
        projected = 0
        for sc, d_match in items:
            if d_match is None:
                continue
            sid = str(sc["session_id"])
            binding = sc["binding"]
            ext_task = binding.get("task_id")
            observed = next((s for s in observed_sessions if _native_link_matches_delivery(s, sc)), None)
            canonical = observed.task_id if observed else None
            t_domain = "github-project-2" if canonical else ("linear-infrastructure" if ext_task == "WOR-256" else "unknown")
            revision_scope = _native_revision_scope(binding)
            parsed_usage = _validate_usage(sc.get("observed_usage"))
            if parsed_usage is not None:
                tot_tok, _, _, out_tok = parsed_usage
                in_tok: int | None = int(sc["observed_usage"]["input_tokens"])
            else:
                in_tok = out_tok = tot_tok = None
            tools_count = len(sc["observed_tools"]) if isinstance(sc.get("observed_tools"), list) else None
            dt_s = _parse_tz_iso(sc["started_at"])
            dt_e = _parse_tz_iso(sc["ended_at"])
            dur = (dt_e - dt_s).total_seconds() if dt_s and dt_e else None
            conn.execute(
                """INSERT OR REPLACE INTO sessions (
                    id, task, project, task_group, agent_type, harness, working_dir, state,
                    worktree_path, worktree_branch, worktree_base,
                    input_tokens, output_tokens, tokens_used, tool_calls,
                    duration_secs, created_at, updated_at, last_heartbeat_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    sid,
                    f"{ext_task} [{t_domain} | canonical_vio_task={canonical or 'null'} | revision_scope={revision_scope}"
                    " | tested_sha=unknown | codex-rollout-adapter]",
                    "K0stIa/srif_vio",
                    t_domain,
                    "codex-rollout-adapter",
                    "codex-rollout-adapter",
                    binding.get("repo_root"),
                    "completed",
                    binding.get("repo_root"),
                    "HEAD",
                    binding.get("candidate_sha"),
                    in_tok,
                    out_tok,
                    tot_tok,
                    tools_count,
                    dur,
                    sc["started_at"],
                    sc["ended_at"],
                    None,
                ),
            )
            projected += 1
        conn.commit()
        return projected
    finally:
        conn.close()


def collect_snapshot(
    cfg: CollectorConfig,
    previous_snapshot: dict[str, Any] | None = None,
) -> Snapshot:
    """Collect read-only observations from explicit bounded sources."""
    now = utc_now_iso()
    links = _validate_links(cfg.links)
    store = ImmutableEvidenceStore(cfg.evidence_dir)
    sources: list[SourceStatus] = []
    coverage: list[SourceCoverage] = []
    historical_receipts: list[HistoricalReceipt] = []
    runtime_records: list[RuntimeRecord] = []
    tasks: list[TaskObservation] = []
    evidence: list[EvidenceRecord] = []
    assessments: list[VerificationAssessment] = []
    episodes: list[EvaluationEpisode] = []
    sessions: list[SessionObservation] = []
    learning: list[LearningProposal] = []

    infra_commit, _ = _git_rev_parse(cfg.repo_root)
    current_sha, current_branch = _git_rev_parse(cfg.srif_vio_checkout)

    # 1. RC-003 gate-config & staged-manifest
    gate_cfg, _, gate_trunc, gate_err = _read_json_object_bounded(
        cfg.rc003_accept_dir / "gate-config.json", cfg.rc003_accept_dir
    )
    staged, _, staged_trunc, staged_err = _read_json_object_bounded(
        cfg.rc003_accept_dir / "staged-manifest.json", cfg.rc003_accept_dir
    )
    qa_prof, _, prof_trunc, prof_err = _read_json_object_bounded(
        cfg.qa_profile_path, cfg.qa_profile_path.parent
    )

    target_branch = (gate_cfg or {}).get("base_branch") or "unknown"
    raw_auto = (gate_cfg or {}).get("merge_policy", {}).get("allow_auto_on_production")
    allow_auto = raw_auto if isinstance(raw_auto, bool) else None
    repo_name = "K0stIa/srif_vio"
    staged_revisions = {
        "board_revision": (staged or {}).get("board_revision"),
        "dispatch_revision": (staged or {}).get("dispatch_revision"),
        "code_revision": (staged or {}).get("revision"),
    }
    missing_profile_reasons: dict[str, str] = {}
    if gate_err:
        missing_profile_reasons["gate_config"] = gate_err
    if allow_auto is None:
        missing_profile_reasons["allow_auto_on_production"] = "missing or non-boolean literal in gate-config.json"
    if staged_err:
        missing_profile_reasons["staged_manifest"] = staged_err
    if current_sha is None:
        missing_profile_reasons["current_sha"] = f"git rev-parse failed for {cfg.srif_vio_checkout}"

    profile = ProjectProfile(
        id="srif_vio",
        name="SRIF VIO Observability",
        repository=repo_name,
        target_branch=target_branch,
        current_branch=current_branch,
        current_sha=current_sha,
        allow_auto_on_production=allow_auto,
        staged_revisions=staged_revisions,
        missing_reasons=missing_profile_reasons,
    )

    rc_trunc = gate_trunc or staged_trunc or prof_trunc
    rc_health = (
        SourceHealth.TRUNCATED
        if rc_trunc
        else (SourceHealth.OK if (gate_cfg and staged) else (SourceHealth.PARTIAL if (gate_cfg or staged) else SourceHealth.UNAVAILABLE))
    )
    sources.append(
        SourceStatus(
            namespace="rc003_accept",
            health=rc_health,
            collection_at=now,
            source_at=_mtime_iso(cfg.rc003_accept_dir / "staged-manifest.json"),
            reason="; ".join(x for x in (gate_err, staged_err, prof_err) if x) or None,
            record_count=1 if staged else 0,
        )
    )

    # 2. Canonical Board Tasks (invokes board_projection.normalize_capture when capture+result supplied; otherwise unavailable)
    prior_tasks_map = _prior_by_id(previous_snapshot, "tasks", "canonical_board", "task_id", _hydrate_task)
    board_data: dict[str, Any] | None = None
    board_err: str | None = None
    board_trunc = False
    if cfg.board_capture_path is not None and cfg.board_capture_result_path is not None and cfg.board_expected_project_id:
        cap_path, res_path = cfg.board_capture_path, cfg.board_capture_result_path
        if cap_path.parent == res_path.parent:
            # Pin one immutable attempt before reading the capture/receipt pair.
            attempt_root = cap_path.parent.resolve()
            cap_path, res_path = attempt_root / cap_path.name, attempt_root / res_path.name
        cap_raw, cap_trunc, cap_err = _read_bytes_bounded(cap_path, cap_path.parent, max_bytes=16 * 1024 * 1024)
        res_obj, _, res_trunc, res_err = _read_json_object_bounded(res_path, res_path.parent)
        board_trunc = cap_trunc or res_trunc
        if cap_raw is not None and res_obj is not None and not board_trunc:
            try:
                scope = board_projection.ExpectedScope(
                    repository=repo_name,
                    repository_database_id=1274539300,
                    owner_login="K0stIa",
                    owner_database_id=1167576,
                    project_id=cfg.board_expected_project_id,
                    project_number=2,
                    dispatcher="Super Board",
                    target_branch=target_branch,
                )
                board_data = board_projection.normalize_capture(cap_raw, res_obj, scope)
            except board_projection.MappingRejected as exc:
                board_err = f"board_projection rejected: {exc}"
        else:
            board_err = cap_err or res_err or "unreadable board capture"
    else:
        board_err = "unavailable: no pinned read-only canonical board capture configured"

    board_source = (board_data or {}).get("source") if isinstance(board_data, dict) else None
    board_valid = (
        isinstance(board_data, dict)
        and board_data.get("schema") == "srif.canonical-board-facts.v1"
        and isinstance(board_data.get("tasks"), list)
        and isinstance(board_source, dict)
        and board_source.get("pagination_complete") is True
        and isinstance(board_source.get("capture_sha256"), str)
        and len(board_source.get("capture_sha256") or "") == 64
    )
    if board_data is not None and not board_valid and not board_err:
        board_err = "rejected canonical board export: missing srif.canonical-board-facts.v1, pagination_complete, or capture_sha256"

    if board_valid and board_data is not None and isinstance(board_source, dict):
        raw_tasks = board_data["tasks"]
        validate_owner_join([t for t in raw_tasks if isinstance(t, dict)], key_field="task_id")
        board_merged: dict[str, TaskObservation] = {}
        board_reasons: list[str] = []
        fresh_count = 0
        for item in raw_tasks:
            if not isinstance(item, dict) or item.get("repository") != repo_name:
                continue
            tid = str(item.get("task_id") or "")
            owner = str(item.get("owner") or "")
            canon_state_raw = item.get("canonical_state")
            canon_state = str(canon_state_raw) if canon_state_raw is not None else None
            if not tid or owner != "Super Board":
                continue
            if tid in prior_tasks_map and prior_tasks_map[tid].owner != owner:
                board_reasons.append(f"owner conflict against prior for {tid}")
                continue
            tested_sha = item.get("tested_sha")
            task_curr_sha = item.get("current_sha")
            exec_raw = str(item.get("execution") or "unknown").lower()
            exec_st = ExecutionStatus(exec_raw) if exec_raw in {e.value for e in ExecutionStatus} else ExecutionStatus.UNKNOWN
            board_merged[tid] = TaskObservation(
                task_id=tid,
                namespace="canonical_board",
                repository=repo_name,
                owner=owner,
                target_branch=str(item.get("target_branch") or target_branch),
                tested_sha=tested_sha,
                current_sha=task_curr_sha,
                execution=exec_st,
                applicability=compute_applicability(tested_sha, task_curr_sha),
                provenance=Provenance.UNVERIFIED,
                timestamps=Timestamps(
                    collection_at=str(item.get("collection_at") or now),
                    source_at=item.get("source_at"),
                    heartbeat_at=None,
                    execution_at=None,
                    missing_reasons=dict(item.get("missing_reasons") or {}),
                ),
                canonical_state=canon_state,
                pr_number=item.get("pr_number"),
                card_number=item.get("card_number"),
                missing_reasons=dict(item.get("missing_reasons") or {}),
                source_observation=dict(item.get("source_observation") or {}),
            )
            fresh_count += 1
        _retain_unobserved(board_merged, prior_tasks_map, board_reasons, "Canonical board")
        tasks.extend(board_merged.values())
        retained_count = max(0, len(board_merged) - fresh_count)
        unresolved_count = len(board_source.get("unbound_items") or board_data.get("unbound_items") or [])
        b_health = (
            SourceHealth.TRUNCATED
            if board_trunc
            else (SourceHealth.PARTIAL if (board_reasons or board_source.get("health") == "partial" or retained_count > 0) else SourceHealth.OK)
        )
        sources.append(
            SourceStatus(
                namespace="canonical_board",
                health=b_health,
                collection_at=now,
                source_at=board_source.get("source_observed_at"),
                reason="; ".join(board_reasons) or board_source.get("partial_reason"),
                record_count=len(tasks),
            )
        )
        coverage.append(
            SourceCoverage(
                family="canonical_board",
                observed=len(raw_tasks),
                handled=fresh_count,
                retained=retained_count,
                skipped=len(raw_tasks) - fresh_count,
                inaccessible=unresolved_count,
            )
        )
    else:
        prior_tasks = list(prior_tasks_map.values())
        tasks.extend(prior_tasks)
        sources.append(
            SourceStatus(
                namespace="canonical_board",
                health=SourceHealth.TRUNCATED if board_trunc else SourceHealth.UNAVAILABLE,
                collection_at=now,
                source_at=None,
                reason=board_err or "canonical board capture missing or invalid",
                record_count=len(prior_tasks),
            )
        )
        coverage.append(SourceCoverage(family="canonical_board", observed=0, handled=0, retained=len(prior_tasks), skipped=0, inaccessible=1, note=board_err))

    # 3. Formal QA Admission & Results (reads manifest.json + evidence.tar -> qa-result.json)
    live_data, _, live_trunc, live_err = _read_json_object_bounded(
        cfg.qa_admission_live_path, cfg.qa_admission_live_path.parent
    )
    progress_data, _, prog_trunc, prog_err = _read_json_object_bounded(
        cfg.qa_results_dir / "progress.json", cfg.qa_results_dir
    )

    qa_heads = (qa_prof or {}).get("heads", {}) if isinstance(qa_prof, dict) else {}
    qa_trunc = live_trunc or prog_trunc or prof_trunc
    qa_reasons = [x for x in (prof_err, live_err, prog_err) if x]
    prior_qa_ev = _prior_by_id(previous_snapshot, "evidence", "rc003_qa", "evidence_id", _hydrate_evidence)
    prior_qa_ep = _prior_by_id(previous_snapshot, "episodes", "rc003_qa", "episode_id", _hydrate_episode)
    qa_ev_merged: dict[str, EvidenceRecord] = {}
    qa_ep_merged: dict[str, EvaluationEpisode] = {}
    qa_obs = qa_handled = qa_skipped = qa_failed = qa_inacc = 0

    if cfg.qa_results_dir.exists():
        qa_entries, dir_trunc, dir_reasons = _bounded_dirs(cfg.qa_results_dir, 50)
        if dir_trunc:
            qa_trunc = True
        qa_reasons.extend(dir_reasons)

        signer: qa_archive.TrustedSigner | None = None
        if cfg.qa_consume_path and cfg.qa_consume_git_blob:
            try:
                signer = qa_archive.signer_from_pinned_code(
                    cfg.qa_consume_path,
                    cfg.qa_consume_git_blob,
                )
            except (qa_archive.ImportRejected, OSError) as exc:
                qa_inacc += 1
                qa_reasons.append(f"QA trust anchor rejected: {exc}")
        else:
            qa_reasons.append("QA trust anchor not configured (qa_consume_path/qa_consume_git_blob required)")

        for entry in qa_entries:
            qa_obs += 1
            if entry.name == ".staging":
                qa_skipped += 1
                continue
            if signer is None:
                qa_skipped += 1
                continue

            try:
                qa_snap = qa_archive.capture_job(entry)
                imp = qa_archive.import_integrity(qa_snap, signer, expected_job_id=entry.name)
            except (qa_archive.ImportRejected, OSError) as exc:
                err_str = str(exc)
                if "permission denied" in err_str.lower() or isinstance(exc, PermissionError):
                    qa_inacc += 1
                else:
                    qa_skipped += 1
                qa_reasons.append(f"QA job {entry.name} rejected: {err_str}")
                continue

            r = imp.record
            if r.repository != repo_name:
                qa_skipped += 1
                qa_reasons.append(f"rejected QA job {entry.name}: repository mismatch ({r.repository})")
                continue

            manifest_digest = ""
            manifest_len = 0
            try:
                for art in imp.artifacts:
                    d, n = store.put(f"qa-{r.job_id}-{art.name}", art.data)
                    if art.name == "manifest.json":
                        manifest_digest, manifest_len = d, n
            except (OSError, ValueError) as exc:
                qa_failed += 1
                qa_reasons.append(f"QA job {entry.name} artifact persistence failed: {exc}")
                continue

            pinned_head = qa_heads.get(str(r.pr)) if r.pr is not None else None
            src_time = _mtime_iso(entry / "manifest.json")
            app = Applicability.UNKNOWN
            if current_sha and r.tested_head_sha:
                app = Applicability.CURRENT if current_sha == r.tested_head_sha else Applicability.HISTORICAL
            elif r.tested_head_sha:
                app = Applicability.HISTORICAL

            st_str = r.reported_status.lower()
            if st_str == "pass":
                recorded_verdict: Verdict | None = Verdict.VERIFIED
                exec_st = ExecutionStatus.COMPLETED
            elif st_str == "fail":
                recorded_verdict = Verdict.NOT_VERIFIED
                exec_st = ExecutionStatus.FAILED
            else:
                recorded_verdict = None
                exec_st = ExecutionStatus.UNKNOWN

            assumptions = [
                f"profile={r.profile}",
                f"assessment_scope={r.assessment_scope}",
                f"independent_profile_qualification={r.independent_profile_qualification}",
            ]
            if pinned_head and r.tested_head_sha and pinned_head == r.tested_head_sha:
                assumptions.append("qa_profile_pinned_head_match=true")

            ev_id = f"qa-manifest-{r.job_id}"
            qa_ts = Timestamps(
                collection_at=now,
                source_at=src_time,
                execution_at=None,
                missing_reasons={"execution_at": r.execution_time_reason},
            )
            ev_rec = EvidenceRecord(
                evidence_id=ev_id,
                namespace="rc003_qa",
                lane=EvidenceLane.MATH_PROOF,
                repository=repo_name,
                owner="srif-rc003-qa",
                sha256=manifest_digest,
                byte_length=manifest_len,
                source_path=str(entry / "manifest.json"),
                tested_sha=r.tested_head_sha,
                assumptions=assumptions,
                scope=f"PR #{r.pr} QA job {r.job_id[:12]} ({r.profile})",
                checker=f"qa_archive ({r.provenance})",
                recorded_verdict=recorded_verdict,
                applicability=app,
                provenance=Provenance.VERIFIED,
                correspondence_gaps=[],
                timestamps=qa_ts,
            )
            ep_rec = EvaluationEpisode(
                episode_id=f"ep-{ev_id}",
                namespace="rc003_qa",
                repository=repo_name,
                task_id=None,
                execution=exec_st,
                verdict=recorded_verdict,
                applicability=app,
                provenance=Provenance.VERIFIED,
                timestamps=qa_ts,
                summary=f"QA job {r.job_id[:12]} (pr={r.pr}, head={str(r.tested_head_sha or '')[:12]})",
            )
            qa_ev_merged[ev_rec.evidence_id] = ev_rec
            qa_ep_merged[ep_rec.episode_id] = ep_rec
            qa_handled += 1
    else:
        qa_inacc += 1
        qa_reasons.append(f"missing qa_results_dir: {cfg.qa_results_dir}")

    _retain_unobserved(qa_ev_merged, prior_qa_ev, qa_reasons, "QA evidence")
    _retain_unobserved(qa_ep_merged, prior_qa_ep, qa_reasons, "QA episodes")
    evidence.extend(qa_ev_merged.values())
    episodes.extend(qa_ep_merged.values())

    qa_health = SourceHealth.TRUNCATED if qa_trunc else (
        SourceHealth.UNAVAILABLE if not cfg.qa_results_dir.exists() else (
            SourceHealth.PARTIAL if qa_reasons else SourceHealth.OK
        )
    )
    sources.append(
        SourceStatus(
            namespace="rc003_qa",
            health=qa_health,
            collection_at=now,
            source_at=_mtime_iso(cfg.qa_results_dir / "progress.json"),
            reason="; ".join(qa_reasons) or None,
            record_count=len(qa_ep_merged),
        )
    )
    qa_retained = max(0, len(qa_ep_merged) - qa_handled)
    coverage.append(
        SourceCoverage(
            family="formal_qa",
            observed=qa_obs,
            handled=qa_handled,
            retained=qa_retained,
            skipped=qa_skipped,
            failed=qa_failed,
            inaccessible=qa_inacc,
        )
    )

    # 4. Lean Formal Replay & Legacy Proof Receipts (lean_formal -> MATH_PROOF)
    prior_lean = _prior_by_id(previous_snapshot, "evidence", "lean_formal", "evidence_id", _hydrate_evidence)
    lean_merged: dict[str, EvidenceRecord] = {}
    lean_replay_qr = cfg.lean_replay_dir / "qa" / "evidence" / "qa-result.json"
    lean_reasons: list[str] = []
    if lean_replay_qr.exists():
        lr_data, raw_lr, lr_trunc, lr_err = _read_json_object_bounded(lean_replay_qr, cfg.lean_replay_dir)
        if lr_data is not None and raw_lr is not None:
            ev_id = "lean-replay-v419-qa-result"
            digest, byte_len = store.put(ev_id, raw_lr)
            lean_merged[ev_id] = EvidenceRecord(
                evidence_id=ev_id,
                namespace="lean_formal",
                lane=EvidenceLane.MATH_PROOF,
                repository=repo_name,
                owner="srif-lean-replay",
                sha256=digest,
                byte_length=byte_len,
                source_path=str(lean_replay_qr),
                tested_sha=lr_data.get("head_sha"),
                assumptions=["Lean 4.19.0 historical replay evidence"],
                scope=f"lean replay pr={lr_data.get('pr')}",
                checker=str((lr_data.get("runtime") or {}).get("lean") or "lean-4.19.0"),
                recorded_verdict=Verdict.VERIFIED if str(lr_data.get("status") or "").lower() == "pass" else None,
                applicability=compute_applicability(lr_data.get("head_sha"), current_sha, is_historical=True),
                provenance=Provenance.UNVERIFIED,
                correspondence_gaps=["Historical Lean replay; qa-result.json.sig absent in replay dir"],
                timestamps=Timestamps(collection_at=now, source_at=_mtime_iso(lean_replay_qr)),
            )
        elif lr_err:
            lean_reasons.append(lr_err)

    audits_root = cfg.srif_fleet_dir / "audits"
    lean_audit_dirs, lean_trunc, aud_reasons = (
        _bounded_dirs(audits_root, 20, prefix="vio-formal-") if audits_root.exists() else ([], False, [])
    )
    lean_reasons.extend(aud_reasons)
    for adir in lean_audit_dirs:
        receipt_path = adir / "results" / "proof_receipt.json"
        if not receipt_path.exists():
            continue
        rec_data, raw_rec, r_trunc, r_err = _read_json_object_bounded(receipt_path, cfg.srif_fleet_dir)
        if r_trunc:
            lean_trunc = True
        if rec_data is None or raw_rec is None:
            if r_err:
                lean_reasons.append(r_err)
            continue
        if rec_data.get("repository") != repo_name:
            continue
        ev_id = f"lean-{adir.name}"
        digest, byte_len = store.put(ev_id, raw_rec)
        tested_sha = rec_data.get("tested_sha")
        verdict = _parse_verdict(rec_data.get("verdict"))
        gaps = [str(x) for x in rec_data.get("correspondence_gaps", [])]
        if "receipt_verified" in rec_data:
            gaps.append(
                f"source claimed receipt_verified={rec_data.get('receipt_verified')!r}; "
                "cryptographic verification not run by collector"
            )
        lean_merged[ev_id] = EvidenceRecord(
            evidence_id=ev_id,
            namespace="lean_formal",
            lane=EvidenceLane.MATH_PROOF,
            repository=repo_name,
            owner=str(rec_data.get("owner") or "unknown"),
            sha256=digest,
            byte_length=byte_len,
            source_path=str(receipt_path),
            tested_sha=tested_sha,
            assumptions=[str(x) for x in rec_data.get("assumptions", [])],
            scope=rec_data.get("scope"),
            checker=rec_data.get("checker"),
            recorded_verdict=verdict,
            applicability=compute_applicability(tested_sha, current_sha, is_historical=bool(rec_data.get("historical", True))),
            provenance=Provenance.UNVERIFIED,
            correspondence_gaps=gaps,
            timestamps=Timestamps(collection_at=now, source_at=_mtime_iso(receipt_path)),
        )

    _retain_unobserved(lean_merged, prior_lean, lean_reasons, "Lean evidence")
    evidence.extend(lean_merged.values())
    lean_replay_exists = cfg.lean_replay_dir.exists()
    lean_health = (
        SourceHealth.UNAVAILABLE
        if (not lean_replay_exists and not lean_audit_dirs)
        else (SourceHealth.TRUNCATED if lean_trunc else (SourceHealth.PARTIAL if lean_reasons or len(lean_merged) == 0 else SourceHealth.OK))
    )
    if len(lean_merged) == 0 and (lean_replay_exists or lean_audit_dirs) and not lean_reasons:
        lean_reasons.append(f"lean_replay_dir={lean_replay_exists}; {len(lean_audit_dirs)} vio-formal-* dirs; no proof_receipt.json")
    sources.append(
        SourceStatus(
            namespace="lean_formal",
            health=lean_health,
            collection_at=now,
            source_at=_mtime_iso(cfg.lean_replay_dir),
            reason="; ".join(lean_reasons) or None,
            record_count=len(lean_merged) if lean_merged else len(lean_audit_dirs),
        )
    )
    coverage.append(SourceCoverage(family="lean_formal", observed=len(lean_audit_dirs), handled=len(lean_merged), skipped=len(lean_audit_dirs) - len(lean_merged), inaccessible=0 if (lean_replay_exists or audits_root.exists()) else 1))

    # 4b. Implementation Correspondence / Phase Audits (audits/vio-formal*)
    prior_corr = _prior_by_id(previous_snapshot, "evidence", "vio_formal_audits", "evidence_id", _hydrate_evidence)
    corr_merged: dict[str, EvidenceRecord] = {}
    audit_dirs, corr_trunc, corr_reasons = (
        _bounded_dirs(audits_root, 20, prefix="vio-formal") if audits_root.exists() else ([], False, [])
    )
    corr_obs = len(audit_dirs)
    corr_handled = corr_skipped = 0

    for adir in audit_dirs:
        alt_path = adir / "results" / "failure-normal.json"
        if not alt_path.exists():
            corr_skipped += 1
            continue
        rec_data, raw_rec, r_trunc, r_err = _read_json_object_bounded(alt_path, cfg.srif_fleet_dir)
        if r_trunc:
            corr_trunc = True
        if rec_data is None or raw_rec is None:
            corr_skipped += 1
            if r_err:
                corr_reasons.append(r_err)
            continue
        ev_id = f"audit-{adir.name}"
        digest, byte_len = store.put(ev_id, raw_rec)
        tested_sha = rec_data.get("tested_sha")
        verdict = _parse_verdict(rec_data.get("verdict"))
        gaps = [str(x) for x in rec_data.get("correspondence_gaps", [])]
        gaps.append("phase9 numerical/capture audit artifact; not a full implementation correspondence proof")
        corr_merged[ev_id] = EvidenceRecord(
            evidence_id=ev_id,
            namespace="vio_formal_audits",
            lane=EvidenceLane.IMPL_CORRESPONDENCE,
            repository=repo_name,
            owner=str(rec_data.get("owner") or "srif-formal-audit"),
            sha256=digest,
            byte_length=byte_len,
            source_path=str(alt_path),
            tested_sha=tested_sha,
            assumptions=[str(x) for x in rec_data.get("assumptions", [])],
            scope=rec_data.get("scope") or f"audit artifact {adir.name}/{alt_path.name}",
            checker=rec_data.get("checker") or "vio-formal-audit",
            recorded_verdict=verdict,
            applicability=compute_applicability(tested_sha, current_sha, is_historical=True),
            provenance=Provenance.UNVERIFIED,
            correspondence_gaps=gaps,
            timestamps=Timestamps(collection_at=now, source_at=_mtime_iso(alt_path)),
        )
        corr_handled += 1

    _retain_unobserved(corr_merged, prior_corr, corr_reasons, "Audit evidence")
    evidence.extend(corr_merged.values())
    corr_health = SourceHealth.UNAVAILABLE if not audits_root.exists() else (
        SourceHealth.TRUNCATED if corr_trunc else (SourceHealth.PARTIAL if corr_reasons or corr_handled == 0 else SourceHealth.OK)
    )
    sources.append(
        SourceStatus(
            namespace="vio_formal_audits",
            health=corr_health,
            collection_at=now,
            source_at=_mtime_iso(audits_root),
            reason="; ".join(corr_reasons) or None,
            record_count=len(corr_merged),
        )
    )
    coverage.append(SourceCoverage(family="vio_formal_audits", observed=corr_obs, handled=corr_handled, skipped=corr_skipped, inaccessible=0 if audits_root.exists() else 1))

    # 5. Native / EuRoC Trajectory Quality Lane (qualifications/)
    prior_qual = _prior_by_id(previous_snapshot, "evidence", "native_euroc", "evidence_id", _hydrate_evidence)
    qual_merged: dict[str, EvidenceRecord] = {}
    qual_root = cfg.srif_fleet_dir / "qualifications"
    qual_dirs, qual_trunc, qual_reasons = (
        _bounded_dirs(qual_root, 20) if qual_root.exists() else ([], False, [])
    )
    qual_obs = len(qual_dirs)
    qual_handled = qual_skipped = 0

    for qdir in qual_dirs:
        # Keep model_profile_ab separate from fixed-camera EuRoC reference
        is_ab = "model_profile_ab" in qdir.name
        cand_files = [qdir / "result_manifest.json", qdir / "manifest.json"]
        target_path = next((p for p in cand_files if p.exists()), None)
        if target_path is None:
            qual_skipped += 1
            continue
        q_data, raw_q, q_trunc, q_err = _read_json_object_bounded(target_path, cfg.srif_fleet_dir)
        if q_trunc:
            qual_trunc = True
        if q_data is None or raw_q is None:
            qual_skipped += 1
            if q_err:
                qual_reasons.append(q_err)
            continue

        if q_data.get("repository") and q_data.get("repository") != repo_name:
            qual_skipped += 1
            continue

        ev_id = f"qual-{qdir.name}-{target_path.stem}"
        digest, byte_len = store.put(ev_id, raw_q)
        tested_sha = q_data.get("tested_sha")
        verdict = _parse_verdict(q_data.get("verdict"))
        gaps = ["historical qualification archive; not re-executed on current HEAD"]
        if is_ab:
            gaps.append("model-profile-ab experiment (kept separate from fixed-camera EuRoC reference)")
        if target_path.name == "manifest.json":
            jobs_count = len(q_data.get("jobs", [])) if isinstance(q_data.get("jobs"), list) else 0
            gaps.append(f"euroc manifest ({jobs_count} jobs); per-job ATE metrics not yet parsed")

        qual_merged[ev_id] = EvidenceRecord(
            evidence_id=ev_id,
            namespace="native_euroc",
            lane=EvidenceLane.TRAJECTORY_QUALITY,
            repository=repo_name,
            owner="srif-fleet-qual",
            sha256=digest,
            byte_length=byte_len,
            source_path=str(target_path),
            tested_sha=tested_sha,
            assumptions=[f"variant={qdir.name}"],
            scope=f"qualification {qdir.name} ({target_path.name})",
            checker="euroc-qualification-archive",
            recorded_verdict=verdict,
            applicability=compute_applicability(tested_sha, current_sha, is_historical=True),
            provenance=Provenance.UNVERIFIED,
            correspondence_gaps=gaps,
            timestamps=Timestamps(collection_at=now, source_at=_mtime_iso(target_path)),
        )
        qual_handled += 1

    _retain_unobserved(qual_merged, prior_qual, qual_reasons, "Trajectory evidence")
    evidence.extend(qual_merged.values())
    qual_health = SourceHealth.UNAVAILABLE if not qual_root.exists() else (
        SourceHealth.TRUNCATED if qual_trunc else (SourceHealth.PARTIAL if qual_reasons or qual_handled == 0 else SourceHealth.OK)
    )
    sources.append(
        SourceStatus(
            namespace="native_euroc",
            health=qual_health,
            collection_at=now,
            source_at=_mtime_iso(qual_root),
            reason="; ".join(qual_reasons) or None,
            record_count=len(qual_merged),
        )
    )
    coverage.append(SourceCoverage(family="native_euroc", observed=qual_obs, handled=qual_handled, skipped=qual_skipped, inaccessible=0 if qual_root.exists() else 1))

    # 5c. C001 Precision (double vs native_fp32) + retention
    prior_c001 = _prior_by_id(previous_snapshot, "evidence", "c001_precision", "evidence_id", _hydrate_evidence)
    c001_merged: dict[str, EvidenceRecord] = {}
    c001_obs = c001_handled = c001_skipped = c001_failed = c001_inacc = 0
    c001_reasons: list[str] = []
    if cfg.c001_freeze_dir and cfg.c001_freeze_dir.exists():
        for variant in ("double", "native_fp32"):
            sim_log = cfg.c001_freeze_dir / variant / "evidence" / "simulation_summary.log"
            c001_obs += 1
            raw_log, l_trunc, l_err = _read_bytes_bounded(sim_log, cfg.c001_freeze_dir)
            if l_trunc:
                c001_reasons.append(f"truncated {sim_log}")
            if raw_log is None:
                c001_inacc += 1
                if l_err:
                    c001_reasons.append(l_err)
                continue
            text = raw_log.decode("utf-8", errors="replace")
            arm_pass = "valid_arm_byte_comparisons=PASS" in text
            ev_id = f"c001-{variant}-simulation"
            try:
                digest, byte_len = store.put(ev_id, raw_log)
            except (OSError, ValueError) as exc:
                c001_failed += 1
                c001_reasons.append(f"c001 {variant} persistence failed: {exc}")
                continue
            c001_merged[ev_id] = EvidenceRecord(
                evidence_id=ev_id,
                namespace="c001_precision",
                lane=EvidenceLane.NUMERICAL_VERIFICATION,
                repository=repo_name,
                owner="c001-source-freeze",
                sha256=digest,
                byte_length=byte_len,
                source_path=str(sim_log),
                tested_sha=None,
                assumptions=[
                    f"precision={variant}",
                    "log_reported_valid_arm_byte_comparisons=" + ("PASS" if arm_pass else "UNKNOWN"),
                ],
                scope=f"C001 {variant} simulation_summary.log",
                checker="c001_source_freeze_r2",
                recorded_verdict=Verdict.VERIFIED if arm_pass else None,
                applicability=Applicability.HISTORICAL,
                provenance=Provenance.UNVERIFIED,
                correspondence_gaps=[
                    "historical frozen C001 precision archive; PASS is log-reported claim only; missing inventory/revision/precision binding"
                ],
                timestamps=Timestamps(collection_at=now, source_at=_mtime_iso(sim_log)),
            )
            c001_handled += 1
        _retain_unobserved(c001_merged, prior_c001, c001_reasons, "C001 precision")
        evidence.extend(c001_merged.values())
        sources.append(
            SourceStatus(
                namespace="c001_precision",
                health=SourceHealth.PARTIAL if c001_reasons else SourceHealth.OK,
                collection_at=now,
                source_at=_mtime_iso(cfg.c001_freeze_dir),
                reason="; ".join(c001_reasons) or None,
                record_count=len(c001_merged),
            )
        )
    else:
        _retain_unobserved(c001_merged, prior_c001, c001_reasons, "C001 precision")
        evidence.extend(c001_merged.values())
        c001_inacc = 1
        sources.append(
            SourceStatus(
                namespace="c001_precision",
                health=SourceHealth.PARTIAL if c001_merged else SourceHealth.UNAVAILABLE,
                collection_at=now,
                reason="; ".join(c001_reasons) or "c001_freeze_dir not configured or missing",
                record_count=len(c001_merged),
            )
        )
    c001_retained = max(0, len(c001_merged) - c001_handled)
    coverage.append(
        SourceCoverage(
            family="c001_precision",
            observed=c001_obs,
            handled=c001_handled,
            retained=c001_retained,
            skipped=c001_skipped,
            failed=c001_failed,
            inaccessible=c001_inacc,
        )
    )

    # 5d. Frozen 33-file archive projection (data-only verified Git blobs + pure projection)
    prior_frozen = _prior_by_id(previous_snapshot, "evidence", "frozen_archive", "evidence_id", _hydrate_evidence)
    frozen_merged: dict[str, EvidenceRecord] = {}
    frozen_reasons: list[str] = []
    frozen_proj: dict[str, Any] | None = None
    if cfg.frozen_inventory_path and cfg.frozen_git_dir and cfg.frozen_state_dir:
        try:
            fres = frozen_importer.import_frozen_archive(
                cfg.frozen_inventory_path,
                cfg.frozen_git_dir,
                cfg.frozen_state_dir,
            )
            candidate_proj = fres.projection
            receipt_bytes = (json.dumps(fres.receipt, sort_keys=True, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            proj_bytes = (json.dumps(candidate_proj, sort_keys=True, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            rec_id = f"frozen33-receipt-{hashlib.sha256(receipt_bytes).hexdigest()[:12]}"
            proj_id = f"frozen33-projection-{hashlib.sha256(proj_bytes).hexdigest()[:12]}"
            rec_digest, rec_len = store.put(rec_id, receipt_bytes)
            proj_digest, proj_len = store.put(proj_id, proj_bytes)
            frozen_proj = candidate_proj
            fams = frozen_proj["families"]
            archive_commit = fres.receipt["source_commit"]

            baseline = fams["baseline"]
            frozen_merged["frozen-baseline"] = EvidenceRecord(
                evidence_id="frozen-baseline",
                namespace="frozen_archive",
                lane=EvidenceLane.MATH_PROOF,
                repository=repo_name,
                owner="srif-frozen-archive",
                sha256=rec_digest,
                byte_length=rec_len,
                source_path=f"{archive_commit}:formal/rc/baseline/manifest.json",
                tested_sha="58193d0cbf0ccc30dffe4903d8cba188bd34a9e1",
                assumptions=[f"archive_commit={archive_commit}", "fresh_kernel_check=False"],
                scope="Frozen RC baseline formal/finite verification",
                checker="frozen_projection",
                recorded_verdict=Verdict.VERIFIED if baseline["reported_exit"]["parsed_value"] == 0 else Verdict.NOT_VERIFIED,
                applicability=Applicability.HISTORICAL,
                provenance=Provenance.VERIFIED,
                correspondence_gaps=["historical frozen archive; archive commit != tested SHA; no trajectory claim"],
                timestamps=Timestamps(
                    collection_at=now,
                    source_at=None,
                    execution_at=baseline["execution_finished_at"]["parsed_value"],
                    missing_reasons={"source_at": "no separate source timestamp beyond execution_finished_at"},
                ),
            )
            frozen_merged["frozen-pr149"] = EvidenceRecord(
                evidence_id="frozen-pr149",
                namespace="frozen_archive",
                lane=EvidenceLane.IMPL_CORRESPONDENCE,
                repository=repo_name,
                owner="srif-frozen-archive",
                sha256=proj_digest,
                byte_length=proj_len,
                source_path=f"{archive_commit}:docs/super-board/runs/issue-147-qa-v9/REPORT.md",
                tested_sha="b82f59e99ab552ab4d70f53de89e17a27071f15a",
                assumptions=[f"archive_commit={archive_commit}", "contract_ctests=5", "ordered_events=21"],
                scope="Frozen PR149 correspondence & finite synthetic scope",
                checker="frozen_projection",
                recorded_verdict=None,
                applicability=Applicability.HISTORICAL,
                provenance=Provenance.VERIFIED,
                correspondence_gaps=["historical frozen report; native archive bytes not selected; aggregate card"],
                timestamps=Timestamps(collection_at=now, source_at=None, missing_reasons={"source_at": "no explicit source timestamp"}),
            )
            frozen_merged["frozen-fixed-camera"] = EvidenceRecord(
                evidence_id="frozen-fixed-camera",
                namespace="frozen_archive",
                lane=EvidenceLane.TRAJECTORY_QUALITY,
                repository=repo_name,
                owner="srif-frozen-archive",
                sha256=proj_digest,
                byte_length=proj_len,
                source_path=f"{archive_commit}:audit/fixed-camera-euroc/reference-report.json",
                tested_sha=None,
                assumptions=[
                    f"archive_commit={archive_commit}",
                    f"arm_records={frozen_proj['coverage']['fixed_camera_arm_records']}",
                    f"source_decision={fams['fixed_camera']['source_decision']['value']}",
                ],
                scope="Frozen fixed-camera EuRoC reference (36 arm measurements)",
                checker="frozen_projection",
                recorded_verdict=None,
                applicability=Applicability.HISTORICAL,
                provenance=Provenance.VERIFIED,
                correspondence_gaps=["historical fixed-camera-euroc profile only; not re-executed on current HEAD; aggregate card"],
                timestamps=Timestamps(collection_at=now, source_at=None, missing_reasons={"source_at": "no explicit source timestamp"}),
            )
            frozen_merged["frozen-model-profile-ab"] = EvidenceRecord(
                evidence_id="frozen-model-profile-ab",
                namespace="frozen_archive",
                lane=EvidenceLane.TRAJECTORY_QUALITY,
                repository=repo_name,
                owner="srif-frozen-archive",
                sha256=proj_digest,
                byte_length=proj_len,
                source_path=f"{archive_commit}:audit/2026-11-19/model-profile-ab/manifest.json",
                tested_sha=None,
                assumptions=[f"archive_commit={archive_commit}", f"sequences={frozen_proj['coverage']['model_profile_ab_sequence_records']}"],
                scope="Frozen model-profile-ab manifest (6 sequences, kept separate from fixed-camera)",
                checker="frozen_projection",
                recorded_verdict=None,
                applicability=Applicability.HISTORICAL,
                provenance=Provenance.VERIFIED,
                correspondence_gaps=["one published metric object per sequence; separate profile from fixed-camera-pixel-v1"],
                timestamps=Timestamps(collection_at=now, source_at=None, missing_reasons={"source_at": "no explicit source timestamp"}),
            )
            s001 = fams["s001"]
            s001_cv = s001.get("checker_verdict", {}).get("values", {})
            frozen_merged["frozen-s001-loop"] = EvidenceRecord(
                evidence_id="frozen-s001-loop",
                namespace="frozen_archive",
                lane=EvidenceLane.IMPL_CORRESPONDENCE,
                repository=repo_name,
                owner="srif-frozen-archive",
                sha256=proj_digest,
                byte_length=proj_len,
                source_path=f"{archive_commit}:md/loop/S001_CHECKER_VERDICT.json",
                tested_sha=None,
                assumptions=[
                    f"archive_commit={archive_commit}",
                    f"checker_passed={s001_cv.get('passed')}",
                    "merge_allowed=False",
                    "measurements_reusable=False",
                ],
                scope="Frozen S001 & loop context ledgers (non-authorizing)",
                checker="frozen_projection",
                recorded_verdict=None,
                applicability=Applicability.HISTORICAL,
                provenance=Provenance.VERIFIED,
                correspondence_gaps=["S001 SHADOW_COMPLETE; merge_allowed=false; measurements_reusable=false"],
                timestamps=Timestamps(collection_at=now, source_at=None, missing_reasons={"source_at": "no explicit source timestamp"}),
            )
            c000_sum = fams["c000"].get("reported_compiler_summary", {}).get("values", {})
            c000_tested_sha = (
                ((fams["c000"].get("binding") or {}).get("value") or {}).get("source_commits") or {}
            ).get("srif_vio")
            frozen_merged["frozen-c000"] = EvidenceRecord(
                evidence_id="frozen-c000",
                namespace="frozen_archive",
                lane=EvidenceLane.NUMERICAL_VERIFICATION,
                repository=repo_name,
                owner="srif-frozen-archive",
                sha256=proj_digest,
                byte_length=proj_len,
                source_path=f"{archive_commit}:md/loop/c000/C000_COMPILED_EVIDENCE.json",
                tested_sha=c000_tested_sha,
                assumptions=[
                    f"archive_commit={archive_commit}",
                    f"c000_job_ate_records={frozen_proj['coverage']['c000_job_ate_records']}",
                    f"authorization_scope={c000_sum.get('authorization_scope')}",
                    "authorizing=False",
                ],
                scope="Frozen C000 compiled evidence (188 jobs, C000_REPLAY_ONLY)",
                checker="frozen_projection",
                recorded_verdict=None,
                applicability=Applicability.HISTORICAL,
                provenance=Provenance.VERIFIED,
                correspondence_gaps=["1380 C000 originals acquired separately via c000_acquisition; authorizing=false; aggregate card"],
                timestamps=Timestamps(collection_at=now, source_at=None, missing_reasons={"source_at": "no explicit source timestamp"}),
            )
            frozen_merged["frozen-c001"] = EvidenceRecord(
                evidence_id="frozen-c001",
                namespace="frozen_archive",
                lane=EvidenceLane.NUMERICAL_VERIFICATION,
                repository=repo_name,
                owner="srif-frozen-archive",
                sha256=proj_digest,
                byte_length=proj_len,
                source_path=f"{archive_commit}:md/loop/c001/evidence/C001_ATE_LOOK_1.json",
                tested_sha=None,
                assumptions=[
                    f"archive_commit={archive_commit}",
                    f"c001_ate_cells={frozen_proj['coverage']['c001_ate_cells']}",
                    "current_candidate_authorization=not-assessed",
                ],
                scope="Frozen C001 ATE_LOOK_1 (7 cells) & 7 obligation certificates",
                checker="frozen_projection",
                recorded_verdict=None,
                applicability=Applicability.HISTORICAL,
                provenance=Provenance.VERIFIED,
                correspondence_gaps=["compiled_release_evidence.json (2024813B) & raw/obligations not fetched; current_candidate_authorization=not-assessed; aggregate card"],
                timestamps=Timestamps(collection_at=now, source_at=None, missing_reasons={"source_at": "no explicit source timestamp"}),
            )
            if cfg.pr149_archive_path and cfg.pr149_archive_path.exists():
                pr_raw, pr_trunc, pr_err = _read_bytes_bounded(cfg.pr149_archive_path, cfg.pr149_archive_path.parent)
                if pr_raw is not None and not pr_trunc:
                    pr_sha = hashlib.sha256(pr_raw).hexdigest()
                    pr_d, pr_n = store.put(f"pr149-captures-{pr_sha[:12]}", pr_raw)
                    frozen_merged["frozen-pr149-captures"] = EvidenceRecord(
                        evidence_id="frozen-pr149-captures",
                        namespace="frozen_archive",
                        lane=EvidenceLane.IMPL_CORRESPONDENCE,
                        repository=repo_name,
                        owner="srif-frozen-archive",
                        sha256=pr_d,
                        byte_length=pr_n,
                        source_path=str(cfg.pr149_archive_path),
                        tested_sha="b82f59e99ab552ab4d70f53de89e17a27071f15a",
                        assumptions=[f"archive_commit={archive_commit}", "source_reported_pr149_archive=true"],
                        scope="PR149 captures.tar.gz original archive bytes",
                        checker="sha256-exact-bytes",
                        recorded_verdict=None,
                        applicability=Applicability.HISTORICAL,
                        provenance=Provenance.VERIFIED,
                        correspondence_gaps=["source-reported PR149 archive; no extraction/replay executed"],
                        timestamps=Timestamps(collection_at=now, source_at=None, missing_reasons={"source_at": "no explicit source timestamp"}),
                    )
                elif pr_err:
                    frozen_reasons.append(pr_err)

            evidence.extend(frozen_merged.values())
            sources.append(
                SourceStatus(
                    namespace="frozen_archive",
                    health=SourceHealth.OK,
                    collection_at=now,
                    source_at=None,
                    record_count=len(frozen_merged),
                )
            )
        except (frozen_importer.FrozenImportError, OSError, ValueError, json.JSONDecodeError) as exc:
            frozen_reasons.append(str(exc))
            _retain_unobserved(frozen_merged, prior_frozen, frozen_reasons, "Frozen archive")
            evidence.extend(frozen_merged.values())
            sources.append(
                SourceStatus(
                    namespace="frozen_archive",
                    health=SourceHealth.PARTIAL if frozen_merged else SourceHealth.UNAVAILABLE,
                    collection_at=now,
                    reason="; ".join(frozen_reasons),
                    record_count=len(frozen_merged),
                )
            )
    else:
        _retain_unobserved(frozen_merged, prior_frozen, frozen_reasons, "Frozen archive")
        evidence.extend(frozen_merged.values())
        sources.append(
            SourceStatus(
                namespace="frozen_archive",
                health=SourceHealth.PARTIAL if frozen_merged else SourceHealth.UNAVAILABLE,
                collection_at=now,
                reason="frozen_inventory_path/frozen_git_dir/frozen_state_dir not configured",
                record_count=len(frozen_merged),
            )
        )

    if frozen_proj is not None:
        cov_meta = frozen_proj["coverage"]
        coverage.extend(
            [
                SourceCoverage(family="rc_baseline", observed=1, handled=1, skipped=0, inaccessible=0),
                SourceCoverage(family="pr149_report", observed=1, handled=1, skipped=0, inaccessible=0),
                SourceCoverage(family="fixed_camera_ref", observed=cov_meta["fixed_camera_arm_records"], handled=cov_meta["fixed_camera_arm_records"], skipped=0, inaccessible=0),
                SourceCoverage(family="model_profile_ab", observed=cov_meta["model_profile_ab_sequence_records"], handled=cov_meta["model_profile_ab_sequence_records"], skipped=0, inaccessible=0),
                SourceCoverage(family="loop_evidence", observed=1, handled=1, skipped=0, inaccessible=0),
                SourceCoverage(family="c000_architecture", observed=cov_meta["c000_job_ate_records"], handled=cov_meta["c000_job_ate_records"], skipped=0, inaccessible=0),
                SourceCoverage(family="c001_frozen_cells", observed=cov_meta["c001_ate_cells"], handled=cov_meta["c001_ate_cells"], skipped=0, inaccessible=0),
            ]
        )
    else:
        for fam, rel_path in (
            ("c000_architecture", "md/c000"),
            ("loop_evidence", "md/loop"),
            ("rc_baseline", "formal/rc/baseline/manifest.json"),
            ("pr149_report", "formal/rc/pr149/REPORT.md"),
            ("fixed_camera_ref", "formal/rc/fixed_camera/reference-report.json"),
        ):
            probe = cfg.srif_vio_checkout / rel_path
            if not probe.exists():
                coverage.append(SourceCoverage(family=fam, observed=0, handled=0, retained=len(frozen_merged), skipped=0, failed=1 if frozen_reasons else 0, inaccessible=1, note=frozen_reasons[0] if frozen_reasons else "absent on current srif_vio_checkout"))

    # 5e. Passive 83-file extras verification receipt (80 verified, 3 absent from archive ea10)
    extras_verified_pairs: set[tuple[str, str]] = set()
    extras_missing_pairs: set[tuple[str, str]] = set()
    if cfg.frozen_extras_receipt_path and cfg.frozen_extras_receipt_path.exists():
        ex_obj, ex_raw, ex_trunc, ex_err = _read_json_object_bounded(
            cfg.frozen_extras_receipt_path, cfg.frozen_extras_receipt_path.parent
        )
        if ex_obj is not None and ex_raw is not None and not ex_trunc:
            ex_sha = hashlib.sha256(ex_raw).hexdigest()
            ex_pin_ok = (cfg.frozen_extras_receipt_sha256 is not None) and (ex_sha == cfg.frozen_extras_receipt_sha256)
            ex_d, ex_n = store.put(f"frozen-extras-receipt-{ex_sha[:12]}", ex_raw)
            arts = ex_obj.get("artifacts", []) if isinstance(ex_obj.get("artifacts"), list) else []
            ex_obs = int(ex_obj.get("expected_count") or len(arts))
            for a in arts:
                if not isinstance(a, dict):
                    continue
                apath = str(a.get("path") or "")
                asha = str(a.get("raw_sha256") or a.get("manifest_sha256_declared") or a.get("observed_sha256") or a.get("sha256") or "")
                if ex_pin_ok and a.get("verified") is True and apath and asha:
                    extras_verified_pairs.add((apath, asha))
                elif apath and asha:
                    extras_missing_pairs.add((apath, asha))
            ex_verified = sum(1 for a in arts if isinstance(a, dict) and a.get("verified") is True) if ex_pin_ok else 0
            ex_missing = ex_obs - ex_verified
            evidence.append(
                EvidenceRecord(
                    evidence_id="frozen-extras-83",
                    namespace="frozen_extras",
                    lane=EvidenceLane.NUMERICAL_VERIFICATION,
                    repository=repo_name,
                    owner="srif-frozen-extras",
                    sha256=ex_d,
                    byte_length=ex_n,
                    source_path=str(cfg.frozen_extras_receipt_path),
                    tested_sha=None,
                    assumptions=[
                        f"archive_source_ref={ex_obj.get('source_ref')}",
                        "fleet_control_source_ref=24ae75320790c41906d2d94e6492b0ac939284b5",
                        f"expected_count={ex_obs}",
                        f"verified_count={ex_verified}",
                        f"missing_count={ex_missing}",
                    ],
                    scope="Frozen 83-file passive extras verification receipt (14 C001 Git raw, 49 obligation leaves, 16 C000 manifests, 1 compiled, 3 historical missing-in-that-capture)",
                    checker="passive_extras",
                    recorded_verdict=None,
                    applicability=Applicability.HISTORICAL,
                    provenance=(
                        Provenance.VERIFIED
                        if ex_pin_ok
                        else (Provenance.CONFLICTING if cfg.frozen_extras_receipt_sha256 is not None else Provenance.UNVERIFIED)
                    ),
                    correspondence_gaps=[
                        "3 resolved runtime manifests historical missing-in-that-capture; supplement acquired via fleet_runtime_inputs",
                        "local receipt claims vs independent byte-integrity scope",
                    ],
                    timestamps=Timestamps(collection_at=now, source_at=None, missing_reasons={"source_at": "no explicit source timestamp"}),
                )
            )
            sources.append(
                SourceStatus(
                    namespace="frozen_extras",
                    health=SourceHealth.PARTIAL if ex_missing or not ex_pin_ok else SourceHealth.OK,
                    collection_at=now,
                    source_at=None,
                    reason=f"{ex_missing} historical missing-in-that-capture (supplement acquired separately)" if ex_missing else None,
                    record_count=1 if ex_pin_ok else 0,
                )
            )
            coverage.append(
                SourceCoverage(
                    family="frozen_extras",
                    observed=ex_obs,
                    handled=ex_verified,
                    skipped=0,
                    inaccessible=ex_missing,
                    note="3 resolved runtime manifests historical missing-in-that-capture; supplement acquired via fleet_runtime_inputs",
                )
            )
        else:
            sources.append(
                SourceStatus(
                    namespace="frozen_extras",
                    health=SourceHealth.TRUNCATED if ex_trunc else SourceHealth.UNAVAILABLE,
                    collection_at=now,
                    reason=ex_err or "unreadable frozen_extras receipt",
                    record_count=0,
                )
            )
            coverage.append(SourceCoverage(family="frozen_extras", observed=0, handled=0, skipped=0, inaccessible=1))

    # 5f. C000 1380-original acquisition receipt (read receipt metadata only; never rehash 328MB/tick)
    prior_c000_acq = _prior_by_id(previous_snapshot, "evidence", "c000_acquisition", "evidence_id", _hydrate_evidence)
    c000_acq_merged: dict[str, EvidenceRecord] = {}
    c000_acq_reasons: list[str] = []
    if cfg.c000_receipt_path and cfg.c000_receipt_path.exists():
        c0_obj, c0_raw, c0_trunc, c0_err = _read_json_object_bounded(
            cfg.c000_receipt_path, cfg.c000_receipt_path.parent, max_bytes=2 * 1024 * 1024
        )
        if c0_obj is not None and c0_raw is not None and not c0_trunc:
            c0_sha = hashlib.sha256(c0_raw).hexdigest()
            c0_pin_ok = (cfg.c000_receipt_sha256 is None) or (c0_sha == cfg.c000_receipt_sha256)
            c0_arts = c0_obj.get("artifacts", []) if isinstance(c0_obj.get("artifacts"), list) else []
            c0_obs = int(c0_obj.get("expected_artifacts") or len(c0_arts))
            c0_verified = sum(1 for a in c0_arts if isinstance(a, dict) and a.get("verified") is True)
            c0_failed = sum(1 for a in c0_arts if isinstance(a, dict) and a.get("verified") is not True)
            c0_blobs = len({a.get("persisted_blob") for a in c0_arts if isinstance(a, dict) and a.get("persisted_blob")})
            if not c0_pin_ok or c0_failed > 0:
                if not c0_pin_ok:
                    c000_acq_reasons.append(f"c000 receipt sha256 mismatch: {c0_sha}")
                if c0_failed > 0:
                    c000_acq_reasons.append(f"{c0_failed} failed C000 artifacts")
                _retain_unobserved(c000_acq_merged, prior_c000_acq, c000_acq_reasons, "C000 acquisition")
                evidence.extend(c000_acq_merged.values())
                sources.append(
                    SourceStatus(
                        namespace="c000_acquisition",
                        health=SourceHealth.PARTIAL if c000_acq_merged else SourceHealth.UNAVAILABLE,
                        collection_at=now,
                        source_at=None,
                        reason="; ".join(c000_acq_reasons),
                        record_count=len(c000_acq_merged),
                    )
                )
                coverage.append(
                    SourceCoverage(
                        family="c000_originals",
                        observed=c0_obs,
                        handled=0,
                        retained=len(c000_acq_merged),
                        skipped=0,
                        failed=max(1, c0_failed),
                        inaccessible=0,
                        note="; ".join(c000_acq_reasons),
                    )
                )
            else:
                c0_d, c0_n = store.put(f"c000-acq-receipt-{c0_sha[:12]}", c0_raw)
                c0_tested_sha = (
                    ((c0_obj.get("tested_source_identity") or {}).get("source_commits") or {}).get("srif_vio")
                )
                c000_acq_merged["c000-original-acquisition"] = EvidenceRecord(
                    evidence_id="c000-original-acquisition",
                    namespace="c000_acquisition",
                    lane=EvidenceLane.NUMERICAL_VERIFICATION,
                    repository=repo_name,
                    owner="srif-c000-acquisition",
                    sha256=c0_d,
                    byte_length=c0_n,
                    source_path=str(cfg.c000_receipt_path),
                    tested_sha=c0_tested_sha,
                    assumptions=[
                        f"archive_source_ref={c0_obj.get('archive_source_ref')}",
                        f"expected_jobs={c0_obj.get('expected_jobs')}",
                        f"expected_artifacts={c0_obs}",
                        f"verified_artifacts={c0_verified}",
                        f"unique_blobs={c0_blobs}",
                        f"source_bytes_read={c0_obj.get('source_bytes_read')}",
                        f"authorization_scope={c0_obj.get('authorization_scope')}",
                        f"authorizing={c0_obj.get('authorizing')}",
                    ],
                    scope="C000 original 1380-artifact / 188-job / 328810643B acquisition receipt (C000_REPLAY_ONLY, authorizing=False)",
                    checker="capture_c000",
                    recorded_verdict=None,
                    applicability=Applicability.HISTORICAL,
                    provenance=Provenance.VERIFIED if cfg.c000_receipt_sha256 is not None else Provenance.UNVERIFIED,
                    correspondence_gaps=[
                        "archive_source_ref != tested_source_identity; authorizing=false; C000_REPLAY_ONLY",
                        "local receipt claims vs independent byte-integrity scope",
                    ],
                    timestamps=Timestamps(collection_at=now, source_at=None, execution_at=None, missing_reasons={"source_at": "no explicit source timestamp in acquisition receipt"}),
                )
                evidence.extend(c000_acq_merged.values())
                sources.append(
                    SourceStatus(
                        namespace="c000_acquisition",
                        health=SourceHealth.OK,
                        collection_at=now,
                        source_at=None,
                        record_count=1,
                    )
                )
                coverage.append(
                    SourceCoverage(
                        family="c000_originals",
                        observed=c0_obs,
                        handled=c0_verified,
                        skipped=0,
                        failed=0,
                        inaccessible=0,
                        note=f"{c0_blobs} unique private blobs; {c0_obj.get('expected_jobs')} jobs",
                    )
                )
        else:
            c000_acq_reasons.append(c0_err or "unreadable c000 receipt")
            _retain_unobserved(c000_acq_merged, prior_c000_acq, c000_acq_reasons, "C000 acquisition")
            evidence.extend(c000_acq_merged.values())
            sources.append(
                SourceStatus(
                    namespace="c000_acquisition",
                    health=SourceHealth.TRUNCATED if c0_trunc else (SourceHealth.PARTIAL if c000_acq_merged else SourceHealth.UNAVAILABLE),
                    collection_at=now,
                    reason="; ".join(c000_acq_reasons),
                    record_count=len(c000_acq_merged),
                )
            )
            coverage.append(SourceCoverage(family="c000_originals", observed=0, handled=0, retained=len(c000_acq_merged), skipped=0, inaccessible=1))

    # 5g. Supplemental 3-file fleet runtime manifests (srif.passive-runtime-inputs.v1)
    prior_fleet_rt = _prior_by_id(previous_snapshot, "evidence", "fleet_runtime_inputs", "evidence_id", _hydrate_evidence)
    fleet_rt_merged: dict[str, EvidenceRecord] = {}
    fleet_rt_reasons: list[str] = []
    supp_verified_pairs: set[tuple[str, str]] = set()
    allowed_supp_refs = {
        "fleet/test/c001_serialized_timing_look1.json",
        "fleet/test/c001_ate_hash_look1.json",
        "fleet/test/c001_ate_look2.json",
    }
    if cfg.fleet_runtime_receipt_path and cfg.fleet_runtime_receipt_path.exists():
        fr_obj, fr_raw, fr_trunc, fr_err = _read_json_object_bounded(
            cfg.fleet_runtime_receipt_path, cfg.fleet_runtime_receipt_path.parent
        )
        if fr_obj is not None and fr_raw is not None and not fr_trunc and fr_obj.get("schema") == "srif.passive-runtime-inputs.v1":
            fr_sha = hashlib.sha256(fr_raw).hexdigest()
            fr_pin_ok = (cfg.fleet_runtime_receipt_sha256 is not None) and (fr_sha == cfg.fleet_runtime_receipt_sha256)
            fr_recs = fr_obj.get("records", []) if isinstance(fr_obj.get("records"), list) else []
            fr_ok_count = 0
            fr_fail_count = 0
            if not fr_pin_ok:
                fleet_rt_reasons.append(f"fleet_runtime receipt pin mismatch/missing: {fr_sha}")
            else:
                for rec in fr_recs:
                    if not isinstance(rec, dict):
                        fr_fail_count += 1
                        continue
                    bpath = Path(str(rec.get("blob_path") or ""))
                    exp_sha = str(rec.get("expected_sha256") or "")
                    exp_len = int(rec.get("bytes") or -1)
                    sref = str(rec.get("source_ref") or "")
                    if sref not in allowed_supp_refs:
                        fr_fail_count += 1
                        fleet_rt_reasons.append(f"out-of-scope supplemental ref: {sref}")
                        continue
                    b_raw, b_trunc, _ = _read_bytes_bounded(bpath, cfg.fleet_runtime_receipt_path.parent)
                    if b_raw is not None and not b_trunc and len(b_raw) == exp_len and hashlib.sha256(b_raw).hexdigest() == exp_sha:
                        store.put(f"fleet-runtime-{exp_sha[:12]}", b_raw)
                        supp_verified_pairs.add((sref, exp_sha))
                        fr_ok_count += 1
                    else:
                        fr_fail_count += 1
            if fr_pin_ok and fr_fail_count == 0:
                fr_d, fr_n = store.put(f"fleet-runtime-receipt-{fr_sha[:12]}", fr_raw)
                fleet_rt_merged["fleet-runtime-inputs-3"] = EvidenceRecord(
                    evidence_id="fleet-runtime-inputs-3",
                    namespace="fleet_runtime_inputs",
                    lane=EvidenceLane.NUMERICAL_VERIFICATION,
                    repository=repo_name,
                    owner="srif-fleet-runtime",
                    sha256=fr_d,
                    byte_length=fr_n,
                    source_path=str(cfg.fleet_runtime_receipt_path),
                    tested_sha=None,
                    assumptions=[
                        f"supplemental_persisted={fr_ok_count}",
                        f"fleet_commit_object_verified={fr_obj.get('fleet_commit_object_verified')}",
                        f"referenced_fleet_control_commit={fr_obj.get('referenced_fleet_control_commit')}",
                        f"scientific_rerun={fr_obj.get('scientific_rerun')}",
                    ],
                    scope="3 local C001 runtime manifests (c001_serialized_timing_look1, c001_ate_hash_look1, c001_ate_look2; 434374B)",
                    checker="passive_runtime_inputs",
                    recorded_verdict=None,
                    applicability=Applicability.HISTORICAL,
                    provenance=Provenance.VERIFIED,
                    correspondence_gaps=["local_runtime_original_content_match only; fleet_commit_object_verified=false; no execution claim"],
                    timestamps=Timestamps(
                        collection_at=now,
                        source_at=fr_obj.get("collected_at"),
                        execution_at=None,
                        missing_reasons={"execution_at": "no scientific execution time in passive runtime receipt"},
                    ),
                )
            _retain_unobserved(fleet_rt_merged, prior_fleet_rt, fleet_rt_reasons, "Fleet runtime inputs")
            evidence.extend(fleet_rt_merged.values())
            sources.append(
                SourceStatus(
                    namespace="fleet_runtime_inputs",
                    health=SourceHealth.OK if (fr_pin_ok and fr_fail_count == 0 and not fleet_rt_reasons) else SourceHealth.PARTIAL,
                    collection_at=now,
                    source_at=fr_obj.get("collected_at"),
                    reason="; ".join(fleet_rt_reasons) or (f"{fr_fail_count} failed supplemental blobs" if fr_fail_count else None),
                    record_count=fr_ok_count if (fr_pin_ok and fr_fail_count == 0) else len(fleet_rt_merged),
                )
            )
            coverage.append(
                SourceCoverage(
                    family="fleet_runtime_inputs",
                    observed=len(fr_recs),
                    handled=fr_ok_count if fr_pin_ok else 0,
                    retained=max(0, len(fleet_rt_merged) - (1 if fr_pin_ok and fr_fail_count == 0 else 0)),
                    skipped=0,
                    failed=fr_fail_count if fr_pin_ok else len(fr_recs),
                    inaccessible=0,
                    note="local_runtime_original_content_match; fleet_commit_object_verified=false",
                )
            )
            if extras_verified_pairs and supp_verified_pairs:
                union_verified = extras_verified_pairs | supp_verified_pairs
                all_expected = extras_verified_pairs | extras_missing_pairs
                coverage.append(
                    SourceCoverage(
                        family="frozen_extras_effective_union",
                        observed=len(all_expected),
                        handled=len(union_verified),
                        skipped=0,
                        inaccessible=len(all_expected - union_verified),
                        note="80/83 passive_extras + 3/3 fleet_runtime_inputs by exact (source_ref, sha256) union",
                    )
                )
        else:
            fleet_rt_reasons.append(fr_err or "invalid srif.passive-runtime-inputs.v1 receipt")
            _retain_unobserved(fleet_rt_merged, prior_fleet_rt, fleet_rt_reasons, "Fleet runtime inputs")
            evidence.extend(fleet_rt_merged.values())
            sources.append(
                SourceStatus(
                    namespace="fleet_runtime_inputs",
                    health=SourceHealth.PARTIAL if fleet_rt_merged else SourceHealth.UNAVAILABLE,
                    collection_at=now,
                    reason="; ".join(fleet_rt_reasons),
                    record_count=len(fleet_rt_merged),
                )
            )

    # 5h. GitHub Historical Issue #147 / PR #149 Projection (workflow history, NOT scientific evidence)
    def _hydrate_hist(raw: dict[str, Any]) -> HistoricalReceipt | None:
        try:
            return HistoricalReceipt(
                receipt_id=str(raw["receipt_id"]),
                namespace=str(raw["namespace"]),
                record_type=str(raw["record_type"]),
                role=str(raw["role"]),
                author=raw.get("author"),
                repository=str(raw["repository"]),
                issue_node_id=str(raw["issue_node_id"]),
                pull_request_node_id=raw.get("pull_request_node_id"),
                source_url=str(raw["source_url"]),
                body_sha256=str(raw["body_sha256"]),
                body_byte_length=int(raw["body_byte_length"]),
                provenance=Provenance(raw["provenance"]),
                timestamps=_hydrate_timestamps(raw.get("timestamps")),
                canonical_status=raw.get("canonical_status"),
                note=raw.get("note"),
            )
        except (KeyError, ValueError, TypeError):
            return None

    prior_gh_hist = _prior_by_id(previous_snapshot, "historical_receipts", "github_history", "receipt_id", _hydrate_hist)
    gh_hist_merged: dict[str, HistoricalReceipt] = {}
    gh_hist_reasons: list[str] = []
    gh_obs_count = 0
    if cfg.github_history_projection_path is not None or prior_gh_hist:
        gh_obj = gh_raw = None
        gh_trunc = False
        gh_err = None
        if cfg.github_history_projection_path is not None and cfg.github_history_projection_path.exists():
            gh_obj, gh_raw, gh_trunc, gh_err = _read_json_object_bounded(
                cfg.github_history_projection_path, cfg.github_history_projection_path.parent
            )
        else:
            gh_err = "missing github_history_projection_path"
        cap_obj = cap_raw = None
        cap_trunc = False
        cap_err = None
        if cfg.github_history_capture_path and cfg.github_history_capture_path.exists():
            cap_obj, cap_raw, cap_trunc, cap_err = _read_json_object_bounded(
                cfg.github_history_capture_path, cfg.github_history_capture_path.parent
            )
        else:
            cap_err = "missing github_history_capture_path"

        if (
            gh_obj is not None
            and gh_raw is not None
            and cap_obj is not None
            and cap_raw is not None
            and not gh_trunc
            and not cap_trunc
            and gh_obj.get("schema") == "srif.github-history-projection.v1"
        ):
            gh_sha = hashlib.sha256(gh_raw).hexdigest()
            cap_sha = hashlib.sha256(cap_raw).hexdigest()
            gh_pin_ok = (cfg.github_history_projection_sha256 is not None) and (gh_sha == cfg.github_history_projection_sha256)
            sc_cap = gh_obj.get("source_capture") if isinstance(gh_obj.get("source_capture"), dict) else {}
            cap_pin_ok = (
                (cfg.github_history_capture_sha256 is not None)
                and (cap_sha == cfg.github_history_capture_sha256)
                and (sc_cap.get("sha256") == cfg.github_history_capture_sha256)
            )
            scope = gh_obj.get("scope") if isinstance(gh_obj.get("scope"), dict) else {}
            repo_ok = ((scope.get("repository") or {}).get("database_id") == 1274539300)
            issue_ok = ((scope.get("issue") or {}).get("node_id") == "I_kwDOS_ftJM8AAAABlGZF2g")
            pr_ok = ((scope.get("pull_request") or {}).get("node_id") == "PR_kwDOS_ftJM8AAAABUHCgsw")
            comments_by_nid = {
                str(c.get("node_id") or ""): c
                for c in (cap_obj.get("comments") or [])
                if isinstance(c, dict) and c.get("node_id")
            }
            if not (gh_pin_ok and cap_pin_ok and repo_ok and issue_ok and pr_ok):
                gh_hist_reasons.append("github_history pin or immutable repository/issue/PR identity mismatch")
            else:
                store.put(f"github-history-proj-{gh_sha[:12]}", gh_raw)
                store.put(f"github-history-cap-{cap_sha[:12]}", cap_raw)
                recs = gh_obj.get("records", []) if isinstance(gh_obj.get("records"), list) else []
                gh_obs_count = len(recs)
                for rec in recs:
                    if not isinstance(rec, dict):
                        continue
                    rid = str(rec.get("record_id") or "")
                    rtype = str(rec.get("record_type") or "")
                    role = str(rec.get("role") or "")
                    src = rec.get("source") if isinstance(rec.get("source"), dict) else {}
                    c_nid = str(src.get("comment_node_id") or "")
                    cap_comment = comments_by_nid.get(c_nid)
                    if cap_comment is None or not isinstance(cap_comment.get("body"), str):
                        gh_hist_reasons.append(f"missing source capture comment for {rid}")
                        continue
                    body_bytes = cap_comment["body"].encode("utf-8")
                    body_sha = hashlib.sha256(body_bytes).hexdigest()
                    if body_sha != src.get("body_sha256"):
                        gh_hist_reasons.append(f"body_sha256 mismatch for {rid}")
                        continue
                    author = (src.get("author") or {}).get("login")
                    note_txt = "builder missing valid lane receipt" if "builder" in rtype else "historical comment only"
                    gh_hist_merged[rid] = HistoricalReceipt(
                        receipt_id=rid,
                        namespace="github_history",
                        record_type=rtype,
                        role=role,
                        author=author,
                        repository=repo_name,
                        issue_node_id="I_kwDOS_ftJM8AAAABlGZF2g",
                        pull_request_node_id="PR_kwDOS_ftJM8AAAABUHCgsw",
                        source_url=str(src.get("html_url") or ""),
                        body_sha256=body_sha,
                        body_byte_length=len(body_bytes),
                        provenance=Provenance.VERIFIED,
                        timestamps=Timestamps(
                            collection_at=now,
                            source_at=src.get("created_at"),
                            execution_at=None,
                            missing_reasons={"execution_at": "GitHub comment timestamp is not execution time"},
                        ),
                        canonical_status=None,
                        note=note_txt,
                    )
            _retain_unobserved(gh_hist_merged, prior_gh_hist, gh_hist_reasons, "GitHub history")
            historical_receipts.extend(gh_hist_merged.values())
            sources.append(
                SourceStatus(
                    namespace="github_history",
                    health=SourceHealth.PARTIAL if gh_hist_reasons else SourceHealth.OK,
                    collection_at=now,
                    source_at=None,
                    reason="; ".join(gh_hist_reasons) or None,
                    record_count=len(gh_hist_merged),
                )
            )
            coverage.append(
                SourceCoverage(
                    family="github_history",
                    observed=gh_obs_count,
                    handled=len(gh_hist_merged) if not gh_hist_reasons else 0,
                    retained=len(gh_hist_merged) if gh_hist_reasons else 0,
                    skipped=0,
                    inaccessible=0,
                )
            )
        else:
            gh_hist_reasons.append(gh_err or cap_err or "invalid srif.github-history-projection.v1 or capture")
            _retain_unobserved(gh_hist_merged, prior_gh_hist, gh_hist_reasons, "GitHub history")
            historical_receipts.extend(gh_hist_merged.values())
            sources.append(
                SourceStatus(
                    namespace="github_history",
                    health=SourceHealth.PARTIAL if gh_hist_merged else SourceHealth.UNAVAILABLE,
                    collection_at=now,
                    reason="; ".join(gh_hist_reasons),
                    record_count=len(gh_hist_merged),
                )
            )

    # 6. Four independent lane assessments (per evidence/claim/revision)
    for lane in EvidenceLane:
        recs = [e for e in evidence if e.lane == lane]
        if not recs:
            assessments.append(
                VerificationAssessment(
                    assessment_id=f"assess-{lane.value}",
                    lane=lane,
                    task_id=None,
                    verdict=None,
                    applicability=Applicability.UNKNOWN,
                    provenance=Provenance.MISSING,
                    tested_sha=None,
                    current_sha=current_sha,
                    correspondence_gaps=["No bounded evidence receipt observed for this lane"],
                    reason="missing: no bounded receipt in allowed sources",
                )
            )
        else:
            for rec in recs:
                assessments.append(
                    VerificationAssessment(
                        assessment_id=f"assess-{rec.evidence_id}",
                        lane=lane,
                        task_id=None,
                        verdict=rec.recorded_verdict,
                        applicability=rec.applicability,
                        provenance=rec.provenance,
                        tested_sha=rec.tested_sha,
                        current_sha=current_sha,
                        assumptions=rec.assumptions,
                        scope=rec.scope,
                        checker=rec.checker,
                        correspondence_gaps=rec.correspondence_gaps,
                        evidence_ids=[rec.evidence_id],
                    )
                )

    # Proof-factory runtime reports remain outside scientific evidence and task state.
    prior_proof = _prior_by_id(previous_snapshot, "runtime_records", "blade_proof_factory", "record_id", hydrate_runtime)
    if cfg.proof_capture_path is not None or cfg.proof_result_path is not None or prior_proof:
        proof_records, proof_source, proof_coverage = collect_proof_runtime(
            capture_path=cfg.proof_capture_path,
            result_path=cfg.proof_result_path,
            scope=ProofScope(repo_name, cfg.proof_expected_host, cfg.proof_task_prefix),
            previous=prior_proof,
            now=now,
        )
        runtime_records.extend(proof_records)
        sources.append(proof_source)
        coverage.append(proof_coverage)

    # 7. Native session-binding sidecars (codex-rollout-adapter) + pinned delivery receipt join
    prior_native_sess = _prior_by_id(previous_snapshot, "sessions", "nasiko_srif", "session_id", _hydrate_session)
    native_merged: dict[str, SessionObservation] = {}
    native_items, native_trunc, native_obs, native_skipped, native_inacc, native_reasons = _scan_native_sidecars_and_deliveries(cfg)
    from .native_invocation import load_receipts, canonical_link
    invocation_rows, invocation_reasons = load_receipts(
        cfg.native_invocation_dir, cfg.native_invocation_receipts,
        cfg.native_invocation_host, cfg.board_expected_project_id)
    native_reasons.extend(invocation_reasons)
    native_handled = 0

    for sc, d_match in native_items:
        sid = str(sc["session_id"])
        binding = sc["binding"]
        cand_sha = str(binding["candidate_sha"])
        turn_id = str(sc["turn_id"])
        ext_task = binding.get("task_id")
        task_link = canonical_link(sc, invocation_rows.get(sid), tasks)
        t_domain = "github-project-2" if task_link else ("linear-infrastructure" if ext_task == "WOR-256" else None)
        parsed_usage = _validate_usage(sc.get("observed_usage"))
        if parsed_usage is not None:
            tot, fresh_tok, cached_tok, out_tok = parsed_usage
            in_tok = int(sc["observed_usage"]["input_tokens"])
            usage_str = f"total={tot},fresh={fresh_tok},cached={cached_tok},in={in_tok},out={out_tok}"
        else:
            usage_str = "unknown"
        tools_obs = len(sc["observed_tools"]) if isinstance(sc.get("observed_tools"), list) else "unknown"
        note_parts = [f"task={ext_task}" if ext_task else "task=null"]
        if t_domain:
            note_parts.append(f"domain={t_domain}")
        note_parts.append("canonical_vio_task_id=" + (task_link["task_id"] if task_link else "null"))
        revision_scope = _native_revision_scope(binding)
        note_parts.append(f"revision_scope={revision_scope}")
        note_parts.append("tested_sha=unknown")
        note_parts.append(f"usage={usage_str}")
        note_parts.append("aggregate_turn_not_provider_request")
        note_parts.append(f"observed_tools={tools_obs}")
        note_parts.append(f"turn={turn_id}")
        if d_match:
            note_parts.append(f"delivery_verified=true (server_sid={d_match.get('server_session_id')})")
        else:
            note_parts.append("delivery_verified=false")

        native_merged[sid] = SessionObservation(
            session_id=sid,
            namespace="nasiko_srif",
            source_kind="codex-rollout-adapter",
            repository=repo_name,
            task_id=task_link["task_id"] if task_link else None,
            worktree=binding.get("repo_root"),
            sha=cand_sha if revision_scope == "invocation_pre_post_head" else None,
            linked=task_link is not None,
            execution=ExecutionStatus.COMPLETED,
            provenance=Provenance.VERIFIED if d_match else Provenance.UNVERIFIED,
            timestamps=Timestamps(
                collection_at=now,
                source_at=sc["started_at"],
                execution_at=sc["ended_at"],
            ),
            link_reason=("linked: pinned selected invocation, observed process lineage and open rollout FD, exact canonical item"
                         if task_link else "no inferred canonical VIO task join"),
            note="; ".join(note_parts),
            run_id=str(binding["run_id"]),
            host=task_link["host"] if task_link else None,
            role=task_link["role"] if task_link else None,
            base_sha=cand_sha if revision_scope == "session_initial_revision" else None,
            source_observation={
                "revision_basis": (binding.get("revision_basis") if binding.get("revision_basis")
                                   in ("native_git_metadata", "pre_post_run_receipt") else None),
                "revision_scope": revision_scope,
                "observed_revision_sha": cand_sha,
                "tested_sha": None,
                "delivery_verified": d_match is not None,
                "source_session_id": sid,
                "turn_id": turn_id,
                "event_id": sc["event_id"],
                "native_usage": _native_usage_metadata(sc.get("observed_usage")),
                "task_link": task_link,
            },
        )
        native_handled += 1

    # Keep missing observations as history, but a cached link cannot substitute
    # for the current sidecar plus independently pinned invocation qualification.
    for sid, previous in prior_native_sess.items():
        if sid in native_merged or not (previous.linked or previous.task_id or previous.source_observation.get("task_link")):
            continue
        source = dict(previous.source_observation)
        if isinstance(source.get("task_link"), dict):
            source["historical_task_link"] = source["task_link"]
        source["task_link"] = None
        notes = [part for part in (previous.note or "").split("; ")
                 if part != "domain=github-project-2" and not part.startswith("canonical_vio_task_id=")]
        notes.extend(["canonical_vio_task_id=null", "historical_session_current_link_unavailable"])
        prior_native_sess[sid] = replace(
            previous, linked=False, task_id=None, source_observation=source,
            link_reason="retained native session; canonical task link unavailable in current scan",
            note="; ".join(notes),
        )
    _retain_unobserved(native_merged, prior_native_sess, native_reasons, "Native sessions")
    sessions.extend(native_merged.values())
    native_retained = max(0, len(native_merged) - native_handled)
    coverage.append(
        SourceCoverage(
            family="native_sessions",
            observed=native_obs,
            handled=native_handled,
            retained=native_retained,
            skipped=native_skipped,
            inaccessible=native_inacc,
        )
    )

    # 7b. Qualified Blade metadata. Reservations alone never become sessions or evidence.
    prior_blade = _prior_by_id(previous_snapshot, "sessions", "blade_native", "session_id", _hydrate_session)
    blade_sessions, blade_source, blade_coverage = collect_blade_sessions(
        capture_path=cfg.blade_capture_path,
        result_path=cfg.blade_result_path,
        scope=BladeScope(repo_name, 2, cfg.board_expected_project_id, cfg.blade_expected_host, target_branch),
        tasks=tasks,
        previous=prior_blade,
        occupied_ids={session.session_id for session in sessions},
        now=now,
    )
    sessions.extend(blade_sessions)
    sources.append(blade_source)
    coverage.append(blade_coverage)
    native_session_ids = {session.session_id for session in sessions}

    # 7c. Scoped ECC2 sessions. Derived native replicas do not double-count a session.
    tasks_by_id = {t.task_id: t for t in tasks}
    linkage_map: dict[str, dict[str, Any]] = {}
    if cfg.ecc_linkage_path is not None and cfg.ecc_linkage_path.exists():
        ldata, _, _, _ = _read_json_object_bounded(cfg.ecc_linkage_path, cfg.ecc_linkage_path.parent)
        if isinstance(ldata, dict):
            linkage_map = {k: v for k, v in ldata.items() if isinstance(v, dict)}

    prior_ecc = list(_prior_by_id(previous_snapshot, "sessions", "ecc_scoped", "session_id", _hydrate_session).values())
    ecc_added = 0
    if cfg.ecc_db_path.exists():
        try:
            conn = sqlite3.connect(f"file:{cfg.ecc_db_path}?mode=ro", uri=True, timeout=2.0)
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """SELECT id, task, project, harness, working_dir, state,
                          worktree_path, worktree_branch, created_at, updated_at, last_heartbeat_at
                   FROM sessions
                   WHERE harness IS NULL OR harness <> 'blade-native-metadata'
                   ORDER BY updated_at DESC, created_at DESC, id ASC
                   LIMIT 21"""
            ).fetchall()
            conn.close()
            ecc_trunc = len(rows) > 20
            current_sids: set[str] = set()
            for r in rows[:20]:
                sid = str(r["id"])
                current_sids.add(sid)
                if sid in native_session_ids or r["harness"] == "blade-native-metadata":
                    continue
                raw_state = r["state"]
                exec_st = _map_ecc_state(raw_state)
                link_info = linkage_map.get(sid, {})
                sess_repo = link_info.get("repository")
                sess_task_id = link_info.get("task_id")
                sess_sha = link_info.get("sha")
                linked, tid, link_reason = link_session_to_task(
                    session_repo=sess_repo,
                    session_sha=sess_sha,
                    session_task_id=sess_task_id,
                    allowed_repo=repo_name,
                    tasks_by_id=tasks_by_id,
                )
                sessions.append(
                    SessionObservation(
                        session_id=sid,
                        namespace="ecc_scoped",
                        source_kind=f"ecc2:{r['harness'] or 'unknown'}",
                        repository=sess_repo,
                        task_id=tid,
                        worktree=r["worktree_path"],
                        sha=sess_sha,
                        linked=linked,
                        execution=exec_st,
                        provenance=Provenance.VERIFIED if linked else Provenance.UNVERIFIED,
                        timestamps=Timestamps(
                            collection_at=now,
                            source_at=str(r["updated_at"] or r["created_at"] or "") or None,
                            heartbeat_at=str(r["last_heartbeat_at"] or "") or None,
                        ),
                        link_reason=f"{link_reason}; raw_state={raw_state!r}",
                        note=str(r["task"] or r["project"] or ""),
                    )
                )
                ecc_added += 1
            retained_ecc_count = 0
            if ecc_trunc:
                for prev_s in prior_ecc:
                    if prev_s.session_id not in current_sids and prev_s.session_id not in native_session_ids:
                        sessions.append(prev_s)
                        retained_ecc_count += 1
            sources.append(
                SourceStatus(
                    namespace="ecc_scoped",
                    health=SourceHealth.TRUNCATED if ecc_trunc else SourceHealth.OK,
                    collection_at=now,
                    source_at=_mtime_iso(cfg.ecc_db_path),
                    reason=(
                        f"truncated at 20 current ECC sessions; retained {retained_ecc_count} prior observations outside this window"
                        if ecc_trunc
                        else None
                    ),
                    record_count=ecc_added,
                )
            )
            coverage.append(SourceCoverage(family="ecc_scoped", observed=len(rows), handled=ecc_added, skipped=len(rows) - ecc_added, inaccessible=0))
        except sqlite3.Error as exc:
            sessions.extend([p for p in prior_ecc if p.session_id not in native_session_ids])
            sources.append(
                SourceStatus(
                    namespace="ecc_scoped",
                    health=SourceHealth.UNAVAILABLE,
                    collection_at=now,
                    reason=f"sqlite read error: {exc}",
                    record_count=len(prior_ecc),
                )
            )
            coverage.append(SourceCoverage(family="ecc_scoped", observed=0, handled=len(prior_ecc), skipped=0, inaccessible=1, note=str(exc)))
    else:
        sessions.extend([p for p in prior_ecc if p.session_id not in native_session_ids])
        sources.append(
            SourceStatus(
                namespace="ecc_scoped",
                health=SourceHealth.UNAVAILABLE,
                collection_at=now,
                reason=f"missing scoped ECC DB: {cfg.ecc_db_path}",
                record_count=len(prior_ecc),
            )
        )
        coverage.append(SourceCoverage(family="ecc_scoped", observed=0, handled=len(prior_ecc), skipped=0, inaccessible=1))

    # 8. Nasiko telemetry status (derive actual_session_count from validated delivery receipts + preserve canary)
    delivered_count = sum(1 for s in native_merged.values() if s.provenance == Provenance.VERIFIED)
    if cfg.nasiko_status_path and cfg.nasiko_status_path.exists():
        n_data, _, n_trunc, n_err = _read_json_object_bounded(
            cfg.nasiko_status_path, cfg.nasiko_status_path.parent
        )
        n_health = (
            SourceHealth.TRUNCATED
            if (n_trunc or native_trunc)
            else (
                SourceHealth.PARTIAL
                if (native_reasons or native_retained > 0)
                else (SourceHealth.OK if isinstance(n_data, dict) and n_data.get("ready") else SourceHealth.PARTIAL)
            )
        )
        canary_note = (n_data or {}).get("reason") or "privacy canary verified"
        sources.append(
            SourceStatus(
                namespace="nasiko_srif",
                health=n_health,
                collection_at=now,
                source_at=_mtime_iso(cfg.nasiko_status_path),
                reason=n_err or ("; ".join(native_reasons) if native_reasons else f"delivered={delivered_count}; {canary_note}"),
                record_count=delivered_count,
            )
        )
    else:
        sources.append(
            SourceStatus(
                namespace="nasiko_srif",
                health=SourceHealth.TRUNCATED if native_trunc else (SourceHealth.PARTIAL if (native_reasons or native_retained > 0) else (SourceHealth.OK if delivered_count > 0 else SourceHealth.UNAVAILABLE)),
                collection_at=now,
                reason="; ".join(native_reasons) if native_reasons else (f"delivered={delivered_count}" if delivered_count > 0 else "waiting: no qualified srif Codex telemetry receipt yet"),
                record_count=delivered_count,
            )
        )

    # 9. Proposals (auto_activated strictly false; proposals are not executions)
    auth_dir = cfg.srif_fleet_dir / "fleet" / "authority"
    if auth_dir.exists():
        for prop_file in sorted(auth_dir.glob("*PROPOSAL*.json"))[:10]:
            p_data, _, _, _ = _read_json_object_bounded(prop_file, cfg.srif_fleet_dir)
            if isinstance(p_data, dict):
                learning.append(
                    LearningProposal(
                        proposal_id=str(p_data.get("proposal_id") or prop_file.stem),
                        namespace="srif_fleet_proposals",
                        status=str(p_data.get("proposal_status") or "proposed"),
                        auto_activated=False,
                        summary=f"Proposal {prop_file.name} (not an execution)",
                        provenance=Provenance.UNVERIFIED,
                        reason=f"candidate_id={p_data.get('candidate_id')}",
                    )
                )
    learning.append(
        LearningProposal(
            proposal_id="learning-disabled",
            namespace="srif_observability",
            status="disabled",
            auto_activated=False,
            summary="Learning auto-activation is disabled by P-WOR-12 scope.",
            provenance=Provenance.VERIFIED,
            reason="Explicitly excluded from this observability installation",
        )
    )

    snap_seed = f"{SCHEMA_VERSION}|{now}|{profile.digest()}|{len(tasks)}|{len(evidence)}"
    snap_id = hashlib.sha256(snap_seed.encode("utf-8")).hexdigest()[:16]
    return Snapshot(
        version=SCHEMA_VERSION,
        id=snap_id,
        generated_at=now,
        infra_commit=infra_commit,
        profile_digest=profile.digest(),
        profile=profile,
        sources=sources,
        tasks=tasks,
        sessions=sessions,
        evidence=evidence,
        assessments=assessments,
        episodes=episodes,
        learning=learning,
        links=links,
        coverage=coverage,
        historical_receipts=historical_receipts,
        is_fixture=False,
        runtime_records=runtime_records,
    )

