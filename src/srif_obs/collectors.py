"""Bounded read-only collectors for SRIF, Lean, native/EuRoC, ECC2, and Nasiko."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
from typing import Any
from urllib.parse import urlparse

from .contracts import (
    Applicability,
    ContractViolationError,
    EvaluationEpisode,
    EvidenceLane,
    EvidenceRecord,
    ExecutionStatus,
    LearningProposal,
    ProjectProfile,
    Provenance,
    SCHEMA_VERSION,
    SessionObservation,
    Snapshot,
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
            canonical_state=str(raw["canonical_state"]),
            pr_number=raw.get("pr_number"),
            card_number=raw.get("card_number"),
            missing_reasons=dict(raw.get("missing_reasons") or {}),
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
    max_evidence_bytes: int = DEFAULT_MAX_EVIDENCE_BYTES


def _validate_links(links: dict[str, str]) -> dict[str, str]:
    clean: dict[str, str] = {}
    for key, val in links.items():
        parsed = urlparse(val)
        if parsed.scheme not in ALLOWED_LINK_SCHEMES or not parsed.netloc:
            raise ContractViolationError(f"Unsafe link URL for {key!r}: {val!r}")
        clean[key] = val
    return clean


def collect_snapshot(
    cfg: CollectorConfig,
    previous_snapshot: dict[str, Any] | None = None,
) -> Snapshot:
    """Collect read-only observations from explicit bounded sources."""
    now = utc_now_iso()
    links = _validate_links(cfg.links)
    store = ImmutableEvidenceStore(cfg.evidence_dir)
    sources: list[SourceStatus] = []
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

    # 2. Canonical Board Tasks (hydrated prior fallback on failure)
    board_data: dict[str, Any] | None = None
    board_err: str | None = None
    board_trunc = False
    if cfg.board_facts_path is not None:
        board_data, _, board_trunc, board_err = _read_json_object_bounded(
            cfg.board_facts_path, cfg.board_facts_path.parent
        )
    else:
        board_err = "unavailable: no read-only canonical board export configured (gh auth invalid)"

    if board_data is not None and isinstance(board_data.get("tasks"), list):
        raw_tasks = board_data["tasks"]
        validate_owner_join(
            [t for t in raw_tasks if isinstance(t, dict)],
            key_field="task_id",
        )
        for item in raw_tasks:
            if not isinstance(item, dict) or item.get("repository") != repo_name:
                continue
            tid = str(item.get("task_id") or "")
            owner = str(item.get("owner") or "")
            canon_state = str(item.get("canonical_state") or "")
            if not tid or not owner or not canon_state:
                continue
            tested_sha = item.get("tested_sha")
            task_curr_sha = item.get("current_sha")
            exec_raw = str(item.get("execution") or "unknown").lower()
            exec_st = ExecutionStatus(exec_raw) if exec_raw in {e.value for e in ExecutionStatus} else ExecutionStatus.UNKNOWN
            # Never promote raw truthy flag without verified chain
            prov = Provenance.UNVERIFIED
            tasks.append(
                TaskObservation(
                    task_id=tid,
                    namespace="canonical_board",
                    repository=repo_name,
                    owner=owner,
                    target_branch=str(item.get("target_branch") or target_branch),
                    tested_sha=tested_sha,
                    current_sha=task_curr_sha,
                    execution=exec_st,
                    applicability=compute_applicability(tested_sha, task_curr_sha),
                    provenance=prov,
                    timestamps=Timestamps(
                        collection_at=now,
                        source_at=item.get("source_at"),
                        heartbeat_at=item.get("heartbeat_at"),
                        execution_at=item.get("execution_at"),
                    ),
                    canonical_state=canon_state,
                    pr_number=item.get("pr_number"),
                    card_number=item.get("card_number"),
                )
            )
        sources.append(
            SourceStatus(
                namespace="canonical_board",
                health=SourceHealth.TRUNCATED if board_trunc else SourceHealth.OK,
                collection_at=now,
                source_at=_mtime_iso(cfg.board_facts_path) if cfg.board_facts_path else None,
                record_count=len(tasks),
            )
        )
    else:
        prior_tasks = list(_prior_by_id(previous_snapshot, "tasks", "canonical_board", "task_id", _hydrate_task).values())
        tasks.extend(prior_tasks)
        sources.append(
            SourceStatus(
                namespace="canonical_board",
                health=SourceHealth.TRUNCATED if board_trunc else SourceHealth.UNAVAILABLE,
                collection_at=now,
                source_at=_mtime_iso(cfg.board_facts_path) if cfg.board_facts_path else None,
                reason=board_err or "canonical board export missing tasks list",
                record_count=len(prior_tasks),
            )
        )

    # 3. QA Admission & Results (single bounded read; limit+1 truncation; merge prior on individual failure)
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

    if cfg.qa_results_dir.exists():
        qa_entries, dir_trunc, dir_reasons = _bounded_dirs(cfg.qa_results_dir, 50)
        if dir_trunc:
            qa_trunc = True
        qa_reasons.extend(dir_reasons)
        for entry in qa_entries:
            m_data, manifest_raw, m_trunc, m_err = _read_json_object_bounded(entry / "manifest.json", cfg.qa_results_dir)
            if m_trunc:
                qa_trunc = True
            if m_data is None or manifest_raw is None:
                if m_err:
                    qa_reasons.append(m_err)
                continue

            if m_data.get("repository") != repo_name or m_data.get("schema") != "srif-vio-qa-job-v1":
                qa_reasons.append(f"rejected QA manifest {entry.name}: repo/schema mismatch")
                continue

            pr_num = m_data.get("pr")
            job_id = str(m_data.get("job_id") or entry.name)
            tested_sha = m_data.get("head")
            pinned_head = qa_heads.get(str(pr_num)) if pr_num is not None else None
            src_time = _mtime_iso(entry / "manifest.json")

            ev_tar = entry / "evidence.tar"
            ev_sha_expected = m_data.get("evidence_sha256")
            ev_bytes, ev_trunc, ev_err = _read_bytes_bounded(
                ev_tar, cfg.qa_results_dir, max_bytes=cfg.max_evidence_bytes
            )
            if ev_trunc:
                qa_trunc = True

            prov = Provenance.UNVERIFIED
            gaps: list[str] = []
            if ev_bytes is not None and isinstance(ev_sha_expected, str):
                actual_sha = hashlib.sha256(ev_bytes).hexdigest()
                if actual_sha != ev_sha_expected:
                    prov = Provenance.CONFLICTING
                    gaps.append(f"evidence.tar sha256 mismatch: expected {ev_sha_expected}, got {actual_sha}")
                else:
                    gaps.append("evidence.tar sha256 matched; receipt signature chain not verified by collector")
            else:
                gaps.append(ev_err or "missing evidence_sha256 or evidence.tar")

            app = Applicability.UNKNOWN
            if pinned_head and tested_sha:
                app = Applicability.CURRENT if pinned_head == tested_sha else Applicability.HISTORICAL

            recorded_verdict = _parse_verdict(m_data.get("verdict"))
            if recorded_verdict is None:
                gaps.append("no verdict recorded in QA manifest")

            exec_raw = str(m_data.get("execution") or "").lower()
            exec_st = ExecutionStatus(exec_raw) if exec_raw in {e.value for e in ExecutionStatus} else ExecutionStatus.UNKNOWN

            ev_id = f"qa-manifest-{job_id}"
            digest, byte_len = store.put(ev_id, manifest_raw)
            qa_ts = Timestamps(
                collection_at=now,
                source_at=src_time,
                execution_at=None,
                missing_reasons={"execution_at": "QA identity manifest has no qualified execution timestamp"},
            )
            ev_rec = EvidenceRecord(
                evidence_id=ev_id,
                namespace="rc003_qa",
                lane=EvidenceLane.NUMERICAL_VERIFICATION,
                repository=repo_name,
                owner="srif-rc003-qa",
                sha256=digest,
                byte_length=byte_len,
                source_path=str(entry / "manifest.json"),
                tested_sha=tested_sha,
                assumptions=[f"profile={m_data.get('profile', 'unknown')}"],
                scope=f"PR #{pr_num} QA job {job_id[:12]}",
                checker="srif-qa-worker",
                recorded_verdict=recorded_verdict,
                applicability=app,
                provenance=prov,
                correspondence_gaps=gaps,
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
                provenance=prov,
                timestamps=qa_ts,
                summary=f"QA job {job_id[:12]} (pr={pr_num}, head={str(tested_sha or '')[:12]})",
            )
            qa_ev_merged[ev_rec.evidence_id] = ev_rec
            qa_ep_merged[ep_rec.episode_id] = ep_rec
    else:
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

    # 4. Lean Formal Proof Lane (single bounded read, bounded_dirs, unconditional retain)
    prior_lean = _prior_by_id(previous_snapshot, "evidence", "lean_formal", "evidence_id", _hydrate_evidence)
    lean_merged: dict[str, EvidenceRecord] = {}
    audits_root = cfg.srif_fleet_dir / "audits"
    audit_dirs, lean_trunc, lean_reasons = (
        _bounded_dirs(audits_root, 20, prefix="vio-formal-") if audits_root.exists() else ([], False, [])
    )

    for adir in audit_dirs:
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

    if not cfg.lean_replay_dir.exists() and not audit_dirs:
        lean_health = SourceHealth.UNAVAILABLE
        lean_reasons.append("no Lean replay directory or audit directories found")
    elif lean_trunc:
        lean_health = SourceHealth.TRUNCATED
    elif lean_reasons:
        lean_health = SourceHealth.PARTIAL
    elif len(lean_merged) == 0:
        lean_health = SourceHealth.PARTIAL
        lean_reasons.append(f"adapter_unqualified: {len(audit_dirs)} audit dirs present; bounded proof_receipt.json schema not mapped")
    else:
        lean_health = SourceHealth.OK

    sources.append(
        SourceStatus(
            namespace="lean_formal",
            health=lean_health,
            collection_at=now,
            source_at=_mtime_iso(cfg.lean_replay_dir),
            reason="; ".join(lean_reasons) or None,
            record_count=len(audit_dirs),
        )
    )

    # 5. Native / EuRoC Trajectory Quality Lane (single bounded read, bounded_dirs, unconditional retain)
    prior_qual = _prior_by_id(previous_snapshot, "evidence", "native_euroc", "evidence_id", _hydrate_evidence)
    qual_merged: dict[str, EvidenceRecord] = {}
    qual_root = cfg.srif_fleet_dir / "qualifications"
    qual_dirs, qual_trunc, qual_reasons = (
        _bounded_dirs(qual_root, 20) if qual_root.exists() else ([], False, [])
    )

    for qdir in qual_dirs:
        metrics_path = qdir / "result_manifest.json"
        if not metrics_path.exists():
            continue
        q_data, raw_q, q_trunc, q_err = _read_json_object_bounded(metrics_path, cfg.srif_fleet_dir)
        if q_trunc:
            qual_trunc = True
        if q_data is None or raw_q is None:
            if q_err:
                qual_reasons.append(q_err)
            continue
        if q_data.get("repository") != repo_name:
            continue
        ev_id = f"qual-{qdir.name}"
        digest, byte_len = store.put(ev_id, raw_q)
        tested_sha = q_data.get("tested_sha")
        verdict = _parse_verdict(q_data.get("verdict"))
        gaps = [str(x) for x in q_data.get("correspondence_gaps", [])]
        if "receipt_verified" in q_data:
            gaps.append(
                f"source claimed receipt_verified={q_data.get('receipt_verified')!r}; "
                "cryptographic verification not run by collector"
            )
        qual_merged[ev_id] = EvidenceRecord(
            evidence_id=ev_id,
            namespace="native_euroc",
            lane=EvidenceLane.TRAJECTORY_QUALITY,
            repository=repo_name,
            owner=str(q_data.get("owner") or "unknown"),
            sha256=digest,
            byte_length=byte_len,
            source_path=str(metrics_path),
            tested_sha=tested_sha,
            assumptions=[str(x) for x in q_data.get("assumptions", [])],
            scope=q_data.get("scope"),
            checker=q_data.get("checker"),
            recorded_verdict=verdict,
            applicability=compute_applicability(tested_sha, current_sha, is_historical=bool(q_data.get("historical", True))),
            provenance=Provenance.UNVERIFIED,
            correspondence_gaps=gaps,
            timestamps=Timestamps(collection_at=now, source_at=_mtime_iso(metrics_path)),
        )

    _retain_unobserved(qual_merged, prior_qual, qual_reasons, "Trajectory evidence")
    evidence.extend(qual_merged.values())

    if not qual_root.exists():
        qual_health = SourceHealth.UNAVAILABLE
        qual_reasons.append("missing qualifications directory")
    elif qual_trunc:
        qual_health = SourceHealth.TRUNCATED
    elif qual_reasons:
        qual_health = SourceHealth.PARTIAL
    elif len(qual_merged) == 0:
        qual_health = SourceHealth.PARTIAL
        qual_reasons.append(f"adapter_unqualified: {len(qual_dirs)} qual dirs present; bounded result_manifest.json schema not mapped")
    else:
        qual_health = SourceHealth.OK

    sources.append(
        SourceStatus(
            namespace="native_euroc",
            health=qual_health,
            collection_at=now,
            source_at=_mtime_iso(qual_root),
            reason="; ".join(qual_reasons) or None,
            record_count=len(qual_dirs),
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
                    reason="missing: adapter unqualified or no bounded receipt in allowed sources",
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

    # 7. Scoped ECC2 sessions (limit+1 truncation detection, honest unknown state, hydrated tasks join)
    tasks_by_id = {t.task_id: t for t in tasks}
    linkage_map: dict[str, dict[str, Any]] = {}
    if cfg.ecc_linkage_path is not None and cfg.ecc_linkage_path.exists():
        ldata, _, _, _ = _read_json_object_bounded(cfg.ecc_linkage_path, cfg.ecc_linkage_path.parent)
        if isinstance(ldata, dict):
            linkage_map = {k: v for k, v in ldata.items() if isinstance(v, dict)}

    prior_ecc = list(_prior_by_id(previous_snapshot, "sessions", "ecc_scoped", "session_id", _hydrate_session).values())
    if cfg.ecc_db_path.exists():
        try:
            conn = sqlite3.connect(f"file:{cfg.ecc_db_path}?mode=ro", uri=True, timeout=2.0)
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """SELECT id, task, project, harness, working_dir, state,
                          worktree_path, worktree_branch, created_at, updated_at, last_heartbeat_at
                   FROM sessions
                   ORDER BY updated_at DESC, created_at DESC, id ASC
                   LIMIT 21"""
            ).fetchall()
            conn.close()
            ecc_trunc = len(rows) > 20
            current_sids: set[str] = set()
            for r in rows[:20]:
                sid = str(r["id"])
                current_sids.add(sid)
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
            retained_ecc_count = 0
            if ecc_trunc:
                for prev_s in prior_ecc:
                    if prev_s.session_id not in current_sids:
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
                    record_count=len(sessions),
                )
            )
        except sqlite3.Error as exc:
            sessions.extend(prior_ecc)
            sources.append(
                SourceStatus(
                    namespace="ecc_scoped",
                    health=SourceHealth.UNAVAILABLE,
                    collection_at=now,
                    reason=f"sqlite read error: {exc}",
                    record_count=len(prior_ecc),
                )
            )
    else:
        sessions.extend(prior_ecc)
        sources.append(
            SourceStatus(
                namespace="ecc_scoped",
                health=SourceHealth.UNAVAILABLE,
                collection_at=now,
                reason=f"missing scoped ECC DB: {cfg.ecc_db_path}",
                record_count=len(prior_ecc),
            )
        )

    # 8. Nasiko telemetry status
    if cfg.nasiko_status_path and cfg.nasiko_status_path.exists():
        n_data, _, n_trunc, n_err = _read_json_object_bounded(
            cfg.nasiko_status_path, cfg.nasiko_status_path.parent
        )
        n_health = (
            SourceHealth.TRUNCATED
            if n_trunc
            else (SourceHealth.OK if isinstance(n_data, dict) and n_data.get("ready") else SourceHealth.PARTIAL)
        )
        sources.append(
            SourceStatus(
                namespace="nasiko_srif",
                health=n_health,
                collection_at=now,
                source_at=_mtime_iso(cfg.nasiko_status_path),
                reason=n_err or (n_data or {}).get("reason"),
                record_count=int((n_data or {}).get("actual_session_count", 0)) if n_data else 0,
            )
        )
    else:
        sources.append(
            SourceStatus(
                namespace="nasiko_srif",
                health=SourceHealth.UNAVAILABLE,
                collection_at=now,
                reason="waiting: no qualified srif Codex telemetry receipt yet",
                record_count=0,
            )
        )

    # 9. Learning proposals (auto_activated strictly false)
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
        is_fixture=False,
    )
