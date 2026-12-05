"""Bounded read-only collectors for SRIF, Lean/QA TAR, correspondence audits, EuRoC quals, ECC2, and Nasiko."""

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

from . import frozen_importer, qa_archive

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
    qa_consume_path: Path | None = None
    qa_consume_git_blob: str | None = None
    c001_freeze_dir: Path | None = None
    frozen_inventory_path: Path | None = None
    frozen_git_dir: Path | None = None
    frozen_state_dir: Path | None = None
    frozen_extras_receipt_path: Path | None = None
    pr149_archive_path: Path | None = None
    native_sessions_dir: Path | None = None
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
    coverage: list[SourceCoverage] = []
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
        board_err = "unavailable: no read-only canonical board export configured (gh auth invalid; blade unreachable)"

    if board_data is not None and isinstance(board_data.get("tasks"), list):
        raw_tasks = board_data["tasks"]
        validate_owner_join([t for t in raw_tasks if isinstance(t, dict)], key_field="task_id")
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
                    provenance=Provenance.UNVERIFIED,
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
        coverage.append(SourceCoverage(family="canonical_board", observed=len(raw_tasks), handled=len(tasks), skipped=len(raw_tasks) - len(tasks), inaccessible=0))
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
        coverage.append(SourceCoverage(family="canonical_board", observed=0, handled=len(prior_tasks), skipped=0, inaccessible=1, note=board_err))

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
            frozen_merged["frozen-c000"] = EvidenceRecord(
                evidence_id="frozen-c000",
                namespace="frozen_archive",
                lane=EvidenceLane.NUMERICAL_VERIFICATION,
                repository=repo_name,
                owner="srif-frozen-archive",
                sha256=proj_digest,
                byte_length=proj_len,
                source_path=f"{archive_commit}:md/loop/c000/C000_COMPILED_EVIDENCE.json",
                tested_sha=None,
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
                correspondence_gaps=["raw corpus (1380 artifacts / 328810643B) not fetched; authorizing=false; aggregate card"],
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

    # 5e. Passive 83-file extras verification receipt (80 verified, 3 absent runtime templates)
    if cfg.frozen_extras_receipt_path and cfg.frozen_extras_receipt_path.exists():
        ex_obj, ex_raw, ex_trunc, ex_err = _read_json_object_bounded(
            cfg.frozen_extras_receipt_path, cfg.frozen_extras_receipt_path.parent
        )
        if ex_obj is not None and ex_raw is not None and not ex_trunc:
            ex_sha = hashlib.sha256(ex_raw).hexdigest()
            ex_d, ex_n = store.put(f"frozen-extras-receipt-{ex_sha[:12]}", ex_raw)
            arts = ex_obj.get("artifacts", []) if isinstance(ex_obj.get("artifacts"), list) else []
            ex_obs = int(ex_obj.get("expected_count") or len(arts))
            ex_verified = sum(1 for a in arts if isinstance(a, dict) and a.get("verified") is True)
            ex_missing = sum(1 for a in arts if isinstance(a, dict) and a.get("verified") is not True)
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
                    tested_sha=str(ex_obj.get("source_ref") or ""),
                    assumptions=[
                        f"expected_count={ex_obs}",
                        f"verified_count={ex_verified}",
                        f"missing_count={ex_missing}",
                    ],
                    scope="Frozen 83-file passive extras verification receipt (14 C001 Git raw, 49 obligation leaves, 16 C000 manifests, 1 compiled, 3 absent runtime templates)",
                    checker="passive_extras",
                    recorded_verdict=None,
                    applicability=Applicability.HISTORICAL,
                    provenance=Provenance.VERIFIED,
                    correspondence_gaps=[
                        "3 runtime templates absent at fleet/test/c001_{ate_hash_look1,ate_look2,serialized_timing_look1}.json"
                    ],
                    timestamps=Timestamps(collection_at=now, source_at=None, missing_reasons={"source_at": "no explicit source timestamp"}),
                )
            )
            sources.append(
                SourceStatus(
                    namespace="frozen_extras",
                    health=SourceHealth.PARTIAL if ex_missing else SourceHealth.OK,
                    collection_at=now,
                    source_at=None,
                    reason=f"{ex_missing} runtime templates absent" if ex_missing else None,
                    record_count=1,
                )
            )
            coverage.append(
                SourceCoverage(
                    family="frozen_extras",
                    observed=ex_obs,
                    handled=ex_verified,
                    skipped=0,
                    inaccessible=ex_missing,
                    note="3 runtime templates absent at fleet/test/c001_*",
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

    # 7. Scoped ECC2 sessions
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
            coverage.append(SourceCoverage(family="ecc_scoped", observed=len(rows), handled=len(sessions), skipped=0, inaccessible=0))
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
            coverage.append(SourceCoverage(family="ecc_scoped", observed=0, handled=len(prior_ecc), skipped=0, inaccessible=1, note=str(exc)))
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
        coverage.append(SourceCoverage(family="ecc_scoped", observed=0, handled=len(prior_ecc), skipped=0, inaccessible=1))

    # 8. Nasiko telemetry status & root-supplied native session-binding sidecars (codex-rollout-adapter)
    native_obs = native_handled = native_skipped = native_inacc = 0
    if cfg.native_sessions_dir and cfg.native_sessions_dir.exists():
        sidecar_files = sorted(cfg.native_sessions_dir.glob("*.json"))[:20]
        for sc_path in sidecar_files:
            native_obs += 1
            sc, _, sc_trunc, sc_err = _read_json_object_bounded(sc_path, cfg.native_sessions_dir)
            if sc is None or sc_trunc:
                native_skipped += 1
                continue
            sid = str(sc.get("session_id") or sc.get("source_session_id") or sc_path.stem)
            skind = str(sc.get("source_kind") or "codex-rollout-adapter")
            ext_task = sc.get("task_id")
            t_domain = sc.get("task_domain")
            canon_vio = sc.get("canonical_vio_task_id")
            outcome = str(sc.get("outcome") or sc.get("execution") or "").lower()
            if outcome in ("complete", "completed"):
                ex_st = ExecutionStatus.COMPLETED
            elif outcome == "failed":
                ex_st = ExecutionStatus.FAILED
            else:
                ex_st = ExecutionStatus.UNKNOWN
            usage_str = sc.get("usage") if sc.get("usage") is not None else "unknown"
            note_parts = [f"task={ext_task}" if ext_task else "task=null"]
            if t_domain:
                note_parts.append(f"domain={t_domain}")
            note_parts.append(f"canonical_vio_task_id={canon_vio if canon_vio is not None else 'null'}")
            note_parts.append(f"usage={usage_str}")
            sessions.append(
                SessionObservation(
                    session_id=sid,
                    namespace="nasiko_srif",
                    source_kind=skind,
                    repository=str(sc.get("repository") or repo_name),
                    task_id=str(canon_vio) if canon_vio is not None else None,
                    worktree=sc.get("repo_root"),
                    sha=sc.get("head_after") or sc.get("candidate_sha") or sc.get("head_before"),
                    linked=False,
                    execution=ex_st,
                    provenance=Provenance.VERIFIED,
                    timestamps=Timestamps(
                        collection_at=now,
                        source_at=sc.get("started_at"),
                        execution_at=sc.get("ended_at"),
                    ),
                    link_reason="no inferred canonical VIO task join" if canon_vio is None else None,
                    note="; ".join(note_parts),
                )
            )
            native_handled += 1
    elif cfg.native_sessions_dir is not None:
        native_inacc = 1
    coverage.append(
        SourceCoverage(
            family="native_sessions",
            observed=native_obs,
            handled=native_handled,
            skipped=native_skipped,
            inaccessible=native_inacc,
        )
    )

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
        is_fixture=False,
    )
