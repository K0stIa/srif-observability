"""Data contracts and independent evaluation axes for srif-observability."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
import hashlib
import json
from typing import Any


SCHEMA_VERSION = "srif-observability-snapshot-v1"


class ExecutionStatus(str, Enum):
    NOT_RUN = "not_run"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    CANCELED = "canceled"
    UNKNOWN = "unknown"


class Verdict(str, Enum):
    VERIFIED = "VERIFIED"
    NOT_VERIFIED = "NOT_VERIFIED"
    INCONCLUSIVE = "INCONCLUSIVE"


class Applicability(str, Enum):
    CURRENT = "current"
    HISTORICAL = "historical"
    STALE = "stale"
    UNKNOWN = "unknown"


class Provenance(str, Enum):
    VERIFIED = "verified"
    UNVERIFIED = "unverified"
    MISSING = "missing"
    CONFLICTING = "conflicting"


class SourceHealth(str, Enum):
    OK = "ok"
    UNAVAILABLE = "unavailable"
    PARTIAL = "partial"
    TRUNCATED = "truncated"


class EvidenceLane(str, Enum):
    MATH_PROOF = "mathematical_model_proof"
    IMPL_CORRESPONDENCE = "implementation_correspondence"
    NUMERICAL_VERIFICATION = "numerical_verification"
    TRAJECTORY_QUALITY = "trajectory_quality"


class ContractViolationError(ValueError):
    """Raised when a contract invariant (tamper, owner conflict, invalid enum) fails."""


@dataclass(frozen=True)
class Timestamps:
    collection_at: str | None = None
    source_at: str | None = None
    heartbeat_at: str | None = None
    execution_at: str | None = None
    missing_reasons: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class SourceStatus:
    namespace: str
    health: SourceHealth
    collection_at: str
    source_at: str | None = None
    reason: str | None = None
    record_count: int = 0


@dataclass(frozen=True)
class ProjectProfile:
    id: str
    name: str
    repository: str
    target_branch: str
    current_branch: str | None
    current_sha: str | None
    allow_auto_on_production: bool | None
    staged_revisions: dict[str, str | None] = field(default_factory=dict)
    missing_reasons: dict[str, str] = field(default_factory=dict)

    def digest(self) -> str:
        payload = json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class TaskObservation:
    task_id: str
    namespace: str
    repository: str
    owner: str
    target_branch: str
    tested_sha: str | None
    current_sha: str | None
    execution: ExecutionStatus
    applicability: Applicability
    provenance: Provenance
    timestamps: Timestamps
    canonical_state: str | None
    pr_number: int | None = None
    card_number: int | None = None
    missing_reasons: dict[str, str] = field(default_factory=dict)
    source_observation: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class SessionObservation:
    session_id: str
    namespace: str
    source_kind: str
    repository: str | None
    task_id: str | None
    worktree: str | None
    sha: str | None
    linked: bool
    execution: ExecutionStatus
    provenance: Provenance
    timestamps: Timestamps
    link_reason: str | None = None
    note: str | None = None
    host: str | None = None
    role: str | None = None
    run_id: str | None = None
    base_sha: str | None = None
    source_observation: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EvidenceRecord:
    evidence_id: str
    namespace: str
    lane: EvidenceLane
    repository: str
    owner: str
    sha256: str
    byte_length: int
    source_path: str | None
    tested_sha: str | None
    assumptions: list[str] = field(default_factory=list)
    scope: str | None = None
    checker: str | None = None
    recorded_verdict: Verdict | None = None
    applicability: Applicability = Applicability.UNKNOWN
    provenance: Provenance = Provenance.UNVERIFIED
    correspondence_gaps: list[str] = field(default_factory=list)
    timestamps: Timestamps = field(default_factory=Timestamps)


@dataclass(frozen=True)
class VerificationAssessment:
    assessment_id: str
    lane: EvidenceLane
    task_id: str | None
    verdict: Verdict | None
    applicability: Applicability
    provenance: Provenance
    tested_sha: str | None
    current_sha: str | None
    assumptions: list[str] = field(default_factory=list)
    scope: str | None = None
    checker: str | None = None
    correspondence_gaps: list[str] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)
    reason: str | None = None


@dataclass(frozen=True)
class EvaluationEpisode:
    episode_id: str
    namespace: str
    repository: str
    task_id: str | None
    execution: ExecutionStatus
    verdict: Verdict | None
    applicability: Applicability
    provenance: Provenance
    timestamps: Timestamps
    summary: str | None = None


@dataclass(frozen=True)
class LearningProposal:
    proposal_id: str
    namespace: str
    status: str
    auto_activated: bool
    summary: str
    provenance: Provenance
    reason: str | None = None


@dataclass(frozen=True)
class SourceCoverage:
    family: str
    observed: int
    handled: int
    skipped: int
    inaccessible: int
    note: str | None = None
    retained: int = 0
    failed: int = 0


@dataclass(frozen=True)
class HistoricalReceipt:
    receipt_id: str
    namespace: str
    record_type: str
    role: str
    author: str | None
    repository: str
    issue_node_id: str
    pull_request_node_id: str | None
    source_url: str
    body_sha256: str
    body_byte_length: int
    provenance: Provenance
    timestamps: Timestamps
    canonical_status: str | None = None
    note: str | None = None


@dataclass(frozen=True)
class RuntimeRecord:
    """Reported proof-factory runtime metadata, outside scientific assessments."""

    record_id: str
    namespace: str
    task_domain: str
    task_id: str
    repository: str
    reported_receipts: dict[str, Any]
    byte_bindings: dict[str, bool | None]
    byte_binding_status: str
    artifacts: list[dict[str, Any]]
    timestamps: Timestamps
    missing_reasons: dict[str, str] = field(default_factory=dict)
    source_observation: dict[str, Any] = field(default_factory=dict)
    byte_binding_basis: dict[str, str | None] = field(default_factory=dict)


@dataclass(frozen=True)
class Snapshot:
    version: str
    id: str
    generated_at: str
    infra_commit: str | None
    profile_digest: str
    profile: ProjectProfile
    sources: list[SourceStatus]
    tasks: list[TaskObservation]
    sessions: list[SessionObservation]
    evidence: list[EvidenceRecord]
    assessments: list[VerificationAssessment]
    episodes: list[EvaluationEpisode]
    learning: list[LearningProposal]
    links: dict[str, str]
    coverage: list[SourceCoverage] = field(default_factory=list)
    historical_receipts: list[HistoricalReceipt] = field(default_factory=list)
    is_fixture: bool = False
    runtime_records: list[RuntimeRecord] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_applicability(tested_sha: str | None, current_sha: str | None, is_historical: bool = False) -> Applicability:
    """Determine applicability strictly by comparing tested SHA against current SHA."""
    if is_historical:
        return Applicability.HISTORICAL
    if not tested_sha or not current_sha:
        return Applicability.UNKNOWN
    if tested_sha == current_sha:
        return Applicability.CURRENT
    return Applicability.STALE


def validate_owner_join(records: list[dict[str, Any]], key_field: str = "task_id") -> None:
    """Reject records with the same join key/repository but conflicting owners."""
    seen: dict[tuple[str, str], str] = {}
    for rec in records:
        key_val = rec.get(key_field)
        repo = rec.get("repository")
        owner = rec.get("owner")
        if not key_val or not repo or not owner:
            continue
        pair = (str(repo), str(key_val))
        prev = seen.get(pair)
        if prev is not None and prev != owner:
            raise ContractViolationError(
                f"Conflicting owner for {pair}: {prev!r} vs {owner!r}"
            )
        seen[pair] = owner


def verify_evidence_bytes(raw_bytes: bytes, expected_sha256: str) -> str:
    """Verify SHA-256 digest of immutable evidence bytes; raise on mismatch."""
    actual = hashlib.sha256(raw_bytes).hexdigest()
    if actual != expected_sha256:
        raise ContractViolationError(
            f"Evidence SHA-256 mismatch: expected {expected_sha256}, got {actual}"
        )
    return actual


def link_session_to_task(
    session_repo: str | None,
    session_sha: str | None,
    session_task_id: str | None,
    allowed_repo: str,
    tasks_by_id: dict[str, TaskObservation],
) -> tuple[bool, str | None, str]:
    """Match a session to a canonical task ONLY via explicit task_id + compatible repo/SHA."""
    if not session_repo or session_repo != allowed_repo:
        return False, None, "unlinked: repository mismatch or missing"
    if not session_task_id:
        return False, None, "unlinked: missing explicit task_id (SHA-only matching disallowed)"
    task = tasks_by_id.get(session_task_id)
    if task is None:
        return False, None, "unlinked: task_id not found in canonical tasks"
    if task.repository != session_repo:
        return False, None, "unlinked: canonical task repository mismatch"
    if session_sha:
        known_shas = {s for s in (task.tested_sha, task.current_sha) if s}
        if known_shas and session_sha not in known_shas:
            return False, None, "unlinked: session SHA incompatible with task"
    return True, session_task_id, "linked: explicit task_id + compatible repository"

