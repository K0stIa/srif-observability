"""Atomic snapshot publisher and immutable evidence byte store."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
from typing import Any

from .contracts import ContractViolationError, Snapshot


def atomic_write_bytes(target: Path, data: bytes, mode: int = 0o644) -> None:
    """Write bytes to a temp file in the same directory and atomically rename."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def atomic_write_json(target: Path, payload: dict[str, Any], mode: int = 0o644) -> None:
    encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    atomic_write_bytes(target, encoded, mode=mode)


class ImmutableEvidenceStore:
    """Content-checked evidence store rejecting ID reuse with different bytes."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)

    def put(self, evidence_id: str, raw_bytes: bytes) -> tuple[str, int]:
        safe_id = "".join(c if c.isalnum() or c in "._-" else "_" for c in evidence_id)
        if not safe_id:
            raise ContractViolationError("Empty evidence_id")
        digest = hashlib.sha256(raw_bytes).hexdigest()
        blob_path = self.root / f"{safe_id}.bin"
        meta_path = self.root / f"{safe_id}.sha256"

        if meta_path.exists():
            recorded = meta_path.read_text(encoding="utf-8").strip()
            if recorded != digest:
                raise ContractViolationError(
                    f"Evidence ID {evidence_id!r} already exists with different bytes "
                    f"({recorded} != {digest})"
                )
            if blob_path.exists():
                existing_digest = hashlib.sha256(blob_path.read_bytes()).hexdigest()
                if existing_digest != digest:
                    raise ContractViolationError(
                        f"Stored evidence {evidence_id!r} failed integrity check"
                    )
            return digest, len(raw_bytes)

        atomic_write_bytes(blob_path, raw_bytes, mode=0o644)
        atomic_write_bytes(meta_path, (digest + "\n").encode("utf-8"), mode=0o644)
        return digest, len(raw_bytes)


class SnapshotPublisher:
    """Publishes snapshot.json, index.html, and status.json atomically."""

    def __init__(self, publish_dir: Path) -> None:
        self.publish_dir = publish_dir
        self.publish_dir.mkdir(parents=True, exist_ok=True)
        self.snapshot_path = self.publish_dir / "snapshot.json"
        self.status_path = self.publish_dir / "status.json"
        self.html_path = self.publish_dir / "index.html"

    def publish_success(self, snapshot: Snapshot, html_content: str) -> None:
        if snapshot.is_fixture:
            raise ContractViolationError("Refusing to publish fixture snapshot as live output")
        atomic_write_json(self.snapshot_path, snapshot.to_dict())
        atomic_write_bytes(self.html_path, html_content.encode("utf-8"))
        status = {
            "ok": True,
            "last_attempt_at": snapshot.generated_at,
            "last_good_at": snapshot.generated_at,
            "snapshot_id": snapshot.id,
            "infra_commit": snapshot.infra_commit,
            "profile_digest": snapshot.profile_digest,
            "error": None,
        }
        atomic_write_json(self.status_path, status)

    def publish_failure(self, attempt_at: str, error_message: str) -> None:
        """Record collection failure in status.json while retaining last good snapshot.json."""
        prev_status: dict[str, Any] = {}
        if self.status_path.exists():
            try:
                prev_status = json.loads(self.status_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                prev_status = {}
        status = {
            "ok": False,
            "last_attempt_at": attempt_at,
            "last_good_at": prev_status.get("last_good_at"),
            "snapshot_id": prev_status.get("snapshot_id"),
            "infra_commit": prev_status.get("infra_commit"),
            "profile_digest": prev_status.get("profile_digest"),
            "error": error_message,
            "retained_last_good": self.snapshot_path.exists(),
        }
        atomic_write_json(self.status_path, status)
