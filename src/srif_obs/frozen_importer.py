"""Data-only importer for the 33-file frozen SRIF archive."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any

from . import frozen_projection

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class FrozenImportError(RuntimeError):
    """Raised when frozen archive verification, persistence, or projection fails."""


@dataclass(frozen=True)
class FrozenImportResult:
    projection: dict[str, Any]
    receipt: dict[str, Any]
    total_files: int
    total_bytes: int
    blobs_written: int
    blobs_existing: int


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _fsync_dir(path: Path) -> None:
    try:
        dfd = os.open(str(path), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def _atomic_write_bytes(dest: Path, data: bytes, mode: int = 0o600) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp_name = tempfile.mkstemp(dir=str(dest.parent), prefix=f".{dest.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fchmod(handle.fileno(), mode)
            os.fsync(handle.fileno())
        os.replace(tmp_name, dest)
        _fsync_dir(dest.parent)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _verify_blob_bytes(raw: bytes, exp_bytes: int, exp_sha256: str, exp_blob: str, label: str) -> None:
    if len(raw) != exp_bytes:
        raise FrozenImportError(f"byte length mismatch for {label}: expected {exp_bytes}, got {len(raw)}")
    actual_sha256 = hashlib.sha256(raw).hexdigest()
    if actual_sha256 != exp_sha256:
        raise FrozenImportError(f"sha256 mismatch for {label}: expected {exp_sha256}, got {actual_sha256}")
    actual_blob = hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
    if actual_blob != exp_blob:
        raise FrozenImportError(f"git blob hash mismatch for {label}: expected {exp_blob}, got {actual_blob}")


def _persist_immutable_blob(blobs_dir: Path, exp_bytes: int, sha256_hex: str, exp_blob: str, raw: bytes) -> bool:
    """Persist exact bytes under sha256_hex and readback-verify; refuse overwrite on conflict."""
    target = blobs_dir / sha256_hex
    if target.exists():
        existing = target.read_bytes()
        _verify_blob_bytes(existing, exp_bytes, sha256_hex, exp_blob, f"existing blob {target.name}")
        return False
    _atomic_write_bytes(target, raw, mode=0o444)
    readback = target.read_bytes()
    _verify_blob_bytes(readback, exp_bytes, sha256_hex, exp_blob, f"persisted blob {target.name}")
    return True


def _hardened_git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_NO_LAZY_FETCH"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _git_stdout(git_dir: Path, args: list[str]) -> bytes:
    proc = subprocess.run(
        [
            "git",
            "--no-replace-objects",
            "--git-dir",
            str(git_dir),
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            *args,
        ],
        env=_hardened_git_env(),
        capture_output=True,
        check=False,
        timeout=30,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise FrozenImportError(f"git {' '.join(args)} failed: {err or proc.returncode}")
    return proc.stdout


def import_frozen_archive(
    inventory_path: Path,
    git_dir: Path,
    state_dir: Path,
) -> FrozenImportResult:
    """Verify, immutably persist, and project the 33-file frozen SRIF archive."""
    if not inventory_path.exists():
        raise FrozenImportError(f"missing frozen inventory: {inventory_path}")
    if not git_dir.exists():
        raise FrozenImportError(f"missing frozen git object store: {git_dir}")

    inv = json.loads(inventory_path.read_text(encoding="utf-8"))
    repo = str(inv.get("repository") or "")
    commit = str(inv.get("commit") or "")
    expected_tree = str(inv.get("tree") or "")
    rows = inv.get("files")

    if not _HEX40_RE.fullmatch(commit) or not _HEX40_RE.fullmatch(expected_tree):
        raise FrozenImportError("invalid commit or tree hex digest in inventory")
    if not isinstance(rows, list) or len(rows) != len(frozen_projection.REQUIRED_PATHS):
        raise FrozenImportError(f"expected {len(frozen_projection.REQUIRED_PATHS)} inventory rows")

    seen_paths: set[str] = set()
    for row in rows:
        p = str(row.get("path") or "")
        b = row.get("bytes")
        gb = str(row.get("git_blob") or "")
        sh = str(row.get("sha256") or "")
        if p in seen_paths or p not in frozen_projection.REQUIRED_PATHS:
            raise FrozenImportError(f"invalid or duplicate inventory path: {p!r}")
        if type(b) is not int or not (0 <= b <= frozen_projection.MAX_CONTENT_BYTES):
            raise FrozenImportError(f"invalid byte size bound for {p!r}: {b!r}")
        if not _HEX40_RE.fullmatch(gb) or not _HEX64_RE.fullmatch(sh):
            raise FrozenImportError(f"invalid hex digest in inventory for {p!r}")
        seen_paths.add(p)
    if seen_paths != set(frozen_projection.REQUIRED_PATHS):
        raise FrozenImportError("inventory paths do not match exact required 33 paths")

    actual_tree = _git_stdout(git_dir, ["rev-parse", f"{commit}^{{tree}}"]).decode("ascii").strip()
    if actual_tree != expected_tree:
        raise FrozenImportError(f"tree mismatch for {commit}: expected {expected_tree}, got {actual_tree}")

    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    blobs_dir = state_dir / "blobs"
    blobs_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    pack_files: list[dict[str, Any]] = []
    receipt_files: list[dict[str, Any]] = []
    total_bytes = 0
    blobs_written = 0
    blobs_existing = 0

    for idx, row in enumerate(rows):
        rel_path = str(row["path"])
        exp_bytes = int(row["bytes"])
        exp_blob = str(row["git_blob"])
        exp_sha256 = str(row["sha256"])

        resolved_blob = _git_stdout(git_dir, ["rev-parse", f"{commit}:{rel_path}"]).decode("ascii").strip()
        if resolved_blob != exp_blob:
            raise FrozenImportError(
                f"git blob mismatch for {commit}:{rel_path}: expected {exp_blob}, got {resolved_blob}"
            )

        reported_size = int(_git_stdout(git_dir, ["cat-file", "-s", exp_blob]).decode("ascii").strip())
        if reported_size != exp_bytes or reported_size > frozen_projection.MAX_CONTENT_BYTES:
            raise FrozenImportError(f"git object size mismatch for {rel_path}: {reported_size} != {exp_bytes}")

        raw = _git_stdout(git_dir, ["cat-file", "blob", exp_blob])
        _verify_blob_bytes(raw, exp_bytes, exp_sha256, exp_blob, rel_path)

        if _persist_immutable_blob(blobs_dir, exp_bytes, exp_sha256, exp_blob, raw):
            blobs_written += 1
        else:
            blobs_existing += 1

        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FrozenImportError(f"non-UTF8 frozen source {rel_path}: {exc}") from exc

        art_id = f"F{idx:02d}"
        pack_files.append(
            {
                "id": art_id,
                "path": rel_path,
                "source_ref": commit,
                "source_url": f"https://github.com/{repo}/blob/{commit}/{rel_path}",
                "byte_count": len(raw),
                "sha256": exp_sha256,
                "git_blob_sha": exp_blob,
                "content": text,
            }
        )
        receipt_files.append(
            {
                "id": art_id,
                "path": rel_path,
                "source_commit": commit,
                "git_blob_sha": exp_blob,
                "byte_count": len(raw),
                "sha256": exp_sha256,
                "blob_path": str(blobs_dir / exp_sha256),
            }
        )
        total_bytes += len(raw)

    pack = {
        "schema": "srif.frozen-source-export.v1",
        "repository": repo,
        "source_ref": commit,
        "files": pack_files,
    }

    try:
        projection = frozen_projection.project_pack(pack)
    except frozen_projection.ProjectionRejected as exc:
        raise FrozenImportError(f"projection rejected ({exc.code}): {exc}") from exc

    proj_bytes = (json.dumps(projection, sort_keys=True, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    proj_sha256 = hashlib.sha256(proj_bytes).hexdigest()

    ingested_at = _utc_now_iso()
    receipt = {
        "schema": "srif.frozen-source-receipt.v1",
        "repository": repo,
        "source_commit": commit,
        "source_tree": actual_tree,
        "ingestion_at": ingested_at,
        "total_files": len(receipt_files),
        "total_bytes": total_bytes,
        "projection_sha256": proj_sha256,
        "projection_coverage": projection.get("coverage", {}),
        "files": receipt_files,
    }
    generation_doc = {
        "schema": "srif.frozen-source-generation.v1",
        "receipt": receipt,
        "projection": projection,
    }
    _atomic_write_bytes(
        state_dir / "generation.json",
        (json.dumps(generation_doc, sort_keys=True, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
        mode=0o600,
    )

    return FrozenImportResult(
        projection=projection,
        receipt=receipt,
        total_files=len(receipt_files),
        total_bytes=total_bytes,
        blobs_written=blobs_written,
        blobs_existing=blobs_existing,
    )
