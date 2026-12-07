#!/usr/bin/env python3
"""Project-scoped Codex hook guard invoking verified native Nasiko CLI (fail-open)."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any


@dataclass(frozen=True)
class GuardPolicy:
    allowed_roots: tuple[Path, ...]
    allowed_common_dirs: tuple[Path, ...]
    allowed_origins: tuple[str, ...]
    allowed_transcript_roots: tuple[Path, ...]
    watermark_iso: str
    nasiko_bin: Path
    health_path: Path | None = None
    max_payload_bytes: int = 262_144
    max_transcript_bytes: int = 524_288


def parse_tz_aware_iso(raw: str) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    norm = raw.strip()
    if norm.endswith("Z"):
        norm = norm[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(norm)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt


def normalize_git_origin(origin: str) -> str:
    """Normalize HTTPS/SSH Git remote URLs to lowercase 'host/owner/repo'."""
    val = origin.strip()
    m = re.match(r"^(?:https?://|ssh://)([^/]+)/(.+?)(?:\.git)?/?$", val)
    if m:
        return f"{m.group(1).lower()}/{m.group(2).lower()}"
    m_scp = re.match(r"^(?:[^@]+@)?([^:]+):(.+?)(?:\.git)?/?$", val)
    if m_scp:
        return f"{m_scp.group(1).lower()}/{m_scp.group(2).lower()}"
    return val.rstrip("/").removesuffix(".git").lower()


def _resolve_git_common_dir_and_origin(cwd: Path, timeout_secs: float = 1.5) -> tuple[Path | None, str | None]:
    try:
        common = subprocess.check_output(
            ["git", "-C", str(cwd), "rev-parse", "--git-common-dir"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=timeout_secs,
        ).strip()
        common_path = (cwd / common).resolve() if not Path(common).is_absolute() else Path(common).resolve()
        origin = subprocess.check_output(
            ["git", "-C", str(cwd), "config", "--get", "remote.origin.url"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=timeout_secs,
        ).strip()
        return common_path, normalize_git_origin(origin)
    except (OSError, subprocess.SubprocessError):
        return None, None


def _read_rollout_session_meta(
    transcript_path_raw: Any,
    policy: GuardPolicy,
) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(transcript_path_raw, str) or not transcript_path_raw.strip():
        return None, "rejected: missing transcript_path"
    if ".." in Path(transcript_path_raw).parts:
        return None, "rejected: path traversal in transcript_path"
    tpath = Path(transcript_path_raw)
    if not tpath.is_absolute():
        return None, "rejected: transcript_path must be absolute"
    try:
        resolved = tpath.resolve(strict=True)
    except OSError:
        return None, "rejected: transcript_path does not exist"
    if not resolved.is_file():
        return None, "rejected: transcript_path is not a regular file"
    in_root = any(
        resolved.is_relative_to(root.resolve())
        for root in policy.allowed_transcript_roots
    )
    if not in_root:
        return None, "rejected: transcript_path outside allowed_transcript_roots"

    try:
        with resolved.open("rb") as handle:
            raw = handle.read(policy.max_transcript_bytes)
    except OSError:
        return None, "rejected: unreadable transcript_path"

    for line in raw.decode("utf-8", errors="replace").splitlines()[:50]:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and obj.get("type") == "session_meta" and isinstance(obj.get("payload"), dict):
            return obj["payload"], None
    return None, "rejected: session_meta not found in rollout transcript"


def evaluate_hook_event(raw_bytes: bytes, policy: GuardPolicy) -> tuple[bool, str]:
    """Validate native Codex hook stdin against actual rollout session_meta, git common-dir, origin, and watermark."""
    if len(raw_bytes) > policy.max_payload_bytes:
        return False, "rejected: payload exceeds max_payload_bytes"
    try:
        payload: dict[str, Any] = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False, "rejected: invalid UTF-8 JSON"
    if not isinstance(payload, dict):
        return False, "rejected: non-object JSON payload"

    hook_session_id = payload.get("session_id")
    if not isinstance(hook_session_id, str) or not hook_session_id.strip():
        return False, "rejected: missing top-level session_id"

    # Ignore any forged session_meta in stdin; derive cwd & start time strictly from rollout JSONL
    rollout_meta, meta_err = _read_rollout_session_meta(payload.get("transcript_path"), policy)
    if rollout_meta is None:
        return False, meta_err or "rejected: invalid rollout session_meta"

    rollout_sid = rollout_meta.get("id") or rollout_meta.get("session_id")
    if rollout_sid != hook_session_id:
        return False, "rejected: rollout session_id mismatch"

    cwd_raw = rollout_meta.get("cwd")
    if not isinstance(cwd_raw, str) or not cwd_raw.strip():
        return False, "rejected: missing cwd in rollout session_meta"
    if ".." in Path(cwd_raw).parts:
        return False, "rejected: path traversal in rollout cwd"

    try:
        cwd = Path(cwd_raw).resolve(strict=True)
    except OSError:
        return False, "rejected: rollout cwd does not exist"
    if not cwd.is_dir():
        return False, "rejected: rollout cwd is not a directory"

    if not any(cwd.is_relative_to(root.resolve()) for root in policy.allowed_roots):
        return False, "rejected: cwd outside allowed project roots"

    watermark_dt = parse_tz_aware_iso(policy.watermark_iso)
    started_dt = parse_tz_aware_iso(str(rollout_meta.get("timestamp") or rollout_meta.get("started_at") or ""))
    if watermark_dt is None or started_dt is None:
        return False, "rejected: missing or naive timestamp"
    if started_dt < watermark_dt:
        return False, "rejected: session started before watermark"

    common_dir, origin_norm = _resolve_git_common_dir_and_origin(cwd)
    if common_dir is None or origin_norm is None:
        return False, "rejected: not a valid git checkout with origin"

    allowed_commons = {p.resolve() for p in policy.allowed_common_dirs}
    if common_dir not in allowed_commons:
        return False, "rejected: git common-dir not in allowed_common_dirs"

    allowed_norms = {normalize_git_origin(o) for o in policy.allowed_origins}
    if origin_norm not in allowed_norms:
        return False, "rejected: git origin not in allowed_origins"

    return True, "accepted"


def _bump_health(health_path: Path | None, key: str, last_err: str | None = None) -> None:
    if health_path is None:
        return
    try:
        import os
        import tempfile
        health_path.parent.mkdir(parents=True, exist_ok=True)
        data = {"accepted": 0, "rejected": 0, "cli_ok": 0, "cli_err": 0, "last_error": None}
        if health_path.exists():
            try:
                loaded = json.loads(health_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    data.update(loaded)
            except Exception:
                data["corrupt_reset"] = int(data.get("corrupt_reset", 0)) + 1
        data[key] = int(data.get(key, 0)) + 1
        if last_err is not None:
            data["last_error"] = last_err[:200]
        fd, tmp_name = tempfile.mkstemp(prefix=".health.", dir=str(health_path.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(data, indent=2) + "\n")
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, health_path)
        except Exception:
            tmp_path.unlink(missing_ok=True)
    except Exception:
        pass


def invoke_nasiko_report(raw_bytes: bytes, nasiko_bin: Path, timeout_secs: float = 6.0) -> tuple[bool, str | None]:
    """Invoke verified absolute Nasiko CLI with original stdin unchanged."""
    try:
        proc = subprocess.run(
            [str(nasiko_bin), "agents", "report", "--agent", "codex"],
            input=raw_bytes,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=timeout_secs,
        )
        if proc.returncode == 0:
            return True, None
        return False, f"nasiko exit={proc.returncode}"
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"nasiko exec error: {type(exc).__name__}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Project-scoped Codex hook guard")
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()

    try:
        cfg = json.loads(args.config.read_text(encoding="utf-8"))
        max_bytes = int(cfg.get("max_payload_bytes", 262_144))
        raw = sys.stdin.buffer.read(max_bytes + 1)
        policy = GuardPolicy(
            allowed_roots=tuple(Path(p) for p in cfg["allowed_roots"]),
            allowed_common_dirs=tuple(Path(p) for p in cfg["allowed_common_dirs"]),
            allowed_origins=tuple(cfg["allowed_origins"]),
            allowed_transcript_roots=tuple(Path(p) for p in cfg["allowed_transcript_roots"]),
            watermark_iso=cfg["watermark_iso"],
            nasiko_bin=Path(cfg["nasiko_bin"]),
            health_path=Path(cfg["health_path"]) if cfg.get("health_path") else None,
            max_payload_bytes=max_bytes,
        )
        ok, reason = evaluate_hook_event(raw, policy)
        if ok:
            _bump_health(policy.health_path, "accepted")
            cli_ok, cli_err = invoke_nasiko_report(raw, policy.nasiko_bin)
            _bump_health(policy.health_path, "cli_ok" if cli_ok else "cli_err", cli_err)
        else:
            _bump_health(policy.health_path, "rejected", reason)
    except Exception as exc:
        # Fail open for the Codex harness
        _ = exc
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
