#!/usr/bin/env python3
"""Read-only refresh beside capture_project.py; current includes failed attempts.
The collector retains last-good tasks. No captures are deleted.
"""
import argparse
from contextlib import redirect_stdout
from datetime import datetime, timezone
import fcntl
import io
import json
import os
from pathlib import Path
import stat
import uuid

import capture_project as producer


class RefreshError(ValueError):
    pass


def need(ok, code):
    if not ok:
        raise RefreshError(code)


def now():
    return datetime.now(timezone.utc)


def stamp(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    need(parsed.tzinfo is not None, "invalid_attempt_timestamp")
    return parsed


def read_bytes(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        need(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid()
             and not meta.st_mode & 0o077 and meta.st_size <= limit, "unsafe_input_file")
        raw = stream.read(limit + 1)
        need(len(raw) <= limit, "input_size_limit")
        return raw


def private_dir(path, create=False):
    need(path.is_absolute(), "absolute_output_root_required")
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    meta = path.lstat()
    need(stat.S_ISDIR(meta.st_mode) and meta.st_uid == os.getuid()
         and not meta.st_mode & 0o077, "unsafe_output_directory")


def load_scope(path):
    data = json.loads(read_bytes(path, 16384))
    need(data["schema"] == "srif.project-refresh-scope.v1", "invalid_scope_schema")
    scope = producer.Scope(data["owner"], data["owner_id"], data["repository"],
                           data["repository_id"], data["project_number"], data["dispatcher"])
    scope.validate()
    producer.text(data["expected_project_id"], "missing_project_pin", 200)
    need(isinstance(data["gh"], str) and Path(data["gh"]).is_absolute(), "invalid_gh_path")
    limits = producer.Limits(pages=data.get("max_pages", 20), items=data.get("max_items", 2000),
                             total_seconds=data.get("max_seconds", 45.0))
    need(type(limits.pages) is int and type(limits.items) is int, "invalid_limits")
    limits.validate()
    return data, scope, limits


def current_attempt(root):
    current = root / "current"
    try:
        meta = current.lstat()
    except FileNotFoundError:
        return None
    need(stat.S_ISLNK(meta.st_mode), "current_not_symlink")
    target = os.readlink(current)
    need(target not in ("", ".", "..") and Path(target).name == target
         and not Path(target).is_absolute(), "current_outside_root")
    attempt = root / target
    private_dir(attempt)
    return attempt


def complete_capture(attempt, result, scope, project_id):
    need(result.get("schema") == producer.SCHEMA and result.get("outcome") == "complete"
         and result.get("replacement_allowed") is True
         and result.get("artifact") == "capture.json", "capture_receipt_invalid")
    raw = read_bytes(attempt / "capture.json", 16 * 1024 * 1024)
    need(result.get("artifact_sha256") == producer.digest(raw), "capture_receipt_invalid")
    cap = json.loads(raw)
    source, rows = cap["source"], cap["items"]
    need(cap["schema"] == producer.SCHEMA and cap["kind"] == "complete-project-items"
         and cap["replacement_allowed"] is True and cap["pagination_complete"] is True
         and cap["atomic_source_snapshot"] is False, "incomplete_capture")
    need(source["repository"] == scope.full_name
         and source["repository_database_id"] == scope.repository_id
         and source["owner"] == {"login": scope.owner, "database_id": scope.owner_id}
         and source["project_id"] == project_id == cap["expected_project_id"]
         and source["project_number"] == scope.project_number
         and cap["authority"] == {"dispatcher": scope.dispatcher,
             "basis": "configured_project_scope", "task_state_writes": False}, "scope_mismatch")
    need(isinstance(rows, list) and len(rows) <= 10000
         and type(cap["reported_total_count"]) is int
         and type(cap["captured_item_count"]) is int
         and cap["reported_total_count"] == cap["captured_item_count"] == len(rows), "incomplete_capture")
    revision = producer.digest(producer.encoded({"source": source,
        "items": sorted(rows, key=lambda row: row["item_id"])}))
    need(cap["source_revision_kind"] == "derived-capture-sha256"
         and cap["source_revision"] == revision, "capture_revision_invalid")
    stamp(result["finished_at"])


def failed_result(attempt, code):
    path = attempt / "result.json"
    if path.exists() or path.is_symlink():
        need(not (attempt / "producer-result.json").exists(), "producer_result_collision")
        path.rename(attempt / "producer-result.json")
    result = {"schema": producer.SCHEMA, "outcome": "unavailable",
              "replacement_allowed": False, "error_code": code, "finished_at": now().isoformat()}
    producer.write_new(attempt, "result.json", producer.encoded(result))
    return result


def publish(root, attempt):
    temporary = root / (".current-" + uuid.uuid4().hex)
    try:
        os.symlink(attempt.name, temporary)
        os.replace(temporary, root / "current")
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        temporary.unlink(missing_ok=True)


def refresh(scope_file, root, min_interval=300, capture_main=None):
    data, scope, limits = load_scope(scope_file)
    scope_hash = producer.digest(producer.encoded(data))
    need(type(min_interval) is int and 0 <= min_interval <= 86400, "invalid_refresh_interval")
    private_dir(root, create=True)
    lock_fd = os.open(root / "refresh.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lock_fd, "rb+") as lock:
        meta = os.fstat(lock.fileno())
        need(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid()
             and not meta.st_mode & 0o077, "unsafe_lock_file")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"outcome": "skipped_lock_busy", "replacement_performed": False}
        previous = current_attempt(root)
        if previous is not None:
            try:
                prior = json.loads(read_bytes(previous / "refresh.json", 8192))
                need(prior["schema"] == "srif.project-refresh.v1"
                     and prior["scope_sha256"] == scope_hash, "different_refresh_scope")
                elapsed = (now() - stamp(prior["finished_at"])).total_seconds()
                if 0 <= elapsed < min_interval:
                    return {"outcome": "skipped_min_interval", "replacement_performed": False}
            except (OSError, ValueError, TypeError, KeyError, AttributeError):
                pass
        attempt = root / ("capture-" + now().strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex)
        args = ["capture", "--owner", scope.owner, "--owner-id", str(scope.owner_id),
                "--repository", scope.repository, "--repository-id", str(scope.repository_id),
                "--project", str(scope.project_number), "--dispatcher", scope.dispatcher,
                "--expected-project-id", data["expected_project_id"], "--gh", data["gh"],
                "--max-pages", str(limits.pages), "--max-items", str(limits.items),
                "--max-seconds", str(limits.total_seconds), "--output-dir", str(attempt)]
        try:
            with redirect_stdout(io.StringIO()):
                code = (capture_main or producer.main)(args)
            private_dir(attempt)
            result = json.loads(read_bytes(attempt / "result.json", 65536))
            if code == 0:
                complete_capture(attempt, result, scope, data["expected_project_id"])
            else:
                need(result.get("schema") == producer.SCHEMA
                     and result.get("outcome") in ("partial", "unavailable", "truncated")
                     and result.get("replacement_allowed") is False, "capture_receipt_invalid")
                stamp(result["finished_at"])
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
            private_dir(attempt, create=True)
            result = failed_result(attempt, "refresh_capture_incomplete")
        receipt = {"schema": "srif.project-refresh.v1", "finished_at": now().isoformat(),
                   "scope_sha256": scope_hash,
                   "capture_outcome": result["outcome"],
                   "replacement_allowed": result["replacement_allowed"]}
        producer.write_new(attempt, "refresh.json", producer.encoded(receipt))
        attempt_fd = os.open(attempt, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(attempt_fd)
        finally:
            os.close(attempt_fd)
        publish(root, attempt)
        return {"outcome": result["outcome"], "replacement_performed": True,
                "replacement_allowed": result["replacement_allowed"]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope-file", required=True, type=Path)
    parser.add_argument("--output-root", required=True, type=Path)
    parser.add_argument("--min-interval", type=int, default=300)
    args = parser.parse_args(argv)
    try:
        result = refresh(args.scope_file, args.output_root, args.min_interval)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, producer.CaptureError):
        print('{"outcome":"refresh_configuration_or_publication_failed","publication_confirmed":false}')
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
