#!/usr/bin/env python3
"""Capture pinned native metadata locally or over existing SSH.

No remote writes, board mutations, authentication changes, or transcript exports.
Attempts are immutable; ``current`` alone is replaced. No attempts are deleted.
"""
import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shlex
import signal
import stat
import subprocess
import sys
import time
import uuid


SCOPE_SCHEMA = "srif.blade-capture-scope.v1"
CAPTURE_SCHEMA = "srif.blade-native-capture.v1"
RESULT_SCHEMA = "srif.blade-native-result.v1"
PROOF_SCOPE_SCHEMA = "srif.blade-proof-runtime-scope.v1"
PROOF_CAPTURE_SCHEMA = "srif.blade-proof-runtime-capture.v1"
PROOF_RESULT_SCHEMA = "srif.blade-proof-runtime-result.v1"
MAX_BYTES = 4 * 1024 * 1024
MAX_STDERR = 4096
TIMEOUT = 45
LIMITS = {"max_entries": 4096, "max_records": 256,
          "max_file_bytes": 1024 * 1024, "max_total_bytes": 32 * 1024 * 1024,
          "max_jsonl_events": 4096}
COVERAGE = ("entries_observed", "reservations_observed", "reservations_qualified",
            "admission_directories_observed", "admissions_processed", "sessions_emitted",
            "failed_admissions", "rejected_reservations", "unreadable_entries",
            "files_read", "bytes_read", "incomplete_sessions")
PROOF_LIMITS = {"max_entries": 4096, "max_records": 128,
                "max_file_bytes": 2 * 1024 * 1024, "max_total_bytes": 64 * 1024 * 1024}
PROOF_COVERAGE = ("entries_observed", "queue_directories_observed", "records_processed",
                  "records_emitted", "failed_records", "incomplete_records", "files_read", "bytes_read")


class BridgeError(ValueError):
    pass


def need(ok, code):
    if not ok:
        raise BridgeError(code)


def now():
    return datetime.now(timezone.utc)


def encoded(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True,
                       separators=(",", ":"), allow_nan=False) + "\n").encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def object_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result, "duplicate_json_key")
            result[key] = value
        return result
    def invalid(_):
        raise BridgeError("nonfinite_json")
    try:
        result = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)
    except (ValueError, UnicodeError, RecursionError):
        raise BridgeError("invalid_json") from None
    need(isinstance(result, dict), "invalid_json_object")
    return result


def stamp(value):
    need(isinstance(value, str) and len(value) <= 80, "invalid_timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise BridgeError("invalid_timestamp") from None
    need(parsed.tzinfo is not None, "invalid_timestamp")
    return parsed


def absolute(value):
    need(isinstance(value, (str, Path)), "invalid_absolute_path")
    path = Path(value)
    need(path.is_absolute() and ".." not in path.parts and path.name
         and len(str(path)) <= 4096 and not any(ord(c) < 32 or ord(c) == 127 for c in str(path)),
         "invalid_absolute_path")
    return path


def open_dir(path):
    """Walk every ancestor without following symlinks."""
    path = absolute(path)
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def private_dir(fd):
    meta = os.fstat(fd)
    need(stat.S_ISDIR(meta.st_mode) and meta.st_uid == os.getuid()
         and not meta.st_mode & 0o077, "unsafe_output_directory")


def read_at(parent_fd, name, limit, private=True):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
             and not before.st_mode & (0o077 if private else 0o022)
             and before.st_size <= limit, "unsafe_input_file")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        need(len(raw) <= limit and len(raw) == before.st_size
             and (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
             == (after.st_size, after.st_mtime_ns, after.st_ctime_ns), "input_changed_or_oversize")
    return raw


def read_path(path, limit, private=True):
    path = absolute(path)
    fd = open_dir(path.parent)
    try:
        return read_at(fd, path.name, limit, private)
    finally:
        os.close(fd)


def hostname(value):
    return (isinstance(value, str) and 0 < len(value) <= 253
            and all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", p)
                    for p in value.split(".")))


def load_scope(path):
    scope = object_json(read_path(path, 16384))
    need(scope.get("schema") in (SCOPE_SCHEMA, PROOF_SCOPE_SCHEMA), "invalid_scope_schema")
    proof = scope["schema"] == PROOF_SCOPE_SCHEMA
    transport = scope.get("transport", "ssh")
    need(transport in ("ssh", "local"), "invalid_transport")
    keys = {"schema", "expected_host", "state_root", "repository", "exporter_path", "exporter_sha256"}
    if "transport" in scope:
        keys.add("transport")
    if transport == "ssh":
        keys.update(("ssh_host", "ssh_user", "known_hosts"))
    else:
        for key in ("reference_root", "repository_reference_path"):
            if key in scope:
                need(key != "repository_reference_path" or proof, "invalid_scope_schema")
                absolute(scope[key])
                keys.add(key)
    keys.update(("repository_path", "task_prefix") if proof else ("project_number", "target_branch"))
    need(set(scope) == keys, "invalid_scope_schema")
    need(hostname(scope["expected_host"]), "invalid_expected_host")
    if transport == "ssh":
        need(hostname(scope["ssh_host"]), "invalid_ssh_host")
        need(isinstance(scope["ssh_user"], str)
             and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", scope["ssh_user"]), "invalid_ssh_user")
    need(isinstance(scope["repository"], str)
         and re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}",
                          scope["repository"]), "invalid_repository")
    if proof:
        absolute(scope["repository_path"])
        need(isinstance(scope["task_prefix"], str)
             and re.fullmatch(r"[A-Z][A-Z0-9]{0,15}", scope["task_prefix"]), "invalid_task_prefix")
    else:
        need(type(scope["project_number"]) is int and scope["project_number"] == 2, "invalid_project")
        branch = scope["target_branch"]
        need(isinstance(branch, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,199}", branch)
             and ".." not in branch and "//" not in branch and not branch.endswith("/"), "invalid_branch")
    for key in ("state_root", "exporter_path"):
        absolute(scope[key])
    need(isinstance(scope["exporter_sha256"], str)
         and re.fullmatch(r"[0-9a-f]{64}", scope["exporter_sha256"]), "invalid_exporter_pin")
    known_hosts_hash = None
    if transport == "ssh":
        known_hosts = read_path(scope["known_hosts"], MAX_BYTES)
        need(known_hosts.strip(), "empty_known_hosts")
        known_hosts_hash = digest(known_hosts)
    exporter = read_path(scope["exporter_path"], MAX_BYTES, private=False)
    need(exporter and digest(exporter) == scope["exporter_sha256"], "exporter_pin_mismatch")
    return scope, exporter, known_hosts_hash


def exporter_arguments(scope):
    proof = scope["schema"] == PROOF_SCOPE_SCHEMA
    args = ["--state-root", scope["state_root"], "--repository", scope["repository"]]
    args.extend(["--repository-path", scope["repository_path"], "--task-prefix", scope["task_prefix"]]
                if proof else ["--project", str(scope["project_number"]), "--target-branch", scope["target_branch"]])
    for key in ("reference_root", "repository_reference_path"):
        if key in scope:
            args.extend(["--" + key.replace("_", "-"), scope[key]])
    for key, value in (PROOF_LIMITS if proof else LIMITS).items():
        args.extend(["--" + key.replace("_", "-"), str(value)])
    return args


def ssh_command(scope):
    remote = ["python3", "-"] + exporter_arguments(scope)
    return ["ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", "UserKnownHostsFile=" + scope["known_hosts"],
            "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "ConnectTimeout=8",
            "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no",
            "-o", "PermitLocalCommand=no", "-o", "ControlPath=none",
            scope["ssh_user"] + "@" + scope["ssh_host"], shlex.join(remote)]


def capture_command(scope):
    if scope.get("transport", "ssh") == "local":
        return [sys.executable, "-I", "-"] + exporter_arguments(scope)
    return ssh_command(scope)


def run_bounded(command, stdin, seconds=TIMEOUT):
    """Bound all pipes concurrently; discard stderr content, including on failure."""
    need(isinstance(stdin, bytes) and 0 < len(stdin) <= MAX_BYTES, "stdin_size_limit")
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, start_new_session=True)
    selector = selectors.DefaultSelector()
    output, error_bytes, offset = bytearray(), 0, 0
    deadline = time.monotonic() + seconds
    try:
        for stream, event, name in ((process.stdin, selectors.EVENT_WRITE, "in"),
                                    (process.stdout, selectors.EVENT_READ, "out"),
                                    (process.stderr, selectors.EVENT_READ, "err")):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, event, name)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            need(remaining > 0, "ssh_timeout")
            for key, _ in selector.select(min(remaining, 0.2)):
                stream = key.fileobj
                if key.data == "in":
                    try:
                        offset += os.write(stream.fileno(), stdin[offset:offset + 65536])
                    except BrokenPipeError:
                        offset = len(stdin)
                    if offset == len(stdin):
                        selector.unregister(stream)
                        stream.close()
                    continue
                limit = MAX_BYTES - len(output) if key.data == "out" else MAX_STDERR - error_bytes
                chunk = os.read(stream.fileno(), min(65536, limit + 1))
                if not chunk:
                    selector.unregister(stream)
                    stream.close()
                elif key.data == "out":
                    need(len(output) + len(chunk) <= MAX_BYTES, "stdout_size_limit")
                    output.extend(chunk)
                else:
                    error_bytes += len(chunk)
                    need(error_bytes <= MAX_STDERR, "stderr_size_limit")
        remaining = deadline - time.monotonic()
        need(remaining > 0, "ssh_timeout")
        try:
            code = process.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            raise BridgeError("ssh_timeout") from None
        return bytes(output), code, error_bytes
    finally:
        selector.close()
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        process.wait()
        for stream in (process.stdin, process.stdout, process.stderr):
            stream.close()


def validate_capture(raw, scope, code):
    need(isinstance(raw, bytes) and 0 < len(raw) <= MAX_BYTES, "capture_size_limit")
    capture = object_json(raw)
    proof = scope["schema"] == PROOF_SCOPE_SCHEMA
    limits = PROOF_LIMITS if proof else LIMITS
    expected = ({"repository": scope["repository"], "task_domain": "linear-proof",
                 "producer": "srif-proof-factory", "task_prefix": scope["task_prefix"]} if proof else
                {"repository": scope["repository"], "project_number": scope["project_number"],
                 "target_branch": scope["target_branch"], "dispatcher": "Super Board"})
    need(capture.get("schema") == (PROOF_CAPTURE_SCHEMA if proof else CAPTURE_SCHEMA)
         and capture.get("host") == scope["expected_host"]
         and capture.get("scope") == expected, "capture_host_or_scope_mismatch")
    need(capture.get("metadata_only") is True and capture.get("raw_content_exported") is False
         and capture.get("fixture") is not True, "capture_privacy_or_fixture_mismatch")
    need(capture.get("limits") == limits
         and all(type(capture["limits"][key]) is int for key in limits), "capture_limits_mismatch")
    health = capture.get("health")
    need(health in ("ok", "partial", "unavailable")
         and code == (2 if health == "unavailable" else 0), "capture_health_or_exit_mismatch")
    need(type(capture.get("enumeration_complete")) is bool and type(capture.get("truncated")) is bool,
         "invalid_capture_coverage")
    need(stamp(capture["capture_started_at"]) <= stamp(capture["capture_finished_at"]), "invalid_capture_interval")
    coverage = capture["coverage"]
    need(isinstance(coverage, dict)
         and all(type(coverage.get(k)) is int and coverage[k] >= 0 for k in (PROOF_COVERAGE if proof else COVERAGE))
         and coverage["entries_observed"] <= limits["max_entries"] + 1
         and coverage["bytes_read"] <= limits["max_total_bytes"], "invalid_capture_coverage")
    if proof:
        records = capture["records"]
        need(isinstance(records, list) and len(records) <= limits["max_records"], "capture_record_limit")
        need(coverage["records_emitted"] == len(records), "invalid_capture_coverage")
        failure_counts = ("failed_records", "incomplete_records")
    else:
        sessions, reservations = capture["sessions"], capture["reservations"]
        need(isinstance(sessions, list) and isinstance(reservations, list)
             and len(sessions) + len(reservations) <= limits["max_records"], "capture_record_limit")
        need(coverage["sessions_emitted"] == len(sessions)
             and coverage["reservations_qualified"] == len(reservations), "invalid_capture_coverage")
        failure_counts = ("failed_admissions", "rejected_reservations", "unreadable_entries", "incomplete_sessions")
    need(isinstance(capture["errors"], list) and len(capture["errors"]) <= 256
         and type(capture["errors_omitted"]) is int and capture["errors_omitted"] >= 0, "invalid_capture_errors")
    if health == "ok":
        need(capture["enumeration_complete"] is True and capture["truncated"] is False
             and not capture["errors"] and not capture["errors_omitted"]
             and all(coverage[k] == 0 for k in failure_counts), "false_complete_capture")
    return capture, {"ok": "complete", "partial": "partial", "unavailable": "unavailable"}[health]


def write_new(directory_fd, name, raw):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory_fd)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def prior_result(root_fd):
    try:
        meta = os.stat("current", dir_fd=root_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    need(stat.S_ISLNK(meta.st_mode), "current_not_symlink")
    target = os.readlink("current", dir_fd=root_fd)
    need(re.fullmatch(r"capture-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{32}", target), "current_outside_root")
    fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
    try:
        private_dir(fd)
        try:
            return object_json(read_at(fd, "result.json", 16384))
        except (OSError, ValueError):
            return None
    finally:
        os.close(fd)


def publish(root_fd, attempt_name):
    temporary = ".current-" + uuid.uuid4().hex
    try:
        os.symlink(attempt_name, temporary, dir_fd=root_fd)
        os.replace(temporary, "current", src_dir_fd=root_fd, dst_dir_fd=root_fd)
        os.fsync(root_fd)
    finally:
        try:
            os.unlink(temporary, dir_fd=root_fd)
        except FileNotFoundError:
            pass


def refresh(scope_file, output_root, min_interval=300, runner=None):
    scope, exporter, known_hosts_hash = load_scope(scope_file)
    scope_hash = digest(encoded(scope))
    result_schema = PROOF_RESULT_SCHEMA if scope["schema"] == PROOF_SCOPE_SCHEMA else RESULT_SCHEMA
    need(type(min_interval) is int and 0 <= min_interval <= 86400, "invalid_refresh_interval")
    root = absolute(output_root)
    parent_fd = open_dir(root.parent)
    try:
        try:
            os.mkdir(root.name, 0o700, dir_fd=parent_fd)
        except FileExistsError:
            pass
        root_fd = os.open(root.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)
    try:
        private_dir(root_fd)
        lock_fd = os.open("refresh.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                          0o600, dir_fd=root_fd)
        with os.fdopen(lock_fd, "rb+") as lock:
            meta = os.fstat(lock.fileno())
            need(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid()
                 and not meta.st_mode & 0o077, "unsafe_lock_file")
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return {"outcome": "skipped_lock_busy", "publication_performed": False}
            prior = prior_result(root_fd)
            if prior:
                need(prior.get("schema") == result_schema, "output_root_variant_conflict")
            if prior and prior.get("scope_sha256") == scope_hash:
                try:
                    elapsed = (now() - stamp(prior["finished_at"])).total_seconds()
                    if 0 <= elapsed < min_interval:
                        return {"outcome": "skipped_min_interval", "publication_performed": False}
                except (ValueError, TypeError, KeyError):
                    pass
            started = now()
            attempt = "capture-" + started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex
            os.mkdir(attempt, 0o700, dir_fd=root_fd)
            attempt_fd = os.open(attempt, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
            try:
                raw, capture, code, stderr_bytes, error = None, None, None, None, None
                try:
                    raw, code, stderr_bytes = (runner or run_bounded)(capture_command(scope), exporter)
                    capture, outcome = validate_capture(raw, scope, code)
                except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
                    failure = "local_or_capture_failed" if scope.get("transport") == "local" else "ssh_or_capture_failed"
                    error = str(exc) if isinstance(exc, BridgeError) else failure
                    if scope.get("transport") == "local" and error == "ssh_timeout":
                        error = "local_exporter_timeout"
                    raw, outcome = None, "unavailable"
                if raw is not None:
                    write_new(attempt_fd, "capture.json", raw)
                receipt = {"schema": result_schema, "outcome": outcome,
                           "replacement_allowed": outcome == "complete",
                           "merge_allowed": outcome in ("complete", "partial"),
                           "artifact": "capture.json" if raw is not None else None,
                           "artifact_bytes": len(raw) if raw is not None else None,
                           "artifact_sha256": digest(raw) if raw is not None else None,
                           "started_at": started.isoformat(), "finished_at": now().isoformat(),
                           "scope_sha256": scope_hash, "expected_host": scope["expected_host"],
                           "exporter_sha256": scope["exporter_sha256"], "known_hosts_sha256": known_hosts_hash,
                           "transport": scope.get("transport", "ssh") + "-stdin-readonly-exporter", "returncode": code,
                           "stderr_bytes": stderr_bytes, "error_code": error,
                           "source_health": capture["health"] if capture is not None else None}
                write_new(attempt_fd, "result.json", encoded(receipt))
                os.fsync(attempt_fd)
            finally:
                os.close(attempt_fd)
            publish(root_fd, attempt)
            return {"outcome": outcome, "publication_performed": True,
                    "replacement_allowed": receipt["replacement_allowed"], "merge_allowed": receipt["merge_allowed"],
                    "attempt": attempt, "error_code": error}
    finally:
        os.close(root_fd)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope-file", required=True, type=Path)
    parser.add_argument("--output-root", required=True, type=Path)
    parser.add_argument("--min-interval", type=int, default=300)
    args = parser.parse_args(argv)
    try:
        result = refresh(args.scope_file, args.output_root, args.min_interval)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        print('{"outcome":"configuration_or_publication_failed","publication_confirmed":false}')
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
