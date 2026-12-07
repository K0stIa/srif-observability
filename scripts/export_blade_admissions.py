#!/usr/bin/env python3
"""Read bounded native admission metadata; stdout never contains source bodies.

Stdlib only, suitable for `python3 -` over an existing authenticated SSH channel.
This observes files; it does not run agents, mutate the board, or write state.
"""
import argparse
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import sys
from urllib.parse import urlsplit


SCHEMA = "srif.blade-native-capture.v1"
USAGE_KEYS = ("input_tokens", "cached_input_tokens", "cache_write_input_tokens",
              "output_tokens", "reasoning_output_tokens")
COVERAGE_KEYS = ("entries_observed", "reservations_observed", "reservations_qualified",
                 "admission_directories_observed", "admissions_processed", "sessions_emitted",
                 "failed_admissions", "rejected_reservations", "unreadable_entries",
                 "files_read", "bytes_read", "incomplete_sessions")


class SourceError(ValueError):
    pass


def need(ok, code):
    if not ok:
        raise SourceError(code)


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def token(value, pattern, code, limit=256):
    need(isinstance(value, str) and 0 < len(value) <= limit
         and re.fullmatch(pattern, value) is not None, code)
    return value


def integer(value, code):
    need(type(value) is int and 0 < value <= 2 ** 63 - 1, code)
    return value


def run_id(value):
    return token(value, r"[0-9a-f]{32}", "invalid_run_id", 32)


def session_id(value):
    return token(value, r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", "invalid_session_id", 36)


def sha(value, length):
    return token(value, r"[0-9a-f]{" + str(length) + "}", "invalid_sha", length)


def safe_name(value):
    token(value, r"[A-Za-z0-9_.-]+", "unsafe_entry_name", 200)
    need(value not in (".", ".."), "unsafe_entry_name")
    return value


def open_root(path):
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


def object_json(raw):
    def unique(pairs):
        out = {}
        for key, value in pairs:
            need(key not in out, "duplicate_json_key")
            out[key] = value
        return out
    def invalid(_):
        raise SourceError("nonfinite_json")
    try:
        value = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)
    except (UnicodeError, ValueError, RecursionError):
        raise SourceError("invalid_json") from None
    need(isinstance(value, dict), "invalid_json_object")
    return value


@dataclass(frozen=True)
class Limits:
    max_entries: int = 4096
    max_records: int = 256
    max_file_bytes: int = 1024 * 1024
    max_total_bytes: int = 32 * 1024 * 1024
    max_jsonl_events: int = 4096

    def validate(self):
        for key, maximum in (("max_entries", 16384), ("max_records", 1024),
                             ("max_file_bytes", 8 * 1024 * 1024),
                             ("max_total_bytes", 256 * 1024 * 1024),
                             ("max_jsonl_events", 16384)):
            value = getattr(self, key)
            need(type(value) is int and 1 <= value <= maximum, "invalid_limits")


class Reader:
    def __init__(self, root, limits, reference_root=None):
        limits.validate()
        self.root = Path(root)
        need(self.root.is_absolute(), "absolute_root_required")
        self.root = Path(os.path.normpath(str(self.root)))
        self.reference_root = Path(reference_root) if reference_root is not None else None
        if self.reference_root is not None:
            need(self.reference_root.is_absolute() and self.reference_root.name
                 and ".." not in self.reference_root.parts, "invalid_reference_root")
        self.limits = limits
        self.coverage = dict.fromkeys(COVERAGE_KEYS, 0)
        self.errors = []
        self.error_count = 0
        self.truncated = False
        self.enumeration_complete = True
        self.records_used = 0

    def error(self, source, code):
        self.error_count += 1
        if len(self.errors) < 256:
            self.errors.append({"source": source, "code": code})
        if code in ("entry_limit", "record_limit", "file_size_limit", "total_byte_limit", "event_limit"):
            self.truncated = True

    def reserve_record(self):
        if self.records_used >= self.limits.max_records:
            self.enumeration_complete = False
            if not self.truncated:
                self.error("capture", "record_limit")
            self.truncated = True
            return False
        self.records_used += 1
        return True

    def entries(self, directory_fd, label):
        output = []
        if self.coverage["entries_observed"] >= self.limits.max_entries:
            self.enumeration_complete = False
            self.error(label, "entry_limit")
            return output
        try:
            with os.scandir(directory_fd) as scan:
                for entry in scan:
                    self.coverage["entries_observed"] += 1
                    if self.coverage["entries_observed"] > self.limits.max_entries:
                        self.enumeration_complete = False
                        self.error(label, "entry_limit")
                        break
                    try:
                        name = safe_name(entry.name)
                        output.append((name, entry.stat(follow_symlinks=False).st_mode))
                    except (OSError, SourceError):
                        self.coverage["unreadable_entries"] += 1
                        self.error(label, "unreadable_entry")
        except OSError:
            self.enumeration_complete = False
            self.error(label, "directory_unavailable")
        return sorted(output)

    def read(self, directory_fd, name, label):
        safe_name(name)
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
            with os.fdopen(fd, "rb") as stream:
                before = os.fstat(stream.fileno())
                need(stat.S_ISREG(before.st_mode), "not_regular_file")
                need(before.st_size <= self.limits.max_file_bytes, "file_size_limit")
                remaining = self.limits.max_total_bytes - self.coverage["bytes_read"]
                need(before.st_size <= remaining, "total_byte_limit")
                raw = stream.read(min(self.limits.max_file_bytes, remaining))
                self.coverage["bytes_read"] += len(raw)
                need(len(raw) <= self.limits.max_file_bytes, "file_size_limit")
                need(len(raw) <= remaining, "total_byte_limit")
                after = os.fstat(stream.fileno())
                need((before.st_size, before.st_mtime_ns) == (after.st_size, after.st_mtime_ns)
                     and len(raw) == after.st_size, "source_changed_during_read")
        except OSError:
            raise SourceError("file_unavailable_or_unsafe") from None
        self.coverage["files_read"] += 1
        return raw, {"name": label, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def scoped_fields(data, scope):
    need(data.get("repo") == scope["repository"]
         and type(data.get("project")) is int and data["project"] == scope["project_number"]
         and data.get("branch") == scope["target_branch"], "foreign_scope")
    return {"repository": scope["repository"], "project_number": scope["project_number"],
            "target_branch": scope["target_branch"], "issue_number": integer(data.get("issue"), "invalid_issue"),
            "run_id": run_id(data.get("run_id")), "base_sha": sha(data.get("base"), 40)}


def relative_admission_directory(value, root, reference_root=None):
    need(isinstance(value, str) and len(value) <= 4096 and "\x00" not in value, "invalid_run_directory")
    path = Path(value)
    need(".." not in path.parts, "run_directory_escape")
    if path.is_absolute():
        for candidate in (root, reference_root):
            if candidate is None:
                continue
            try:
                path = path.relative_to(candidate)
                break
            except ValueError:
                pass
        else:
            raise SourceError("run_directory_escape") from None
    need(len(path.parts) == 2 and path.parts[0] == "admissions", "run_directory_escape")
    return "admissions/" + safe_name(path.parts[1])


def reservation(data, artifact, reader, scope):
    row = scoped_fields(data, scope)
    row["admission_directory"] = relative_admission_directory(
        data.get("run_directory"), reader.root, reader.reference_root)
    row["comment_id"] = integer(data.get("comment_id"), "invalid_comment_id")
    for key in ("original_sha256", "effective_sha256"):
        row[key] = sha(data[key], 64) if data.get(key) is not None else None
    row["artifact"] = artifact
    return row


def admission_metadata(data, scope, issue):
    sid = session_id(data.get("session"))
    comment = integer(data.get("comment_id"), "invalid_comment_id")
    decision = token(data.get("decision"), r"[A-Z][A-Z0-9_-]*", "invalid_decision", 64)
    model = token(data.get("model"), r"[A-Za-z0-9][A-Za-z0-9._:/+-]*", "invalid_model", 128)
    author = integer(data.get("author_id"), "invalid_author_id")
    url = data.get("url")
    need(isinstance(url, str) and len(url) <= 2048, "invalid_comment_url")
    parsed = urlsplit(url)
    need(parsed.scheme == "https" and not parsed.username and not parsed.password
         and parsed.port in (None, 443) and not parsed.query, "invalid_comment_url")
    expected_html = "/" + scope["repository"] + "/issues/" + str(issue)
    expected_api = "/repos/" + scope["repository"] + "/issues/comments/" + str(comment)
    need((parsed.hostname == "github.com" and parsed.path == expected_html
          and parsed.fragment == "issuecomment-" + str(comment))
         or (parsed.hostname == "api.github.com" and parsed.path == expected_api and not parsed.fragment),
         "comment_scope_mismatch")
    return {"session": sid, "comment_id": comment, "decision": decision,
            "model": model, "url": url, "author_id": author}


def journal_metadata(raw, limits, admission_session):
    threads, starts, completed, failed, usages = [], [], [], [], []
    event_count = 0
    for line in raw.splitlines():
        if not line.strip():
            continue
        event_count += 1
        need(event_count <= limits.max_jsonl_events, "event_limit")
        event = object_json(line)
        kind = event.get("type")
        if kind == "thread.started":
            threads.append((session_id(event.get("thread_id")), event_count))
        elif kind == "turn.started":
            starts.append(event_count)
        elif kind == "turn.completed":
            completed.append(event_count)
            usages.append(event.get("usage"))
        elif kind == "turn.failed":
            failed.append(event_count)
        # item.completed and all source text/arguments are deliberately ignored.
    need(len(threads) == 1 and threads[0][0] == admission_session, "thread_admission_mismatch")
    complete = (len(starts) == len(completed) == 1
                and threads[0][1] < starts[0] < completed[0] and not failed)
    usage = dict.fromkeys(USAGE_KEYS, None)
    if len(usages) == 1 and isinstance(usages[0], dict):
        for key in USAGE_KEYS:
            value = usages[0].get(key)
            if value is not None:
                need(type(value) is int and 0 <= value <= 2 ** 63 - 1, "invalid_usage_counter")
                usage[key] = value
    for subset, total in (("cached_input_tokens", "input_tokens"),
                          ("reasoning_output_tokens", "output_tokens")):
        need(usage[subset] is None or usage[total] is None or usage[subset] <= usage[total],
             "usage_subset_mismatch")
    usage["total_tokens"] = (usage["input_tokens"] + usage["output_tokens"]
                             if usage["input_tokens"] is not None and usage["output_tokens"] is not None else None)
    return {"native_thread_id": threads[0][0], "execution": "completed" if complete else "unknown",
            "native_usage": usage,
            "usage_basis": "single_native_turn_completed" if len(usages) == 1 else None,
            "turn_summary": {"thread_started": len(threads), "turn_started": len(starts),
                             "turn_completed": len(completed), "turn_failed": len(failed)}}


def read_admission(reader, admissions_fd, name, scope, reservations):
    label = "admissions/" + name
    try:
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=admissions_fd)
    except OSError:
        raise SourceError("admission_directory_unsafe") from None
    try:
        artifacts = []
        raw_id, art = reader.read(fd, "run-id", "run-id")
        artifacts.append(art)
        try:
            recorded_id = run_id(raw_id.decode("ascii").strip())
        except UnicodeError:
            raise SourceError("invalid_run_id") from None
        raw_packet, art = reader.read(fd, "packet.json", "packet.json")
        artifacts.append(art)
        packet = scoped_fields(object_json(raw_packet), scope)
        need(packet["run_id"] == recorded_id, "packet_run_id_mismatch")
        raw_admission, art = reader.read(fd, "admission.json", "admission.json")
        artifacts.append(art)
        admission = admission_metadata(object_json(raw_admission), scope, packet["issue_number"])
        raw_journal, art = reader.read(fd, "reviewer-turn.jsonl", "reviewer-turn.jsonl")
        artifacts.append(art)
        journal = journal_metadata(raw_journal, reader.limits, admission["session"])
        matched = [row for row in reservations if row["admission_directory"] == label]
        for row in matched:
            need(all(row[key] == packet[key] for key in packet), "reservation_binding_mismatch")
        missing = {}
        if not matched:
            missing["reservation"] = "no matching reservation currently observed"
        if journal["execution"] == "unknown":
            missing["execution"] = "no unambiguous matching completed admission turn"
        return dict(packet, **journal, session_id=admission["session"], role="admission_reviewer",
            admission_directory=label, admission=admission, artifacts=artifacts, missing_reasons=missing,
            binding={"qualified": True, "packet_run_id": packet["run_id"], "run_id_file": recorded_id,
                "reviewer_thread_id": journal["native_thread_id"], "admission_session_id": admission["session"],
                "reservation_match": "matched" if matched else "absent",
                "reservation_run_ids": [row["run_id"] for row in matched],
                "reservation_artifact_sha256s": [row["artifact"]["sha256"] for row in matched]},
            timestamps={"basis": None, "session_started_at": None, "session_ended_at": None,
                "heartbeat_at": None, "execution_at": None,
                "missing_reasons": {"native_clocks": "reviewer journal supplies no native timestamps; file mtime is not execution time"}})
    finally:
        os.close(fd)


def export_capture(root, repository, project, target_branch, limits=None, *, reference_root=None):
    started = utc_now()
    token(repository, r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", "invalid_repository")
    integer(project, "invalid_project")
    token(target_branch, r"[A-Za-z0-9_./-]+", "invalid_branch", 256)
    scope = {"repository": repository, "project_number": project,
             "target_branch": target_branch, "dispatcher": "Super Board"}
    reader = Reader(root, limits or Limits(), reference_root)
    sessions, reservations = [], []
    unavailable = False
    root_fd = admissions_fd = None
    try:
        root_fd = open_root(reader.root)
        entries = reader.entries(root_fd, "state_root")
        for name, mode in entries:
            if not name.endswith(".reserved"):
                continue
            reader.coverage["reservations_observed"] += 1
            if not reader.reserve_record():
                continue
            try:
                need(stat.S_ISREG(mode), "reservation_file_unsafe")
                raw, artifact = reader.read(root_fd, name, name)
                reservations.append(reservation(object_json(raw), artifact, reader, scope))
                reader.coverage["reservations_qualified"] += 1
            except (SourceError, KeyError, TypeError, ValueError):
                reader.coverage["rejected_reservations"] += 1
                reader.error(name, sys.exc_info()[1].args[0] if isinstance(sys.exc_info()[1], SourceError)
                             else "malformed_reservation")
        admissions_fd = os.open("admissions", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
        for name, mode in reader.entries(admissions_fd, "admissions"):
            if not stat.S_ISDIR(mode):
                if stat.S_ISLNK(mode):
                    reader.coverage["unreadable_entries"] += 1
                    reader.error("admissions/" + name, "admission_directory_unsafe")
                continue
            reader.coverage["admission_directories_observed"] += 1
            if not reader.reserve_record():
                continue
            reader.coverage["admissions_processed"] += 1
            try:
                sessions.append(read_admission(reader, admissions_fd, name, scope, reservations))
            except (SourceError, KeyError, TypeError, ValueError, RecursionError):
                reader.coverage["failed_admissions"] += 1
                reader.error("admissions/" + name, sys.exc_info()[1].args[0]
                             if isinstance(sys.exc_info()[1], SourceError) else "malformed_admission")
    except OSError:
        unavailable = True
        reader.enumeration_complete = False
        reader.error("native_admissions", "source_unavailable")
    finally:
        for fd in (admissions_fd, root_fd):
            if fd is not None:
                os.close(fd)
    duplicate_ids = {key for field in ("session_id", "run_id")
                     for key in [row[field] for row in sessions]
                     if sum(row[field] == key for row in sessions) > 1}
    unique = []
    for row in sessions:
        if row["session_id"] in duplicate_ids or row["run_id"] in duplicate_ids:
            reader.coverage["failed_admissions"] += 1
            reader.error(row["admission_directory"], "duplicate_session_or_run_binding")
        else:
            unique.append(row)
    reader.coverage["sessions_emitted"] = len(unique)
    reader.coverage["incomplete_sessions"] = sum(row["execution"] == "unknown" for row in unique)
    return {"schema": SCHEMA, "metadata_only": True, "raw_content_exported": False,
            "host": socket.gethostname(), "scope": scope,
            "reference_root_applied": reference_root is not None,
            "capture_started_at": started, "capture_finished_at": utc_now(),
            "health": "unavailable" if unavailable else "partial"
                if reader.error_count or reader.truncated or reader.coverage["incomplete_sessions"] else "ok",
            "enumeration_complete": reader.enumeration_complete, "truncated": reader.truncated,
            "coverage": reader.coverage, "limits": asdict(reader.limits),
            "sessions": unique, "reservations": reservations, "errors": reader.errors,
            "errors_omitted": reader.error_count - len(reader.errors)}


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        raise SourceError("invalid_arguments")


def main(argv=None):
    try:
        parser = Parser(description=__doc__)
        parser.add_argument("--state-root", required=True)
        parser.add_argument("--repository", required=True)
        parser.add_argument("--project", required=True, type=int)
        parser.add_argument("--target-branch", required=True)
        parser.add_argument("--reference-root")
        for key in asdict(Limits()):
            parser.add_argument("--" + key.replace("_", "-"), type=int, default=getattr(Limits(), key))
        args = parser.parse_args(argv)
        limits = Limits(**{key: getattr(args, key) for key in asdict(Limits())})
        result = export_capture(args.state_root, args.repository, args.project, args.target_branch, limits,
                                reference_root=args.reference_root)
    except (SourceError, OSError, ValueError, TypeError, KeyError, RecursionError):
        result = {"schema": SCHEMA, "metadata_only": True, "raw_content_exported": False,
                  "health": "unavailable", "capture_finished_at": utc_now(),
                  "sessions": [], "reservations": [],
                  "errors": [{"source": "capture", "code": "invalid_configuration_or_capture_failure"}]}
    print(json.dumps(result, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False))
    return 2 if result["health"] == "unavailable" else 0


if __name__ == "__main__":
    raise SystemExit(main())
