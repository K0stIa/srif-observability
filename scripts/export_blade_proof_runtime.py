#!/usr/bin/env python3
"""Bounded metadata-only proof-factory observation, suitable for SSH stdin.

Reported PASS/done/merged/exit fields are not new scientific or task-state
verdicts. Source byte comparisons are separate from reported review claims.
"""
import argparse
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import socket
import stat


SCHEMA = "srif.blade-proof-runtime-capture.v1"
COVERAGE = ("entries_observed", "queue_directories_observed", "records_processed", "records_emitted",
            "failed_records", "incomplete_records", "files_read", "bytes_read")
BINDINGS = ("review_identity_matches", "replay_identity_matches", "dossier_identity_matches",
            "dossier_sha256_matches", "review_binding_sha256_matches", "replay_receipt_identity_matches",
            "ticket_digest_declaration_matches",
            "lean_log_sha256_matches", "openhands_log_sha256_matches", "qa_source_sha256_matches")
REQUIRED_BINDINGS = BINDINGS[:8]
BINDING_BASIS = "dossier.review_material UTF-8 plus replay-request stage; producer sorted compact JSON (ensure_ascii=true, no newline)"


class SourceError(ValueError):
    pass


def need(ok, code):
    if not ok:
        raise SourceError(code)


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def text(value, pattern, code, maximum=256):
    need(isinstance(value, str) and 0 < len(value) <= maximum
         and re.fullmatch(pattern, value) is not None, code)
    return value


def safe_name(value):
    text(value, r"[A-Za-z0-9_.-]+", "unsafe_name", 200)
    need(value not in (".", ".."), "unsafe_name")
    return value


def digest(value, size=40, optional=False):
    if optional and value is None:
        return None
    return text(value, r"[0-9a-f]{" + str(size) + "}", "invalid_digest", size)


def label(value):
    return None if value is None else text(value, r"[A-Za-z0-9_.:/+-]+", "invalid_metadata_label", 200)


def integer(value):
    if value is None:
        return None
    need(type(value) is int and -(2 ** 31) <= value < 2 ** 31, "invalid_integer")
    return value


def object_json(raw):
    def pairs(values):
        output = {}
        for key, value in values:
            need(key not in output, "duplicate_json_key")
            output[key] = value
        return output
    def invalid(_):
        raise SourceError("nonfinite_json")
    try:
        value = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)
    except (ValueError, UnicodeError, RecursionError):
        raise SourceError("invalid_json") from None
    need(isinstance(value, dict), "invalid_json_object")
    return value


@dataclass(frozen=True)
class Limits:
    max_entries: int = 4096
    max_records: int = 128
    max_file_bytes: int = 2 * 1024 * 1024
    max_total_bytes: int = 64 * 1024 * 1024

    def validate(self):
        for key, bound in (("max_entries", 16384), ("max_records", 1024),
                           ("max_file_bytes", 8 * 1024 * 1024), ("max_total_bytes", 256 * 1024 * 1024)):
            need(type(getattr(self, key)) is int and 1 <= getattr(self, key) <= bound, "invalid_limits")


def open_root(path):
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for component in path.parts[1:]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


class Reader:
    def __init__(self, root, limits, reference_root=None):
        self.root = Path(root)
        need(self.root.is_absolute() and ".." not in self.root.parts, "invalid_root")
        self.reference_root = Path(reference_root) if reference_root is not None else None
        if self.reference_root is not None:
            need(self.reference_root.is_absolute() and self.reference_root.name
                 and ".." not in self.reference_root.parts, "invalid_reference_root")
        limits.validate()
        self.limits, self.coverage = limits, dict.fromkeys(COVERAGE, 0)
        self.errors, self.error_count = [], 0
        self.truncated, self.enumeration_complete = False, True
        self.root_fd = None

    def error(self, source, code):
        self.error_count += 1
        if len(self.errors) < 256:
            self.errors.append({"source": source, "code": code})
        if code in ("entry_limit", "record_limit", "file_size_limit", "total_byte_limit"):
            self.truncated = True

    def relative(self, value):
        need(isinstance(value, str) and 0 < len(value) <= 4096 and "\x00" not in value, "invalid_source_reference")
        path = Path(value)
        need(".." not in path.parts, "source_reference_escape")
        if path.is_absolute():
            for candidate in (self.root, self.reference_root):
                if candidate is None:
                    continue
                try:
                    path = path.relative_to(candidate)
                    break
                except ValueError:
                    pass
            else:
                raise SourceError("source_reference_escape") from None
        need(0 < len(path.parts) <= 12, "invalid_source_reference")
        for part in path.parts:
            safe_name(part)
        return path.as_posix()

    def directory(self, relative):
        parts = self.relative(relative).split("/")
        fd = os.dup(self.root_fd)
        try:
            for component in parts:
                child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = child
            return fd
        except BaseException:
            os.close(fd)
            raise

    def queue_entries(self):
        fd = self.directory("queue")
        entries = []
        try:
            with os.scandir(fd) as scan:
                for item in scan:
                    self.coverage["entries_observed"] += 1
                    if self.coverage["entries_observed"] > self.limits.max_entries:
                        self.enumeration_complete = False
                        self.error("queue", "entry_limit")
                        break
                    try:
                        entries.append((safe_name(item.name), item.stat(follow_symlinks=False).st_mode))
                    except (OSError, SourceError):
                        self.error("queue", "unreadable_entry")
        finally:
            os.close(fd)
        return sorted(entries)

    def read(self, relative, retain=True, optional=False):
        relative = self.relative(relative)
        parts = relative.split("/")
        parent = None
        try:
            parent = self.directory("/".join(parts[:-1])) if len(parts) > 1 else os.dup(self.root_fd)
            fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            with os.fdopen(fd, "rb") as stream:
                before = os.fstat(stream.fileno())
                need(stat.S_ISREG(before.st_mode), "unsafe_source_file")
                need(before.st_size <= self.limits.max_file_bytes, "file_size_limit")
                remaining = self.limits.max_total_bytes - self.coverage["bytes_read"]
                need(before.st_size <= remaining, "total_byte_limit")
                checksum, chunks, count = hashlib.sha256(), [], 0
                while count < before.st_size:
                    block = stream.read(min(65536, before.st_size - count))
                    if not block:
                        break
                    count += len(block)
                    self.coverage["bytes_read"] += len(block)
                    checksum.update(block)
                    if retain:
                        chunks.append(block)
                after = os.fstat(stream.fileno())
                need((before.st_size, before.st_mtime_ns) == (after.st_size, after.st_mtime_ns)
                     and count == after.st_size, "source_changed_during_read")
        except FileNotFoundError:
            if optional:
                return None, None
            raise SourceError("source_file_missing") from None
        except OSError:
            raise SourceError("source_file_unavailable_or_unsafe") from None
        finally:
            if parent is not None:
                os.close(parent)
        self.coverage["files_read"] += 1
        return (b"".join(chunks) if retain else None), {"name": relative, "bytes": count, "sha256": checksum.hexdigest()}


def identity(data, task):
    need(data.get("issue") == task, "task_identity_mismatch")
    return {"issue": task, "base_sha": digest(data.get("base"), optional=True),
            "head_sha": digest(data.get("head"), optional=True)}


def queue_result(data, task, reader):
    row = identity(data, task)
    epoch = data.get("last_attempt")
    stamp = None
    if epoch is not None:
        need(type(epoch) in (int, float) and math.isfinite(epoch) and 0 <= epoch <= 253402300799,
             "invalid_queue_attempt_epoch")
        stamp = datetime.fromtimestamp(epoch, timezone.utc).isoformat()
    row.update(status=label(data.get("status")), exit_code=integer(data.get("exit")),
               last_attempt_epoch=epoch, last_attempt_at=stamp, ref=label(data.get("ref")),
               workspace_relative=reader.relative(data["workspace"]) if data.get("workspace") else None,
               review_relative_path=reader.relative(data["review"]) if data.get("review") else None)
    return row


def completion(data, task, repository):
    row = identity(data, task)
    github = data.get("github") or {}
    need(isinstance(github, dict), "invalid_github_receipt")
    pr_url = github.get("pr_url")
    if pr_url is not None:
        text(pr_url, r"https://github\.com/" + re.escape(repository) + r"/pull/[1-9][0-9]*",
             "foreign_pull_request_reference", 512)
    row.update(status=label(data.get("status")), linear_state_id=label(data.get("linear_state_id")),
               integration_head=digest(data.get("integration_head"), optional=True),
               github={"status": label(github.get("status")), "pr_url": pr_url,
                       "merge_sha": digest(github.get("merge_sha"), optional=True),
                       "remote_head": digest(github.get("remote_head"), optional=True)})
    return row


def review_metadata(data, task):
    row = identity(data, task)
    reporter = data.get("model_reporter")
    need(reporter is None or (isinstance(reporter, str) and len(reporter) <= 256
         and all(ord(character) >= 32 and ord(character) != 127 for character in reporter)),
         "invalid_model_reporter")
    row.update(run_id=label(data.get("run_id")), conversation_id=label(data.get("conversation_id")),
               model=label(data.get("model")), model_reporter=reporter,
               execution_status=label(data.get("execution_status")), verdict=label(data.get("verdict")),
               binding_sha256=digest(data.get("binding_sha256"), 64, True),
               dossier_sha256=digest(data.get("dossier_sha256"), 64, True),
               ticket_sha256=digest(data.get("ticket_sha256"), 64, True), replay=None)
    replay = data.get("replay")
    if replay is None:
        return row
    need(isinstance(replay, dict), "invalid_replay_receipt")
    checkout = replay.get("checkout_clean")
    need(checkout is None or type(checkout) is bool, "invalid_checkout_claim")
    lean = replay.get("lean")
    if lean is not None:
        text(lean, r"Lean[A-Za-z0-9 .,()_:+/\-]*", "invalid_lean_version", 256)
    row.update(replay={"base_sha": digest(replay.get("base"), optional=True),
                       "head_sha": digest(replay.get("head"), optional=True),
                       "run_id": label(replay.get("run_id")), "status": label(replay.get("status")),
                       "exit_code": integer(replay.get("exit_code")), "checkout_clean": checkout,
                       "checker_sha256": digest(replay.get("checker_sha256"), 64, True),
                       "log_name": label(replay.get("log_name")),
                       "log_sha256": digest(replay.get("log_sha256"), 64, True),
                       "mathlib_sha": digest(replay.get("mathlib_sha"), optional=True),
                       "lean_version": lean, "lean_jobs": integer(replay.get("lean_jobs"))})
    return row


def same_revision(data, queue):
    return (data.get("issue") == queue["issue"] and data.get("base") == queue["base_sha"]
            and data.get("head") == queue["head_sha"])


def read_record(reader, task, repository, repository_path, repository_reference_path=None):
    artifacts, missing, comparisons = [], {}, dict.fromkeys(BINDINGS, None)
    def read(name, optional=False, retain=True):
        raw, artifact = reader.read(name, retain=retain, optional=optional)
        if artifact:
            artifacts.append(artifact)
        return raw, artifact
    raw, _ = read("queue/" + task + "/result.json")
    queue = queue_result(object_json(raw), task, reader)
    complete, review = None, None
    prefix = "queue/" + task + "/completion.json"
    try:
        raw, _ = read(prefix, optional=True)
        if raw is None:
            missing["completion"] = "completion receipt not observed"
        else:
            complete = completion(object_json(raw), task, repository)
            if (complete["base_sha"], complete["head_sha"]) != (queue["base_sha"], queue["head_sha"]):
                missing["completion_identity"] = "queue and completion revisions differ"
    except SourceError as exc:
        reader.error(prefix, str(exc))
        missing["completion"] = "completion receipt could not be qualified"
    review_path = queue["review_relative_path"]
    if review_path is None:
        missing["review"] = "queue supplies no review reference"
    else:
        try:
            parts = review_path.split("/")
            need(len(parts) >= 5 and parts[:4] == ["evidence", task, queue["base_sha"], queue["head_sha"]]
                 and parts[-1] == "review.json", "review_reference_identity_mismatch")
            parent = "/".join(parts[:-1]) + "/"
            raw, _ = read(review_path)
            data = object_json(raw)
            review = review_metadata(data, task)
            comparisons["review_identity_matches"] = same_revision(data, queue)
            replay = data.get("replay")
            declared_log_supported = False
            if replay is None:
                missing["replay"] = "reported review has no replay receipt; replay and modern bindings remain unknown"
            else:
                comparisons["replay_identity_matches"] = (
                    replay.get("base") == queue["base_sha"] and replay.get("head") == queue["head_sha"]
                    and replay.get("run_id") == review["run_id"])
                declared_log_supported = (review["replay"]["log_name"] == "lean.log"
                                          and review["replay"]["log_sha256"] is not None)
                if not declared_log_supported:
                    missing["replay_log_target"] = "declared replay log is absent or unsupported; no substitute log comparison made"
            dossier_data, request_data, observed_log_sha = None, None, None
            companion_names = ("dossier.json",) if replay is None else (
                "dossier.json", "review.replay.json", "ticket.sha256", "lean.log",
                "openhands-lean.log", "qa-source.json")
            for name in companion_names:
                path = parent + name
                optional = name in ("openhands-lean.log", "qa-source.json")
                try:
                    body, artifact = read(path, optional=optional, retain=not name.endswith(".log"))
                    if artifact is None:
                        continue
                    if name == "dossier.json":
                        dossier = object_json(body)
                        dossier_data = dossier
                        comparisons["dossier_identity_matches"] = (same_revision(dossier, queue)
                            and dossier.get("repo") in (repository, repository_path, repository_reference_path)
                            and dossier.get("repo") is not None)
                        comparisons["dossier_sha256_matches"] = (artifact["sha256"] == review["dossier_sha256"]
                            if review["dossier_sha256"] is not None else None)
                    elif name == "review.replay.json":
                        binding = object_json(body)
                        request_data = binding
                        binding_identity = (same_revision(binding, queue) and binding.get("run_id") == review["run_id"]
                            and binding.get("dossier_sha256") == review["dossier_sha256"]
                            and binding.get("ticket_sha256") == review["ticket_sha256"])
                        comparisons["replay_receipt_identity_matches"] = binding_identity
                    elif name == "ticket.sha256":
                        declared = digest(body.decode("ascii").strip(), 64)
                        comparisons["ticket_digest_declaration_matches"] = (declared == review["ticket_sha256"])
                    elif name == "lean.log":
                        observed_log_sha = artifact["sha256"]
                        comparisons["lean_log_sha256_matches"] = (artifact["sha256"] == review["replay"]["log_sha256"]
                            if declared_log_supported else None)
                    elif name == "openhands-lean.log":
                        comparisons["openhands_log_sha256_matches"] = (artifact["sha256"] == review["replay"]["log_sha256"]
                            if declared_log_supported else None)
                    else:
                        qa = object_json(body)
                        declared = digest(qa.get("sha256"), 64)
                        comparisons["qa_source_sha256_matches"] = (declared == observed_log_sha
                            and declared == review["replay"]["log_sha256"])
                        if not declared_log_supported or observed_log_sha is None:
                            comparisons["qa_source_sha256_matches"] = None
                except (SourceError, UnicodeError) as exc:
                    reader.error(path, str(exc) if isinstance(exc, SourceError) else "invalid_ascii_digest")
                    missing[name] = "referenced native artifact could not be qualified"
            if (dossier_data is not None and request_data is not None
                    and isinstance(dossier_data.get("repo"), str) and bool(dossier_data["repo"])
                    and isinstance(dossier_data.get("review_material"), str)
                    and isinstance(request_data.get("stage"), str)
                    and all(review.get(key) is not None for key in
                            ("issue", "base_sha", "head_sha", "run_id", "ticket_sha256", "binding_sha256"))):
                producer_binding = {"repo": dossier_data.get("repo"), "issue": review["issue"],
                    "stage": request_data["stage"], "base": review["base_sha"], "head": review["head_sha"],
                    "run_id": review["run_id"], "ticket_sha256": review["ticket_sha256"],
                    "material_sha256": hashlib.sha256(dossier_data["review_material"].encode("utf-8")).hexdigest()}
                canonical = json.dumps(producer_binding, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
                comparisons["review_binding_sha256_matches"] = (hashlib.sha256(canonical).hexdigest()
                                                                  == review["binding_sha256"])
            else:
                missing["review_binding"] = "native material or replay-request stage is not available for producer binding recomputation"
        except SourceError as exc:
            reader.error(review_path, str(exc))
            missing["review"] = "referenced review could not be qualified"
    if any(value is False for value in comparisons.values()):
        binding_status = "mismatched"
        missing["byte_bindings"] = "native byte or identity comparisons disagree with reported receipt"
    elif all(value is None for value in comparisons.values()):
        binding_status = "not_available"
    elif all(comparisons[key] is True for key in REQUIRED_BINDINGS):
        binding_status = "matched"
    else:
        binding_status = "partial"
        missing["byte_bindings"] = "not all required native byte comparisons were available"
    return {"record_id": "proof-factory:" + task, "task_id": task, "task_domain": "linear-proof",
            "repository": repository, "queue_result": queue, "completion": complete, "review": review,
            "byte_bindings": comparisons, "byte_binding_status": binding_status,
            "byte_binding_basis": {"review_binding_sha256_matches": BINDING_BASIS},
            "artifacts": artifacts, "missing_reasons": missing}


def export_capture(root, repository, repository_path, task_prefix, limits=None, *,
                   reference_root=None, repository_reference_path=None):
    started = utc_now()
    text(repository, r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", "invalid_repository")
    text(task_prefix, r"[A-Z][A-Z0-9]{0,20}", "invalid_task_prefix")
    need(isinstance(repository_path, str) and Path(repository_path).is_absolute()
         and ".." not in Path(repository_path).parts, "invalid_repository_path")
    if repository_reference_path is not None:
        need(isinstance(repository_reference_path, str) and Path(repository_reference_path).is_absolute()
             and Path(repository_reference_path).name and ".." not in Path(repository_reference_path).parts,
             "invalid_repository_reference_path")
    reader = Reader(root, limits or Limits(), reference_root)
    records, unavailable = [], False
    try:
        reader.root_fd = open_root(reader.root)
        for task, mode in reader.queue_entries():
            if not stat.S_ISDIR(mode):
                if stat.S_ISLNK(mode):
                    reader.error("queue/" + task, "unsafe_queue_directory")
                continue
            reader.coverage["queue_directories_observed"] += 1
            if reader.coverage["records_processed"] >= reader.limits.max_records:
                reader.enumeration_complete = False
                reader.error("queue", "record_limit")
                break
            reader.coverage["records_processed"] += 1
            try:
                text(task, re.escape(task_prefix) + r"-[1-9][0-9]*", "foreign_task_domain", 80)
                row = read_record(reader, task, repository, repository_path, repository_reference_path)
                records.append(row)
                if row["missing_reasons"] or row["byte_binding_status"] in ("partial", "mismatched", "not_available"):
                    reader.coverage["incomplete_records"] += 1
            except (SourceError, ValueError, TypeError, KeyError, RecursionError) as exc:
                reader.coverage["failed_records"] += 1
                reader.error("queue/" + task, str(exc) if isinstance(exc, SourceError) else "malformed_runtime_record")
    except OSError:
        unavailable = True
        reader.enumeration_complete = False
        reader.error("proof_factory", "source_unavailable")
    finally:
        if reader.root_fd is not None:
            os.close(reader.root_fd)
    reader.coverage["records_emitted"] = len(records)
    return {"schema": SCHEMA, "host": socket.gethostname(), "metadata_only": True, "raw_content_exported": False,
            "reference_root_applied": reference_root is not None,
            "repository_reference_path_applied": repository_reference_path is not None,
            "scope": {"repository": repository, "task_domain": "linear-proof",
                      "producer": "srif-proof-factory", "task_prefix": task_prefix},
            "capture_started_at": started, "capture_finished_at": utc_now(),
            "health": "unavailable" if unavailable else "partial"
                if reader.error_count or reader.truncated or reader.coverage["incomplete_records"] else "ok",
            "enumeration_complete": reader.enumeration_complete, "truncated": reader.truncated,
            "coverage": reader.coverage, "limits": asdict(reader.limits), "records": records,
            "errors": reader.errors, "errors_omitted": reader.error_count - len(reader.errors)}


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        raise SourceError("invalid_arguments")


def main(argv=None):
    try:
        parser = Parser(description=__doc__)
        for name in ("state-root", "repository", "repository-path", "task-prefix"):
            parser.add_argument("--" + name, required=True)
        parser.add_argument("--reference-root")
        parser.add_argument("--repository-reference-path")
        for key, default in asdict(Limits()).items():
            parser.add_argument("--" + key.replace("_", "-"), type=int, default=default)
        args = parser.parse_args(argv)
        result = export_capture(args.state_root, args.repository, args.repository_path, args.task_prefix,
                                Limits(**{key: getattr(args, key) for key in asdict(Limits())}),
                                reference_root=args.reference_root,
                                repository_reference_path=args.repository_reference_path)
    except (SourceError, OSError, ValueError, TypeError, KeyError, RecursionError):
        result = {"schema": SCHEMA, "metadata_only": True, "raw_content_exported": False,
                  "health": "unavailable", "capture_finished_at": utc_now(), "records": [],
                  "errors": [{"source": "capture", "code": "invalid_configuration_or_capture_failure"}]}
    print(json.dumps(result, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False))
    return 2 if result["health"] == "unavailable" else 0


if __name__ == "__main__":
    raise SystemExit(main())
