#!/usr/bin/env python3
"""Capture a user-owned GitHub Project V2 through query-only, bounded gh reads.

No login, token/config inspection, mutations, dispatch, or dashboard publication.
The caller must supply an already-authorized gh context and a NEW private attempt
directory. Only a complete, pinned capture is eligible to replace last-good data.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import tempfile
import time
from typing import Callable
from urllib.parse import urlsplit


SCHEMA = "github-project-v2-capture/v1"
METADATA_QUERY = """query($owner:String!,$repo:String!,$number:Int!){
  repository(owner:$owner,name:$repo){id databaseId nameWithOwner}
  user(login:$owner){databaseId login projectV2(number:$number){
    id number title url updatedAt
  }}
}"""
ITEMS_QUERY = """query($owner:String!,$repo:String!,$number:Int!,$cursor:String){
  repository(owner:$owner,name:$repo){id databaseId nameWithOwner}
  user(login:$owner){databaseId login projectV2(number:$number){
    id number title url updatedAt
    items(first:100,after:$cursor){totalCount pageInfo{hasNextPage endCursor} nodes{
      id isArchived updatedAt
      fieldValueByName(name:"Status"){
        __typename
        ... on ProjectV2ItemFieldSingleSelectValue{
          name optionId updatedAt field{
            ... on ProjectV2SingleSelectField{id name}
          }
        }
      }
      content{
        __typename
        ... on Issue{id number title url state updatedAt
          repository{id databaseId nameWithOwner}}
        ... on PullRequest{id number title url state updatedAt
          baseRefName baseRefOid headRefOid
          repository{id databaseId nameWithOwner}}
        ... on DraftIssue{id title updatedAt}
      }
    }}
  }}
}"""


class CaptureError(Exception):
    """Only fixed error codes, never provider messages or credential material."""


def require(ok: bool, code: str) -> None:
    if not ok:
        raise CaptureError(code)


def text(value: object, code: str, maximum: int = 4096) -> str:
    require(isinstance(value, str) and 0 < len(value) <= maximum, code)
    return value


def integer(value: object, code: str, minimum: int = 1) -> int:
    require(type(value) is int and value >= minimum, code)
    return value


def timestamp(value: object) -> str:
    value = text(value, "invalid_source_timestamp", 80)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise CaptureError("invalid_source_timestamp") from None
    require(parsed.tzinfo is not None, "invalid_source_timestamp")
    return value


def source_url(value: object) -> str:
    value = text(value, "invalid_source_url")
    try:
        parsed = urlsplit(value)
        require(parsed.scheme == "https" and parsed.hostname == "github.com"
                and not parsed.username and not parsed.password
                and parsed.port in (None, 443), "invalid_source_url")
    except ValueError:
        raise CaptureError("invalid_source_url") from None
    return value


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def encoded(value: object) -> bytes:
    return (json.dumps(value, ensure_ascii=False, sort_keys=True,
                       separators=(",", ":")) + "\n").encode("utf-8")


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def decode(raw: bytes, limit: int) -> dict:
    require(isinstance(raw, bytes) and len(raw) <= limit, "response_too_large")

    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate_json_key")
            result[key] = value
        return result

    try:
        result = json.loads(raw, object_pairs_hook=unique)
    except (ValueError, UnicodeError, RecursionError):
        raise CaptureError("invalid_json") from None
    require(isinstance(result, dict), "invalid_graphql_response")
    require("errors" not in result or result["errors"] == [], "graphql_errors")
    require(isinstance(result.get("data"), dict), "missing_graphql_data")
    return result["data"]


@dataclass(frozen=True)
class Scope:
    owner: str
    owner_id: int
    repository: str
    repository_id: int
    project_number: int
    dispatcher: str

    def validate(self) -> None:
        require(bool(re.fullmatch(r"[A-Za-z0-9-]{1,100}", self.owner)), "invalid_scope")
        require(bool(re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", self.repository)), "invalid_scope")
        for value in (self.owner_id, self.repository_id, self.project_number):
            integer(value, "invalid_scope")
        text(self.dispatcher, "invalid_scope", 100)

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.repository}"

    def request(self, query: str, cursor: str | None = None) -> dict:
        variables = {"owner": self.owner, "repo": self.repository,
                     "number": self.project_number}
        if query == ITEMS_QUERY:
            variables["cursor"] = cursor
        return {"query": query, "variables": variables}


@dataclass(frozen=True)
class Limits:
    pages: int = 20
    items: int = 2000
    response_bytes: int = 2 * 1024 * 1024
    total_bytes: int = 16 * 1024 * 1024
    stderr_bytes: int = 64 * 1024
    request_seconds: float = 20.0
    total_seconds: float = 90.0

    def validate(self) -> None:
        require(1 <= self.pages <= 100 and 1 <= self.items <= 10000,
                "invalid_limits")
        require(1024 <= self.response_bytes <= 8 * 1024 * 1024
                and self.response_bytes <= self.total_bytes <= 64 * 1024 * 1024,
                "invalid_limits")
        require(0 < self.request_seconds <= 60
                and self.request_seconds <= self.total_seconds <= 600,
                "invalid_limits")


def read_gh(request: dict, limits: Limits, timeout: float,
            executable: str = "/usr/bin/gh") -> bytes:
    """Bound both pipes; discard all stderr and all provider errors.

    gh inherits its existing authorized environment. This code does not read,
    copy, print, modify or export credential files/environment variables.
    """
    require(request.get("query") in (METADATA_QUERY, ITEMS_QUERY), "unsupported_query")
    require(Path(executable).is_absolute(), "invalid_gh_path")
    payload = encoded(request)
    require(len(payload) <= 16 * 1024, "request_too_large")
    deadline = time.monotonic() + timeout
    output = bytearray()
    stderr_count = 0
    process = None
    try:
        with tempfile.TemporaryFile() as request_file, selectors.DefaultSelector() as ready:
            request_file.write(payload)
            request_file.seek(0)
            process = subprocess.Popen(
                [executable, "api", "--hostname", "github.com", "graphql", "--input", "-"],
                stdin=request_file, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                shell=False, start_new_session=True, close_fds=True,
            )
            for stream, name in ((process.stdout, "stdout"), (process.stderr, "stderr")):
                os.set_blocking(stream.fileno(), False)
                ready.register(stream, selectors.EVENT_READ, name)
            while ready.get_map():
                remaining = deadline - time.monotonic()
                require(remaining > 0, "request_timeout")
                for key, _ in ready.select(min(remaining, 0.25)):
                    chunk = os.read(key.fileobj.fileno(), 65536)
                    if not chunk:
                        ready.unregister(key.fileobj)
                        key.fileobj.close()
                    elif key.data == "stdout":
                        require(len(output) + len(chunk) <= limits.response_bytes,
                                "response_too_large")
                        output.extend(chunk)
                    else:
                        stderr_count += len(chunk)
                        require(stderr_count <= limits.stderr_bytes, "stderr_limit")
            remaining = deadline - time.monotonic()
            require(remaining > 0, "request_timeout")
            require(process.wait(timeout=remaining) == 0, "gh_failed")
    except subprocess.TimeoutExpired:
        raise CaptureError("request_timeout") from None
    except OSError:
        raise CaptureError("gh_unavailable") from None
    finally:
        if process is not None:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    stream.close()
    return bytes(output)


def identity(data: dict, scope: Scope, expected_project_id: str | None) -> tuple[dict, dict]:
    try:
        repo, user = data["repository"], data["user"]
        project = user["projectV2"]
        require(type(user["databaseId"]) is int and user["databaseId"] == scope.owner_id
                and user["login"] == scope.owner, "owner_identity_mismatch")
        require(type(repo["databaseId"]) is int and repo["databaseId"] == scope.repository_id
                and repo["nameWithOwner"] == scope.full_name, "repository_identity_mismatch")
        require(type(project["number"]) is int and project["number"] == scope.project_number,
                "project_identity_mismatch")
        project_id = text(project["id"], "invalid_project_id", 200)
        require(expected_project_id is None or project_id == expected_project_id,
                "project_identity_mismatch")
        result = {
            "repository_id": text(repo["id"], "invalid_repository_id", 200),
            "repository_database_id": scope.repository_id,
            "repository": scope.full_name,
            "owner": {"login": scope.owner, "database_id": scope.owner_id},
            "project_id": project_id, "project_number": scope.project_number,
            "project_title": text(project["title"], "invalid_project_title"),
            "project_url": source_url(project["url"]),
            "project_updated_at": timestamp(project["updatedAt"]),
        }
    except (KeyError, TypeError):
        raise CaptureError("incomplete_source_identity") from None
    return result, project


def normalize_item(node: object, source: dict, scope: Scope) -> dict:
    try:
        require(isinstance(node, dict), "invalid_project_item")
        require(type(node["isArchived"]) is bool, "invalid_archive_flag")
        row = {
            "item_id": text(node["id"], "invalid_item_id", 200),
            "project_id": source["project_id"],
            "archived": node["isArchived"], "item_updated_at": timestamp(node["updatedAt"]),
            "status": None, "status_missing_reason": None,
            "content": None, "scope": "unavailable_content", "state_owner": None,
        }
        status = node["fieldValueByName"]
        if status is None:
            row["status_missing_reason"] = "unassigned_or_unavailable"
        else:
            require(status["__typename"] == "ProjectV2ItemFieldSingleSelectValue",
                    "unsupported_status_type")
            require(status["field"]["name"] == "Status", "unexpected_status_field")
            row["status"] = {
                "name": text(status["name"], "invalid_status_name", 256),
                "option_id": text(status["optionId"], "invalid_status_option", 200),
                "field_id": text(status["field"]["id"], "invalid_status_field", 200),
                "updated_at": timestamp(status["updatedAt"]),
            }
        content = node["content"]
        if content is None:
            return row
        kind = text(content["__typename"], "invalid_content_type", 100)
        require(kind in ("Issue", "PullRequest", "DraftIssue"), "unsupported_content_type")
        item = {"kind": kind, "id": text(content["id"], "invalid_content_id", 200),
                "title": text(content["title"], "invalid_content_title"),
                "updated_at": timestamp(content["updatedAt"])}
        row["content"] = item
        if kind == "DraftIssue":
            row["scope"] = "draft_without_repository_binding"
            return row
        repo = content["repository"]
        repo_id = text(repo["id"], "invalid_content_repository", 200)
        database_id = integer(repo["databaseId"], "invalid_content_repository")
        full_name = text(repo["nameWithOwner"], "invalid_content_repository", 250)
        target = database_id == scope.repository_id
        require((full_name == scope.full_name) == target
                and (repo_id == source["repository_id"]) == target,
                "content_repository_identity_mismatch")
        item.update(number=integer(content["number"], "invalid_content_number"),
                    url=source_url(content["url"]),
                    state=text(content["state"], "invalid_content_state", 50),
                    repository=full_name, repository_id=repo_id,
                    repository_database_id=database_id)
        row["scope"] = "target_repository" if target else "other_repository"
        if target:
            row["state_owner"] = {"name": scope.dispatcher,
                                  "basis": "configured_project_scope"}
        if kind == "PullRequest":
            item["base_ref_name"] = content["baseRefName"]
            require(item["base_ref_name"] is None or isinstance(item["base_ref_name"], str),
                    "invalid_pull_request_ref")
            for incoming, outgoing in (("baseRefOid", "base_sha"), ("headRefOid", "head_sha")):
                value = content[incoming]
                require(value is None or (isinstance(value, str)
                        and re.fullmatch(r"[0-9a-f]{40}", value) is not None),
                        "invalid_pull_request_sha")
                item[outgoing] = value
        return row
    except (KeyError, TypeError):
        raise CaptureError("incomplete_project_item") from None


class Capture:
    """Pure capture coordinator; the injected transport permits offline tests."""

    def __init__(self, scope: Scope, limits: Limits, transport: Callable,
                 preserve: Callable[[str, bytes], None] | None = None):
        scope.validate()
        limits.validate()
        self.scope, self.limits, self.transport = scope, limits, transport
        self.preserve = preserve or (lambda _name, _raw: None)
        self.started_at, self.started = utc_now(), time.monotonic()
        self.pages = 0
        self.requests = 0
        self.total_bytes = 0
        self.raw_refs = []

    def read(self, query: str, name: str, cursor: str | None = None) -> dict:
        remaining = self.limits.total_seconds - (time.monotonic() - self.started)
        require(remaining > 0, "capture_timeout")
        self.requests += 1
        raw = self.transport(self.scope.request(query, cursor), self.limits,
                             min(remaining, self.limits.request_seconds))
        require(isinstance(raw, bytes), "invalid_transport_response")
        self.total_bytes += len(raw)
        require(self.total_bytes <= self.limits.total_bytes, "total_byte_limit")
        data = decode(raw, self.limits.response_bytes)
        # Errors are never written, including GraphQL partial-data errors.
        self.preserve(name, raw)
        self.raw_refs.append({"file": name, "bytes": len(raw), "sha256": digest(raw)})
        return data

    def discover(self) -> dict:
        source, _ = identity(self.read(METADATA_QUERY, "identity.json"), self.scope, None)
        return {"schema": SCHEMA, "kind": "identity-discovery", "source": source,
                "collection_started_at": self.started_at, "collection_finished_at": utc_now(),
                "replacement_allowed": False, "raw_responses": self.raw_refs}

    def capture(self, expected_project_id: str) -> dict:
        text(expected_project_id, "missing_project_pin", 200)
        cursor = None
        cursors, item_ids, rows = set(), set(), []
        source = None
        total = None
        field_id = None
        option_names = {}
        while True:
            require(self.pages < self.limits.pages, "page_limit")
            data = self.read(ITEMS_QUERY, f"page-{self.pages + 1:04d}.json", cursor)
            observed, project = identity(data, self.scope, expected_project_id)
            if source is None:
                source = observed
            else:
                require(observed == source, "source_changed_during_capture")
            try:
                connection = project["items"]
                current_total = integer(connection["totalCount"], "invalid_total_count", 0)
                if total is None:
                    total = current_total
                require(total == current_total, "source_count_changed")
                nodes, page = connection["nodes"], connection["pageInfo"]
                require(isinstance(nodes, list) and len(nodes) <= 100, "invalid_page_nodes")
                require(type(page["hasNextPage"]) is bool, "invalid_page_info")
                has_next, next_cursor = page["hasNextPage"], page["endCursor"]
                require(next_cursor is None or (isinstance(next_cursor, str)
                        and 0 < len(next_cursor) <= 2048), "invalid_page_cursor")
                require(not has_next or (nodes and next_cursor is not None),
                        "incomplete_pagination")
                require(next_cursor is None or next_cursor not in cursors, "repeated_page_cursor")
                for node in nodes:
                    require(len(rows) < self.limits.items, "item_limit")
                    row = normalize_item(node, source, self.scope)
                    require(row["item_id"] not in item_ids, "duplicate_project_item")
                    status = row["status"]
                    if status:
                        field_id = field_id or status["field_id"]
                        require(field_id == status["field_id"], "status_field_changed")
                        prior_name = option_names.setdefault(status["option_id"], status["name"])
                        require(prior_name == status["name"], "status_option_changed")
                    item_ids.add(row["item_id"])
                    rows.append(row)
                self.pages += 1
                if next_cursor is not None:
                    cursors.add(next_cursor)
                if not has_next:
                    break
                cursor = next_cursor
            except (KeyError, TypeError):
                raise CaptureError("incomplete_project_connection") from None
        require(len(rows) == total, "incomplete_item_count")
        final, _ = identity(self.read(METADATA_QUERY, "identity-after.json"),
                            self.scope, expected_project_id)
        require(final == source, "source_changed_during_capture")
        counts = {key: sum(row["scope"] == key for row in rows) for key in (
            "target_repository", "other_repository", "draft_without_repository_binding",
            "unavailable_content")}
        revision = digest(encoded({"source": source,
                                   "items": sorted(rows, key=lambda row: row["item_id"])}))
        return {
            "schema": SCHEMA, "kind": "complete-project-items", "source": source,
            "expected_project_id": expected_project_id,
            "source_revision": revision, "source_revision_kind": "derived-capture-sha256",
            "collection_started_at": self.started_at, "collection_finished_at": utc_now(),
            "replacement_allowed": True, "pagination_complete": True,
            "atomic_source_snapshot": False, "page_count": self.pages,
            "reported_total_count": total, "captured_item_count": len(rows),
            "coverage": counts, "observed_status_field_id": field_id,
            "items": rows, "raw_responses": self.raw_refs,
            "authority": {"dispatcher": self.scope.dispatcher,
                          "basis": "configured_project_scope", "task_state_writes": False},
            "limits": {"pages": self.limits.pages, "items": self.limits.items,
                       "response_bytes": self.limits.response_bytes,
                       "total_bytes": self.limits.total_bytes,
                       "request_seconds": self.limits.request_seconds,
                       "total_seconds": self.limits.total_seconds},
        }


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise CaptureError("invalid_arguments")


def write_new(directory: Path, name: str, raw: bytes) -> None:
    # Names are internal constants. No overwrite and no last-good pointer here.
    fd = os.open(directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


LIMIT_CODES = {"page_limit", "item_limit", "response_too_large", "total_byte_limit"}


def main(argv: list[str] | None = None) -> int:
    capture = None
    directory = None
    outcome = None
    try:
        parser = Parser(description=__doc__)
        parser.add_argument("mode", choices=("discover", "capture"))
        parser.add_argument("--owner", required=True)
        parser.add_argument("--owner-id", required=True, type=int)
        parser.add_argument("--repository", required=True)
        parser.add_argument("--repository-id", required=True, type=int)
        parser.add_argument("--project", required=True, type=int)
        parser.add_argument("--dispatcher", required=True)
        parser.add_argument("--expected-project-id")
        parser.add_argument("--output-dir", required=True, type=Path)
        parser.add_argument("--gh", default="/usr/bin/gh")
        parser.add_argument("--max-pages", type=int, default=20)
        parser.add_argument("--max-items", type=int, default=2000)
        parser.add_argument("--max-seconds", type=float, default=90.0)
        args = parser.parse_args(argv)
        scope = Scope(args.owner, args.owner_id, args.repository, args.repository_id,
                      args.project, args.dispatcher)
        limits = Limits(pages=args.max_pages, items=args.max_items, total_seconds=args.max_seconds)
        scope.validate()
        limits.validate()
        require(args.mode == "capture" or args.expected_project_id is None,
                "unexpected_project_pin_for_discovery")
        if args.mode == "capture":
            text(args.expected_project_id, "missing_project_pin", 200)
        os.umask(0o077)
        args.output_dir.mkdir(mode=0o700, parents=False, exist_ok=False)
        directory = args.output_dir
        capture = Capture(scope, limits,
                          lambda request, bounds, timeout: read_gh(request, bounds, timeout, args.gh),
                          lambda name, raw: write_new(directory, name, raw))
        result = capture.discover() if args.mode == "discover" else capture.capture(args.expected_project_id)
        name = "discovery.json" if args.mode == "discover" else "capture.json"
        raw = encoded(result)
        write_new(directory, name, raw)
        outcome = {"schema": SCHEMA, "outcome": "discovered" if args.mode == "discover" else "complete",
                   "replacement_allowed": args.mode == "capture", "artifact": name,
                   "artifact_sha256": digest(raw), "pages_collected": capture.pages,
                   "request_count": capture.requests, "finished_at": utc_now()}
    except CaptureError as error:
        code = str(error)
        outcome = {"schema": SCHEMA, "outcome": "truncated" if code in LIMIT_CODES else
                   ("partial" if capture and capture.pages else "unavailable"),
                   "replacement_allowed": False, "error_code": code,
                   "pages_collected": capture.pages if capture else 0,
                   "request_count": capture.requests if capture else 0, "finished_at": utc_now()}
    except (OSError, ValueError, TypeError, RecursionError):
        outcome = {"schema": SCHEMA, "outcome": "unavailable", "replacement_allowed": False,
                   "error_code": "local_capture_failure", "finished_at": utc_now()}
    if directory is not None:
        try:
            write_new(directory, "result.json", encoded(outcome))
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            # A complete marker must not survive an unsuccessful final write.
            try:
                (directory / "result.json").unlink(missing_ok=True)
            except OSError:
                pass
            outcome = {"outcome": "unavailable", "replacement_allowed": False,
                       "error_code": "result_write_failed"}
    # Only bounded codes/counts: no command, paths, raw response, titles or stderr.
    print(json.dumps({key: outcome[key] for key in (
        "outcome", "replacement_allowed", "error_code", "pages_collected", "request_count")
        if key in outcome}, sort_keys=True))
    return 0 if outcome["outcome"] in ("complete", "discovered") else 2


if __name__ == "__main__":
    raise SystemExit(main())
