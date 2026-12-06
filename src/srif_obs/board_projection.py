"""Pure captured Project V2 -> board_facts.tasks mapping. No I/O or execution.

Digest validation establishes the supplied capture's identity and consistency,
not independent GitHub authenticity. The caller owns its protected source path.
"""
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
from urllib.parse import urlsplit


CAPTURE_SCHEMA = "github-project-v2-capture/v1"
OUTPUT_SCHEMA = "srif.canonical-board-facts.v1"
MAX_BYTES = 16 * 1024 * 1024


class MappingRejected(ValueError):
    pass


def need(condition, code):
    if not condition:
        raise MappingRejected(code)


def string(value, code, limit=4096):
    need(isinstance(value, str) and 0 < len(value) <= limit, code)
    return value


def stamp(value):
    value = string(value, "invalid_timestamp", 80)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise MappingRejected("invalid_timestamp") from None
    need(parsed.tzinfo is not None, "invalid_timestamp")
    return value, parsed


def compact(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True,
                       separators=(",", ":"), allow_nan=False) + "\n").encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def github_url(value):
    value = string(value, "invalid_source_url")
    parsed = urlsplit(value)
    need(parsed.scheme == "https" and parsed.hostname == "github.com"
         and not parsed.username and not parsed.password and parsed.port in (None, 443),
         "invalid_source_url")
    return value


@dataclass(frozen=True)
class ExpectedScope:
    repository: str
    repository_database_id: int
    owner_login: str
    owner_database_id: int
    project_id: str
    project_number: int
    dispatcher: str
    target_branch: str


def normalize_capture(capture_bytes: bytes, result: dict, expected: ExpectedScope) -> dict:
    """Reject incomplete attempts; retain null Status and unknown execution.

    source.health='partial' concerns unresolved repository binding within a
    fully paged capture. It does not authorize replacing prior unseen tasks.
    """
    for value in (expected.repository, expected.owner_login, expected.project_id,
                  expected.dispatcher, expected.target_branch):
        string(value, "invalid_expected_scope")
    for value in (expected.repository_database_id, expected.owner_database_id, expected.project_number):
        need(type(value) is int and value > 0, "invalid_expected_scope")
    need(isinstance(capture_bytes, bytes) and len(capture_bytes) <= MAX_BYTES,
         "capture_size_limit")
    artifact_hash = sha(capture_bytes)
    need(isinstance(result, dict) and result.get("schema") == CAPTURE_SCHEMA
         and result.get("outcome") == "complete" and result.get("replacement_allowed") is True
         and result.get("artifact") == "capture.json"
         and result.get("artifact_sha256") == artifact_hash, "capture_receipt_mismatch")

    def unique(pairs):
        out = {}
        for key, value in pairs:
            need(key not in out, "duplicate_json_key")
            out[key] = value
        return out

    def invalid_number(_value):
        raise MappingRejected("nonfinite_json")

    try:
        capture = json.loads(capture_bytes, object_pairs_hook=unique, parse_constant=invalid_number)
        need(capture["schema"] == CAPTURE_SCHEMA and capture["kind"] == "complete-project-items"
             and capture["replacement_allowed"] is True and capture["pagination_complete"] is True,
             "incomplete_capture")
        need(capture["atomic_source_snapshot"] is False, "unsupported_atomicity_claim")
        source = capture["source"]
        string(expected.project_id, "missing_project_pin", 200)
        need(source["repository"] == expected.repository
             and type(source["repository_database_id"]) is int
             and source["repository_database_id"] == expected.repository_database_id
             and source["owner"]["login"] == expected.owner_login
             and type(source["owner"]["database_id"]) is int
             and source["owner"]["database_id"] == expected.owner_database_id
             and source["project_id"] == expected.project_id == capture["expected_project_id"]
             and type(source["project_number"]) is int
             and source["project_number"] == expected.project_number, "scope_identity_mismatch")
        repository_id = string(source["repository_id"], "invalid_repository_id", 200)
        need(capture["authority"] == {"dispatcher": expected.dispatcher,
                                      "basis": "configured_project_scope", "task_state_writes": False},
             "owner_scope_mismatch")
        started, start_dt = stamp(capture["collection_started_at"])
        finished, finish_dt = stamp(capture["collection_finished_at"])
        need(start_dt <= finish_dt, "invalid_capture_interval")
        rows = capture["items"]
        need(isinstance(rows, list) and len(rows) <= 10000, "invalid_items")
        need(type(capture["reported_total_count"]) is int
             and type(capture["captured_item_count"]) is int
             and capture["reported_total_count"] == capture["captured_item_count"] == len(rows),
             "incomplete_item_count")
        revision = sha(compact({"source": source, "items": sorted(rows, key=lambda x: x["item_id"])}))
        need(capture["source_revision"] == revision
             and capture["source_revision_kind"] == "derived-capture-sha256", "capture_revision_mismatch")
        tasks, unbound, seen = [], [], set()
        counts = dict.fromkeys(("target_repository", "other_repository",
                              "draft_without_repository_binding", "unavailable_content"), 0)
        for row in rows:
            item_id = string(row["item_id"], "invalid_item_id", 200)
            need(item_id not in seen, "duplicate_item")
            seen.add(item_id)
            need(row["project_id"] == expected.project_id and type(row["archived"]) is bool,
                 "item_identity_mismatch")
            item_time, _ = stamp(row["item_updated_at"])
            scope = row["scope"]
            need(scope in counts, "unsupported_item_scope")
            counts[scope] += 1
            status = row["status"]
            if status is None:
                state, status_time, field_id, option_id = None, None, None, None
                status_reason = string(row["status_missing_reason"], "missing_status_reason", 256)
            else:
                state = string(status["name"], "invalid_status_name", 256)
                status_time, _ = stamp(status["updated_at"])
                field_id = string(status["field_id"], "invalid_status_field", 200)
                option_id = string(status["option_id"], "invalid_status_option", 200)
                status_reason = None
            content = row["content"]
            source_observation = {
                "provider": "github-project-v2", "repository_node_id": repository_id,
                "repository_database_id": expected.repository_database_id,
                "owner_login": expected.owner_login, "owner_database_id": expected.owner_database_id,
                "project_id": expected.project_id, "project_number": expected.project_number,
                "project_url": github_url(source["project_url"]),
                "item_id": item_id, "status_field_id": field_id, "status_option_id": option_id,
                "status_updated_at": status_time, "item_updated_at": item_time,
                "archived": row["archived"], "capture_started_at": started,
                "capture_finished_at": finished, "capture_revision": revision,
                "capture_revision_kind": "derived-capture-sha256", "capture_sha256": artifact_hash,
                "task_state_owner_basis": "configured_project_scope", "atomic_source_snapshot": False,
            }
            if scope != "target_repository":
                need(row["state_owner"] is None, "unbound_item_has_owner")
                if scope == "unavailable_content":
                    need(content is None, "redacted_content_mismatch")
                elif scope == "draft_without_repository_binding":
                    need(isinstance(content, dict) and content["kind"] == "DraftIssue", "draft_scope_mismatch")
                else:
                    need(isinstance(content, dict)
                         and content["repository_database_id"] != expected.repository_database_id
                         and content["repository"] != expected.repository
                         and content["repository_id"] != repository_id, "foreign_scope_mismatch")
                # Project identity is known; repository/task binding is explicitly absent.
                source_observation["repository_node_id"] = None
                source_observation["repository_database_id"] = None
                unbound.append({"item_id": item_id, "scope": scope, "task_id": None,
                                "repository": None, "owner": None, "canonical_state": state,
                                "source_observation": source_observation})
                continue
            need(row["state_owner"] == {"name": expected.dispatcher, "basis": "configured_project_scope"},
                 "owner_conflict")
            need(isinstance(content, dict) and content["kind"] in ("Issue", "PullRequest")
                 and content["repository"] == expected.repository
                 and type(content["repository_database_id"]) is int
                 and content["repository_database_id"] == expected.repository_database_id
                 and content["repository_id"] == repository_id, "content_repository_mismatch")
            need(type(content["number"]) is int and content["number"] > 0, "invalid_content_number")
            source_observation.update(content_id=string(content["id"], "invalid_content_id", 200),
                                      content_kind=content["kind"],
                                      content_title=string(content["title"], "invalid_content_title"),
                                      content_state=string(content["state"], "invalid_content_state", 50),
                                      content_url=github_url(content["url"]),
                                      target_branch_basis="configured_project_scope")
            current_sha = None
            is_pr = content["kind"] == "PullRequest"
            if is_pr:
                current_sha = content["head_sha"]
                for value in (current_sha, content["base_sha"]):
                    need(value is None or (isinstance(value, str) and len(value) == 40
                         and all(c in "0123456789abcdef" for c in value)), "invalid_pr_sha")
                source_observation.update(pr_base_sha=content["base_sha"],
                                          pr_base_ref_name=content["base_ref_name"])
            missing = {"execution": "board observation is not an execution receipt",
                       "tested_sha": "board observation supplies no tested revision",
                       "heartbeat_at": "GitHub item updates are not agent heartbeats",
                       "execution_at": "board observation supplies no execution time"}
            if state is None:
                missing["canonical_state"] = status_reason
            if current_sha is None:
                missing["current_sha"] = "no directly observed PR head or qualified issue-to-PR binding"
            tasks.append({
                "task_id": item_id, "repository": expected.repository, "owner": expected.dispatcher,
                "target_branch": expected.target_branch, "tested_sha": None, "current_sha": current_sha,
                "execution": None, "canonical_state": state,
                "pr_number": content["number"] if is_pr else None,
                "card_number": content["number"] if not is_pr else None,
                "collection_at": finished, "source_at": status_time or item_time,
                "heartbeat_at": None, "execution_at": None, "missing_reasons": missing,
                "source_observation": source_observation,
            })
        need(capture["coverage"] == counts, "capture_coverage_mismatch")
        unresolved = counts["draft_without_repository_binding"] + counts["unavailable_content"]
        return {
            "schema": OUTPUT_SCHEMA, "tasks": tasks, "unbound_items": unbound,
            "source": {"kind": "github-project-v2", "repository": expected.repository,
                       "project_id": expected.project_id, "source_observed_at": finished,
                       "capture_started_at": started, "capture_revision": revision,
                       "capture_sha256": artifact_hash, "pagination_complete": True,
                       "repository_binding_complete": unresolved == 0,
                       "health": "partial" if unresolved else "ok", "coverage": counts,
                       "raw_item_count": len(rows), "task_count": len(tasks),
                       "task_state_write_allowed": False,
                       "partial_reason": "repository binding unavailable for some items" if unresolved else None},
        }
    except MappingRejected:
        raise
    except (KeyError, TypeError, ValueError, UnicodeError, RecursionError, AttributeError):
        raise MappingRejected("malformed_capture") from None
