"""Read-time availability of published observations, independent of evidence verdicts."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any


DEFAULT_MAX_AGE_SECONDS = 900
# These source_at fields are successful capture clocks, not artifact mtimes or
# native execution/heartbeat clocks. Historical evidence is deliberately excluded.
OPERATIONAL_CAPTURE_SOURCES = frozenset({
    "canonical_board", "blade_native", "blade_proof_factory",
})


def _clock_state(value: Any, now: datetime, max_age_seconds: int) -> dict[str, Any]:
    result: dict[str, Any] = {
        "observed_at": value if isinstance(value, str) else None,
        "max_age_seconds": max_age_seconds,
        "age_seconds": None,
        "expires_at": None,
    }
    try:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("missing timestamp")
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if stamp.tzinfo is None or stamp.utcoffset() is None:
            raise ValueError("timestamp has no timezone")
        stamp = stamp.astimezone(timezone.utc)
        age = (now - stamp).total_seconds()
        if age < 0:
            return {**result, "state": "unknown", "reason": "timestamp_is_in_the_future"}
        expires_at = stamp + timedelta(seconds=max_age_seconds)
    except (TypeError, ValueError, OverflowError):
        return {**result, "state": "unknown", "reason": "missing_or_invalid_timestamp"}
    return {
        **result,
        "age_seconds": int(age),
        "expires_at": expires_at.isoformat(),
        "state": "expired" if age > max_age_seconds else "fresh",
        "reason": "age_limit_exceeded" if age > max_age_seconds else None,
    }


def assess_freshness(
    snapshot: dict[str, Any] | None,
    status: dict[str, Any] | None,
    *,
    now: datetime | None = None,
    max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS,
) -> dict[str, Any]:
    """Derive a view without rewriting the snapshot, clocks or scientific results.

    A later collection attempt cannot renew a retained snapshot or a cached source
    capture. Missing/future clocks never count as fresh. The policy applies to the
    observation transport, not the age or validity of mathematical evidence.
    """
    if type(max_age_seconds) is not int or not 1 <= max_age_seconds <= 604_800:
        raise ValueError("max_age_seconds must be an integer between 1 and 604800")
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("freshness evaluation requires a timezone-aware clock")
    now = now.astimezone(timezone.utc)
    if snapshot is None:
        snapshot_clock = {"state": "unavailable", "reason": "snapshot_missing_or_invalid",
                          "observed_at": None, "age_seconds": None, "expires_at": None,
                          "max_age_seconds": max_age_seconds}
    else:
        snapshot_clock = _clock_state(snapshot.get("generated_at"), now, max_age_seconds)

    source_clocks: list[dict[str, Any]] = []
    for source in (snapshot or {}).get("sources", []):
        if not isinstance(source, dict) or source.get("namespace") not in OPERATIONAL_CAPTURE_SOURCES:
            continue
        clock = _clock_state(source.get("source_at"), now, max_age_seconds)
        if source.get("health") == "unavailable":
            clock = {**clock, "state": "unavailable", "reason": "source_capture_unavailable"}
        source_clocks.append({"namespace": source["namespace"], "health": source.get("health"),
                              "clock_basis": "source_at", **clock})

    state = snapshot_clock["state"]
    collector_ok = isinstance(status, dict) and status.get("ok") is True
    snapshot_id = (snapshot or {}).get("id")
    status_matches_snapshot = (
        isinstance(snapshot_id, str) and bool(snapshot_id)
        and isinstance(status, dict) and status.get("snapshot_id") == snapshot_id
    )
    if state == "fresh" and (not collector_ok or not status_matches_snapshot
                             or any(s["state"] != "fresh" for s in source_clocks)):
        state = "degraded"
    return {
        "schema": "srif.observation-freshness.v1",
        "evaluated_at": now.isoformat(),
        "snapshot_id": snapshot_id,
        "state": state,
        "observation_ready": state == "fresh",
        "collector_ok": collector_ok,
        "status_matches_snapshot": status_matches_snapshot,
        "snapshot": {"clock_basis": "generated_at", **snapshot_clock},
        "sources": source_clocks,
        "scope": "publication and operational capture age; not evidence validity or native activity",
    }
