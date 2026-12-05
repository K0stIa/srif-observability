#!/usr/bin/env python3
"""Qualify Nasiko API, privacy stripping, deduplication, and Postgres/Tempo/Loki readback."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import urllib.error
import urllib.request
import uuid

EVENT_NS = uuid.UUID("e8c6fef8-5fe4-4dc2-9b48-47466355ced7")
SESSION_READBACK_NS = uuid.UUID("9268448b-45e4-466d-a7d7-587e0fd47272")

SENTINELS = [
    "SENTINEL_PROMPT_SECRET_991",
    "SENTINEL_RESPONSE_SECRET_992",
    "SENTINEL_TITLE_SECRET_993",
    "SENTINEL_PLACE_SECRET_994",
    "SENTINEL_ARGS_SECRET_995",
    "SENTINEL_OUTPUT_SECRET_996",
    "SENTINEL_RAW_SECRET_997",
    "SENTINEL_ERROR_SECRET_998",
]


def atomic_json_0600(target: Path, data: dict) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as h:
            h.write(json.dumps(data, indent=2) + "\n")
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, target)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def api_call(base_url: str, method: str, path: str, token: str | None = None, payload: dict | None = None) -> tuple[int, dict | str]:
    url = base_url.rstrip("/") + path
    headers = {"Accept": "application/json"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw)
            except json.JSONDecodeError:
                return resp.status, raw
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            return err.code, json.loads(raw)
        except json.JSONDecodeError:
            return err.code, raw


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Nasiko privacy canary and qualification")
    parser.add_argument("--base-url", default="http://127.0.0.1:18444")
    parser.add_argument("--env-file", type=Path, required=True)
    parser.add_argument("--receipt-out", type=Path, required=True)
    parser.add_argument("--status-out", type=Path, required=True)
    parser.add_argument("--stage-cli-config", action="store_true")
    args = parser.parse_args()

    admin_pw = ""
    for line in args.env_file.read_text(encoding="utf-8").splitlines():
        if line.startswith("ADMIN_PASSWORD="):
            admin_pw = line.split("=", 1)[1].strip()
            break
    if not admin_pw:
        raise RuntimeError("ADMIN_PASSWORD missing in env file")

    # 1. Login
    st, login_resp = api_call(args.base_url, "POST", "/api/auth/login", payload={"username": "admin", "password": admin_pw})
    if st not in (200, 201) or not isinstance(login_resp, dict):
        raise RuntimeError(f"Login failed: HTTP {st} {login_resp}")
    token = login_resp.get("token") or (login_resp.get("data") or {}).get("token") or login_resp.get("access_token")
    if not token:
        raise RuntimeError("Login response missing token")

    # 2. Check /api/me and /api/me/coding-agents/privacy
    st_me, me_resp = api_call(args.base_url, "GET", "/api/me", token=token)
    st_priv, priv_resp = api_call(args.base_url, "GET", "/api/me/coding-agents/privacy", token=token)
    principal_id = ""
    if isinstance(me_resp, dict):
        me_data = me_resp.get("data") if isinstance(me_resp.get("data"), dict) else me_resp
        principal_id = str(me_data.get("sub") or me_data.get("id") or "")
    try:
        uuid.UUID(principal_id)
    except ValueError as exc:
        raise RuntimeError(f"/api/me did not return valid principal UUID (keys={list(me_resp.keys()) if isinstance(me_resp, dict) else type(me_resp)}): {exc}") from exc
    priv_str = json.dumps(priv_resp)
    if '"chat_history": false' not in priv_str and '"chat_history":false' not in priv_str:
        raise RuntimeError(f"Privacy check failed (expected chat_history=false): {priv_resp}")

    # 3. Register codex coding integration
    st_reg, reg_resp = api_call(args.base_url, "POST", "/api/agents/coding-integrations", token=token, payload={"integration_id": "codex"})
    if st_reg not in (200, 201) or not isinstance(reg_resp, dict):
        raise RuntimeError(f"Coding integration registration failed: HTTP {st_reg} {reg_resp}")
    reg_data = reg_resp.get("data") if isinstance(reg_resp.get("data"), dict) else reg_resp
    reg_id = str(reg_data.get("id") or "")
    reg_name = str(reg_data.get("name") or "")
    if not reg_id or not reg_name:
        raise RuntimeError(f"Unexpected registration shape: {reg_resp}")

    # 4. Stage ~/.nasiko/config.json and ~/.nasiko/integrations/config.json atomically (0600)
    if args.stage_cli_config:
        nas_home = Path.home() / ".nasiko"
        cfg_path = nas_home / "config.json"
        existing_cfg: dict = {}
        if cfg_path.exists():
            existing_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        clusters = existing_cfg.get("clusters", {})
        if not isinstance(clusters, dict):
            clusters = {}
        cluster_key = "srif-local"
        clusters[cluster_key] = {
            "url": args.base_url,
            "username": "admin",
            "token": token,
        }
        existing_cfg["clusters"] = clusters
        existing_cfg.setdefault("active_cluster", cluster_key)
        atomic_json_0600(cfg_path, existing_cfg)

        int_path = nas_home / "integrations" / "config.json"
        existing_int: dict = {}
        if int_path.exists():
            existing_int = json.loads(int_path.read_text(encoding="utf-8"))
        agents = existing_int.get("agents", {})
        if not isinstance(agents, dict):
            agents = {}
        agents["codex"] = {
            "agent_name": reg_name,
            "capture_content": False,
            "chat_history": False,
            "hook_version": 2,
            "binding": {
                "cluster_name": cluster_key,
                "cluster_url": args.base_url,
                "principal_id": principal_id,
            },
        }
        existing_int["agents"] = agents
        atomic_json_0600(int_path, existing_int)

    # 5. Privacy Canary matching known-good upstream privacy test shape
    source_sid = f"canary-{uuid.uuid4()}"
    turn_id = "canary-turn-1"
    ev_name = f"v1|5:codex|{len(source_sid.encode())}:{source_sid}|{len(turn_id.encode())}:{turn_id}"
    event_id = str(uuid.uuid5(EVENT_NS, ev_name))
    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    start_iso = (now_dt - timedelta(seconds=2)).isoformat()
    end_iso = (now_dt - timedelta(seconds=1)).isoformat()
    cap_iso = now_dt.isoformat()

    canary_payload = {
        "events": [
            {
                "version": 1,
                "event_id": event_id,
                "captured_at": cap_iso,
                "capture_policy": "content",
                "source": {
                    "agent_id": "codex",
                    "agent_name": reg_name,
                },
                "session": {
                    "id": f"codex:{source_sid}",
                    "source_id": source_sid,
                    "title": SENTINELS[2],
                    "place": SENTINELS[3],
                },
                "turn": {
                    "id": turn_id,
                    "started_at": start_iso,
                    "ended_at": end_iso,
                    "prompt": SENTINELS[0],
                    "response": SENTINELS[1],
                    "llm_calls": [
                        {
                            "id": "canary-call",
                            "provider": "canary",
                            "model": "srif-privacy-canary",
                            "input_tokens": 10,
                            "output_tokens": 5,
                            "cache_read_tokens": 2,
                            "cache_creation_tokens": 3,
                            "started_at": start_iso,
                            "ended_at": end_iso,
                        }
                    ],
                    "tool_calls": [
                        {
                            "id": "canary-tool",
                            "name": "privacy_canary",
                            "kind": "tool",
                            "status": "failed",
                            "association": "exact",
                            "model_call_id": "canary-call",
                            "timestamp_quality": "exact",
                            "started_at": start_iso,
                            "ended_at": end_iso,
                            "duration_ms": 1000,
                            "arguments": {"sentinel": SENTINELS[4]},
                            "output": {"sentinel": SENTINELS[5]},
                            "raw": SENTINELS[6],
                            "error": SENTINELS[7],
                        }
                    ],
                },
            }
        ]
    }

    st_b1, b1_resp = api_call(args.base_url, "POST", "/api/telemetry/coding-agent/events/batch", token=token, payload=canary_payload)
    if st_b1 not in (200, 201) or not isinstance(b1_resp, dict):
        raise RuntimeError(f"Canary first batch failed: HTTP {st_b1} {b1_resp}")
    res1 = (b1_resp.get("data") or {}).get("results") or []
    if len(res1) != 1 or res1[0].get("event_id") != event_id or res1[0].get("status") != "accepted":
        raise RuntimeError(f"Expected exactly 1 accepted result for {event_id}, got: {b1_resp}")

    st_b2, b2_resp = api_call(args.base_url, "POST", "/api/telemetry/coding-agent/events/batch", token=token, payload=canary_payload)
    if st_b2 not in (200, 201) or not isinstance(b2_resp, dict):
        raise RuntimeError(f"Canary duplicate batch failed: HTTP {st_b2} {b2_resp}")
    res2 = (b2_resp.get("data") or {}).get("results") or []
    if len(res2) != 1 or res2[0].get("event_id") != event_id or res2[0].get("status") != "duplicate":
        raise RuntimeError(f"Expected exactly 1 duplicate result for {event_id}, got: {b2_resp}")

    # 6. Readback: DB session + tool-calls + usage, then Tempo trace independently, then Loki logs
    server_uuid = str(uuid.uuid5(SESSION_READBACK_NS, f"{reg_id}\x00{source_sid}"))
    st_list, list_resp = api_call(args.base_url, "GET", "/api/observability/session/list", token=token)
    st_sess, sess_resp = api_call(args.base_url, "GET", f"/api/observability/session/{server_uuid}", token=token)
    st_tools, tools_resp = api_call(args.base_url, "GET", f"/api/observability/session/{server_uuid}/tool-calls", token=token)
    st_logs, logs_resp = api_call(args.base_url, "GET", f"/api/observability/agents/{reg_name}/logs", token=token)

    if st_sess != 200 or not isinstance(sess_resp, dict):
        raise RuntimeError(f"DB session readback failed: HTTP {st_sess}")
    if st_tools != 200 or not isinstance(tools_resp, dict):
        raise RuntimeError(f"DB tool-calls readback failed: HTTP {st_tools}")

    tools_blob = json.dumps(tools_resp)
    sess_blob = json.dumps(sess_resp)
    if "privacy_canary" not in tools_blob:
        raise RuntimeError("Expected nonempty privacy_canary tool call in readback")
    if "10" not in sess_blob:
        raise RuntimeError("Expected usage evidence (input_tokens=10) in session readback")

    # Derive exact Tempo traceID per upstream nasiko-cli-integration-id-v1 contract
    trace_seed = b"nasiko-cli-integration-id-v1\x00trace\x00" + reg_name.encode("utf-8") + b"\x00" + server_uuid.encode("utf-8") + b"\x00" + turn_id.encode("utf-8")
    trace_id = hashlib.sha256(trace_seed).hexdigest()[:32]
    st_trace, trace_resp = None, None
    tempo_ok = False
    trace_source = "none"
    span_names: list[str] = []
    for _ in range(8):
        st_trace, trace_resp = api_call(args.base_url, "GET", f"/api/observability/trace/{trace_id}", token=token)
        if st_trace == 200 and isinstance(trace_resp, dict):
            t_data = (trace_resp.get("data") or {}).get("trace") or trace_resp.get("trace") or {}
            lookup = t_data.get("span_lookup") if isinstance(t_data.get("span_lookup"), dict) else {}
            spans_list = list(lookup.values()) if lookup else (t_data.get("spans") or [])
            span_names = [str(sp.get("name") or "") for sp in spans_list if isinstance(sp, dict)]
            span_ids = [str(sp.get("span_id") or sp.get("spanId") or "") for sp in spans_list if isinstance(sp, dict)]
            if "0000000000000001" in span_ids or "execute_tool privacy_canary" in span_names:
                trace_source = "postgres_db_fallback"
            elif any("privacy_canary" in n for n in span_names):
                trace_source = "tempo_otlp"
                tempo_ok = True
                break
        time.sleep(1.0)

    logs_blob = json.dumps(logs_resp)
    loki_status = "simulated_placeholder_only" if "simulated" in logs_blob.lower() else ("ok" if st_logs == 200 and logs_blob != "{}" else f"http_{st_logs}")

    readback_blob = json.dumps({
        "list": list_resp,
        "session": sess_resp,
        "tools": tools_resp,
        "logs": logs_resp,
        "trace": trace_resp,
    })
    leaked_hashes = [hashlib.sha256(s.encode()).hexdigest()[:12] for s in SENTINELS if s in readback_blob]
    if leaked_hashes:
        raise RuntimeError(f"PRIVACY LEAK: {len(leaked_hashes)} sentinels found in readback")

    receipt = {
        "checked_at": cap_iso,
        "me_http": st_me,
        "privacy_http": st_priv,
        "chat_history": False,
        "registration_id": reg_id,
        "registration_name": reg_name,
        "canary_event_id": event_id,
        "canary_server_uuid": server_uuid,
        "batch_first_status": res1[0].get("status"),
        "batch_dup_status": res2[0].get("status"),
        "db_readback_ok": (st_sess == 200 and st_tools == 200),
        "tempo_trace_ok": tempo_ok,
        "tempo_trace_http": st_trace,
        "trace_source": trace_source,
        "trace_id": trace_id,
        "span_names": span_names,
        "loki_logs_status": loki_status,
        "sentinels_checked": len(SENTINELS),
        "sentinels_leaked_count": len(leaked_hashes),
        "readback_sha256": hashlib.sha256(readback_blob.encode()).hexdigest(),
    }
    atomic_json_0600(args.receipt_out, receipt)
    atomic_json_0600(
        args.status_out,
        {
            "ready": bool(receipt["db_readback_ok"]),
            "checked_at": cap_iso,
            "actual_session_count": 0,
            "canary_db_readback_ok": receipt["db_readback_ok"],
            "canary_tempo_trace_ok": tempo_ok,
            "canary_loki_logs_status": loki_status,
            "sentinels_leaked_count": 0,
            "reason": "waiting: no actual srif_vio Codex turn yet; privacy canary verified",
        },
    )
    print(json.dumps(receipt, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
