"""SRIF Home HTML renderer with strict XSS escaping and URL allowlist."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .contracts import EvidenceLane, Snapshot


LANE_TITLES = {
    EvidenceLane.MATH_PROOF.value: "1. Mathematical Model Proof",
    EvidenceLane.IMPL_CORRESPONDENCE.value: "2. Implementation Correspondence",
    EvidenceLane.NUMERICAL_VERIFICATION.value: "3. Numerical Verification",
    EvidenceLane.TRAJECTORY_QUALITY.value: "4. Trajectory Quality",
}


def _esc(val: Any) -> str:
    if val is None:
        return "null"
    return html.escape(str(val), quote=True)


def _safe_url(url: str | None) -> str | None:
    if not url:
        return None
    parsed = urlparse(url)
    if parsed.scheme in {"https", "http"} and parsed.netloc:
        return html.escape(url, quote=True)
    return None


def _render_frozen_drilldown(
    frozen_projection: dict[str, Any] | None,
    c000_receipt: dict[str, Any] | None = None,
) -> str:
    if not frozen_projection:
        return ""
    fams = frozen_projection.get("families", {})
    cov = frozen_projection.get("coverage", {})
    fixed = fams.get("fixed_camera", {})
    model_ab = fams.get("model_profile_ab", {})
    c000 = fams.get("c000", {})
    c001 = fams.get("c001", {})

    fixed_rows: list[str] = []
    for rep in fixed.get("replays", []):
        r_idx = rep.get("replay_index")
        bind = rep.get("binding", {}).get("values", {})
        b_sha = str(bind.get("base_sha") or "")[:10]
        h_sha = str(bind.get("head_sha") or "")[:10]
        for sp in rep.get("sequence_pairs", []):
            seq = sp.get("sequence")
            loc = sp.get("sequence_locator", {}).get("json_pointer", "")
            for arm_entry in sp.get("arms", []):
                arm = arm_entry.get("arm")
                obs = arm_entry.get("observations", {}).get("values", {})
                m = obs.get("metrics", {})
                fixed_rows.append(
                    "<tr>"
                    f"<td><code>R{r_idx}</code></td>"
                    f"<td><code>{_esc(seq)}</code></td>"
                    f"<td><code>{_esc(arm)}</code></td>"
                    f"<td><code>{_esc(m.get('ate_m'))}</code></td>"
                    f"<td><code>{_esc(m.get('rpe_m'))}</code></td>"
                    f"<td><code>{_esc(m.get('rpe_deg'))}</code></td>"
                    f"<td><code>{_esc(obs.get('initialization_latency_s'))}</code></td>"
                    f"<td><code>{_esc(obs.get('missing_ticks'))}</code></td>"
                    f"<td><code>{_esc(b_sha)}..{_esc(h_sha)}</code></td>"
                    f"<td><code>{_esc(loc)}</code></td>"
                    "</tr>"
                )

    ab_rows: list[str] = []
    ab_bind = model_ab.get("binding", {}).get("values", {})
    ab_srif = ((ab_bind.get("build") or {}).get("package_revisions") or {}).get("srif_vio", "")
    for res in model_ab.get("results", []):
        val = res.get("value", {})
        m = val.get("metrics", {})
        ab_rows.append(
            "<tr>"
            f"<td><code>{_esc(val.get('sequence'))}</code></td>"
            f"<td><code>{_esc(m.get('ate_m') or m.get('se3_ate_m'))}</code></td>"
            f"<td><code>{_esc(m.get('yaw_ate_deg'))}</code></td>"
            f"<td><code>{_esc(m.get('rpe_1s_m') or m.get('rpe_m'))}</code></td>"
            f"<td><code>{_esc(str(ab_srif)[:12])}</code></td>"
            f"<td><code>{_esc(res.get('json_pointer'))}</code></td>"
            "</tr>"
        )

    c000_blobs_by_job: dict[str, list[tuple[str, str]]] = {}
    if isinstance(c000_receipt, dict):
        for art in c000_receipt.get("artifacts", []):
            if isinstance(art, dict) and art.get("verified") is True:
                jid = str(art.get("job_id") or "")
                sha = str(art.get("observed_sha256") or "")
                fname = Path(str(art.get("path") or "")).name
                if jid and sha:
                    c000_blobs_by_job.setdefault(jid, []).append((fname, sha))

    c000_rows: list[str] = []
    for batch in c000.get("batches", []):
        bid = batch.get("binding", {}).get("values", {}).get("batch_id")
        for job in batch.get("jobs", []):
            jv = job.get("values", {})
            meta = jv.get("meta", {})
            ate = jv.get("ate", {})
            jid = str(jv.get("job_id") or "")
            job_links = c000_blobs_by_job.get(jid, [])
            links_html = " ".join(
                f'<a href="/c000-blob/{_esc(sha)}">{_esc(fn)}</a>' for fn, sha in job_links[:4]
            ) or "-"
            if len(job_links) > 4:
                links_html += f" (+{len(job_links) - 4})"
            c000_rows.append(
                "<tr>"
                f"<td><code>{_esc(bid)}</code></td>"
                f"<td><code>{_esc(jid)}</code></td>"
                f"<td><code>{_esc(jv.get('source_variant'))}</code></td>"
                f"<td><code>{_esc(meta.get('seq'))}</code></td>"
                f"<td><code>{_esc(jv.get('success'))}</code></td>"
                f"<td><code>{_esc(ate.get('rmse'))}</code></td>"
                f"<td><code>{_esc(ate.get('matched'))}/{_esc(ate.get('total'))}</code></td>"
                f"<td>{links_html}</td>"
                f"<td><code>{_esc(job.get('json_pointer'))}</code></td>"
                "</tr>"
            )

    c001_rows: list[str] = []
    for cell in c001.get("cells", []):
        ev = cell.get("reported_evaluation", {})
        val = ev.get("value", {})
        c001_rows.append(
            "<tr>"
            f"<td><code>{_esc(val.get('cell'))}</code></td>"
            f"<td><code>{_esc(cell.get('precision_label'))}</code></td>"
            f"<td><code>{_esc(val.get('candidate_mean'))}</code></td>"
            f"<td><code>{_esc(val.get('comparator_mean'))}</code></td>"
            f"<td><code>{_esc(val.get('difference_candidate_minus_comparator'))}</code></td>"
            f"<td><code>[{_esc(val.get('lower_confidence_bound'))}, {_esc(val.get('upper_confidence_bound'))}]</code></td>"
            f"<td><code>{_esc(ev.get('json_pointer'))}</code></td>"
            "</tr>"
        )

    return f"""
  <h2>Frozen 33-File Archive Drilldown</h2>
  <p class="muted">
    Full JSON: <a href="/frozen-projection.json">/frozen-projection.json</a> |
    <a href="/frozen-receipt.json">/frozen-receipt.json</a> |
    <a href="/c000-receipt.json">/c000-receipt.json</a> |
    Identities: <code>{_esc(cov.get('artifact_identities'))}</code> |
    Fixed-Camera Arms: <code>{len(fixed_rows)}</code> |
    Model-AB Sequences: <code>{len(ab_rows)}</code> |
    C000 Jobs: <code>{len(c000_rows)}</code> |
    C001 Cells: <code>{len(c001_rows)}</code>
  </p>

  <h3>Fixed-Camera EuRoC Reference ({len(fixed_rows)} Arm Measurements)</h3>
  <table>
    <thead><tr><th>Replay</th><th>Seq</th><th>Arm</th><th>ATE (m)</th><th>RPE (m)</th><th>RPE (deg)</th><th>Init (s)</th><th>Missing</th><th>Base..Head</th><th>Locator</th></tr></thead>
    <tbody>{''.join(fixed_rows)}</tbody>
  </table>

  <h3>Model-Profile-AB ({len(ab_rows)} Sequences; Separate Profile)</h3>
  <table>
    <thead><tr><th>Sequence</th><th>ATE (m)</th><th>Yaw ATE (deg)</th><th>1s RPE (m)</th><th>srif_vio SHA</th><th>Locator</th></tr></thead>
    <tbody>{''.join(ab_rows)}</tbody>
  </table>

  <h3>C001 ATE_LOOK_1 ({len(c001_rows)} Cells; authorization=not-assessed)</h3>
  <table>
    <thead><tr><th>Cell</th><th>Precision</th><th>Candidate</th><th>Comparator</th><th>Diff</th><th>Bounds</th><th>Locator</th></tr></thead>
    <tbody>{''.join(c001_rows)}</tbody>
  </table>

  <h3>C000 Compiled Evidence ({len(c000_rows)} Jobs; C000_REPLAY_ONLY, authorizing=False)</h3>
  <table>
    <thead><tr><th>Batch</th><th>Job ID</th><th>Variant</th><th>Seq</th><th>Success</th><th>ATE RMSE</th><th>Matched/Total</th><th>Originals</th><th>Locator</th></tr></thead>
    <tbody>{''.join(c000_rows)}</tbody>
  </table>
"""


def _render_github_history(snapshot_dict: dict[str, Any]) -> str:
    recs = snapshot_dict.get("historical_receipts") or []
    sources = snapshot_dict.get("sources") or []
    gh_src = next((s for s in sources if isinstance(s, dict) and s.get("namespace") == "github_history"), None)
    if not recs and not gh_src:
        return ""
    rows: list[str] = []
    for rec in recs:
        if not isinstance(rec, dict):
            continue
        ts = rec.get("timestamps") or {}
        url = _safe_url(rec.get("source_url"))
        link_cell = f'<a href="{url}">{_esc(rec.get("receipt_id"))}</a>' if url else _esc(rec.get("receipt_id"))
        rows.append(
            "<tr>"
            f"<td>{link_cell}</td>"
            f"<td><code>{_esc(rec.get('record_type'))}</code> / <code>{_esc(rec.get('role'))}</code></td>"
            f"<td><code>{_esc(rec.get('author'))}</code></td>"
            f"<td><code>{_esc(ts.get('source_at'))}</code></td>"
            f"<td><code>{_esc(str(rec.get('body_sha256') or '')[:12])}</code> ({_esc(rec.get('body_byte_length'))}B)</td>"
            f"<td><span class=\"pill {_esc(rec.get('provenance'))}\">{_esc(rec.get('provenance'))}</span></td>"
            f"<td>{_esc(rec.get('note') or '-')}</td>"
            "</tr>"
        )
    if not rows:
        rows.append('<tr><td colspan="7" class="muted">No verified historical receipts.</td></tr>')
    src_health = _esc((gh_src or {}).get("health") or "unknown")
    src_reason = _esc((gh_src or {}).get("reason") or "none")
    return f"""
  <h2>Historical Receipts (GitHub Issue #147 / PR #149)</h2>
  <p class="muted">
    Source Health: <span class="pill {src_health}">{src_health}</span> |
    Reason: <code>{src_reason}</code> |
    These historical receipts supply no native heartbeat or execution time. Current canonical state appears in the board table;
    docs path: <code>docs/super-board/runs/issue-147-qa-v9</code>.
  </p>
  <table>
    <thead><tr><th>Comment ID</th><th>Type / Role</th><th>Author</th><th>Source Time</th><th>Body SHA256 (Bytes)</th><th>Provenance</th><th>Note</th></tr></thead>
    <tbody>{''.join(rows)}</tbody>
  </table>
"""


def _render_proof_runtime(snapshot_dict: dict[str, Any]) -> str:
    records = [row for row in snapshot_dict.get("runtime_records", [])
               if isinstance(row, dict) and row.get("namespace") == "blade_proof_factory"]
    source = next((row for row in snapshot_dict.get("sources", [])
                   if isinstance(row, dict) and row.get("namespace") == "blade_proof_factory"), None)
    if not records and source is None:
        return ""

    def fields(values: dict[str, Any], names: tuple[str, ...]) -> str:
        return "<br>".join(f"{_esc(key)}=<code>{_esc(values.get(key))}</code>" for key in names)

    rows = []
    for record in records:
        receipts = record.get("reported_receipts") or {}
        queue = receipts.get("queue_result") or {}
        review = receipts.get("review") or {}
        replay = review.get("replay") or {}
        completion = receipts.get("completion") or {}
        github = completion.get("github") or {}
        obs = record.get("source_observation") or {}
        times = record.get("timestamps") or {}
        artifacts = "".join(
            f"<li><code>{_esc(artifact.get('name'))}</code>: {_esc(artifact.get('bytes'))} bytes; "
            f"SHA256 <code>{_esc(artifact.get('sha256'))}</code></li>"
            for artifact in record.get("artifacts", []) if isinstance(artifact, dict)
        )
        bindings = "<br>".join(
            f"{_esc(key)}=<code>{_esc(value)}</code>"
            for key, value in (record.get("byte_bindings") or {}).items()
        )
        binding_basis = _esc((record.get("byte_binding_basis") or {}).get("review_binding_sha256_matches"))
        review_details = fields(review, ("issue", "base_sha", "head_sha", "run_id", "conversation_id", "model",
                                         "binding_sha256", "dossier_sha256", "ticket_sha256"))
        replay_details = fields(replay, ("base_sha", "head_sha", "run_id", "checkout_clean", "checker_sha256",
                                         "log_name", "log_sha256", "mathlib_sha", "lean_version", "lean_jobs"))
        completion_details = fields(completion, ("issue", "base_sha", "head_sha", "linear_state_id", "integration_head"))
        github_details = fields(github, ("pr_url", "merge_sha", "remote_head"))
        rows.append(
            "<tr>"
            f"<td><strong>{_esc(record.get('task_id'))}</strong><br><code>{_esc(record.get('task_domain'))}</code>"
            f"<br>Host: {_esc(obs.get('host'))}<br>Captured: <code>{_esc(times.get('collection_at'))}</code>"
            f"<br><small>{_esc((record.get('missing_reasons') or {}).get('retained') or '')}</small>"
            f"<br><small>Native execution / heartbeat: {_esc(times.get('execution_at'))} / {_esc(times.get('heartbeat_at'))}</small></td>"
            f"<td>status=<code>{_esc(queue.get('status'))}</code><br>exit_code=<code>{_esc(queue.get('exit_code'))}</code>"
            f"<br>Queue attempt: <code>{_esc(queue.get('last_attempt_at'))}</code>"
            f"<details><summary>Queue context</summary>{fields(queue, ('base_sha', 'head_sha', 'last_attempt_epoch', 'ref', 'workspace_relative', 'review_relative_path'))}</details></td>"
            f"<td>Review execution=<code>{_esc(review.get('execution_status'))}</code>"
            f"<br>Review verdict=<code>{_esc(review.get('verdict'))}</code>"
            f"<br>Replay status=<code>{_esc(replay.get('status'))}</code>; exit_code=<code>{_esc(replay.get('exit_code'))}</code>"
            f"<details><summary>Reported review / replay identities</summary>{review_details}<hr>{replay_details}</details></td>"
            f"<td>Completion=<code>{_esc(completion.get('status'))}</code>"
            f"<br>GitHub=<code>{_esc(github.get('status'))}</code>"
            f"<details><summary>Reported completion context</summary>{completion_details}<hr>{github_details}</details></td>"
            f"<td>Binding comparison status=<code>{_esc(record.get('byte_binding_status'))}</code>"
            f"<details><summary>Comparison bases and artifact digests</summary>{bindings}"
            f"<br>Canonical binding basis: <code>{binding_basis}</code><ul>{artifacts}</ul>"
            f"Capture SHA256: <code>{_esc(obs.get('capture_sha256'))}</code></details></td>"
            "</tr>"
        )
    if not rows:
        rows.append('<tr><td colspan="5" class="muted">No proof-factory runtime records observed.</td></tr>')
    return f"""
  <h2>Proof Factory Runtime (Linear proof tasks)</h2>
  <p class="muted">Source health: {_esc((source or {}).get('health'))}. {_esc((source or {}).get('reason'))}
    Queue, review, replay, completion and GitHub statuses are reported independently. Queue attempt time is not a native execution clock.
    Identity checks, canonical semantic binding recomputation and artifact-byte digests are shown separately.
    These runtime records add no scientific verdict or canonical task-state transition.</p>
  <table>
    <thead><tr><th>Task / source</th><th>Queue reported</th><th>Review / replay reported</th><th>Completion reported</th><th>Byte comparisons</th></tr></thead>
    <tbody>{''.join(rows)}</tbody>
  </table>
"""


def render_dashboard_html(
    snapshot_dict: dict[str, Any],
    status_dict: dict[str, Any] | None = None,
    frozen_projection: dict[str, Any] | None = None,
    c000_receipt: dict[str, Any] | None = None,
) -> str:
    """Render SRIF Home from preserved observations and optional read-time status."""
    profile = snapshot_dict.get("profile", {})
    sources = snapshot_dict.get("sources", [])
    tasks = snapshot_dict.get("tasks", [])
    sessions = snapshot_dict.get("sessions", [])
    assessments = snapshot_dict.get("assessments", [])
    links = snapshot_dict.get("links", {})
    status_dict = status_dict or {}
    freshness = status_dict.get("freshness") or {}
    source_freshness = {
        row["namespace"]: row for row in freshness.get("sources", [])
        if isinstance(row, dict) and isinstance(row.get("namespace"), str)
    }

    nasiko_url = _safe_url(links.get("nasiko"))
    ecc_url = _safe_url(links.get("ecc"))
    openhands_url = _safe_url(links.get("openhands"))

    nav_links = []
    if nasiko_url:
        nav_links.append(f'<a class="btn" href="{nasiko_url}" rel="noopener noreferrer">Nasiko Analytics (8444)</a>')
    if ecc_url:
        nav_links.append(f'<a class="btn" href="{ecc_url}" rel="noopener noreferrer">ECC Control Pane (8445)</a>')
    if openhands_url:
        nav_links.append(f'<a class="btn secondary" href="{openhands_url}" rel="noopener noreferrer">OpenHands Review (443)</a>')

    source_rows = []
    for src in sources:
        health = _esc(src.get("health"))
        capture = source_freshness.get(src.get("namespace"))
        capture_cell = "Not an operational capture clock"
        if capture:
            capture_state = _esc(capture.get("state"))
            capture_age = capture.get("age_seconds")
            capture_cell = (
                f'<span class="pill {capture_state}">{capture_state}</span> '
                f'{_esc(str(capture_age) + "s" if capture_age is not None else "age unknown")}'
                f'<br><small>{_esc(capture.get("reason") or "capture age within limit")}</small>'
            )
        source_rows.append(
            "<tr>"
            f"<td><code>{_esc(src.get('namespace'))}</code></td>"
            f"<td><span class=\"pill {health}\">{health}</span></td>"
            f"<td>{_esc(src.get('record_count'))}</td>"
            f"<td><code>{_esc(src.get('source_at'))}</code></td>"
            f"<td>{capture_cell}</td>"
            f"<td>{_esc(src.get('reason') or '-')}</td>"
            "</tr>"
        )

    task_rows = []
    for t in tasks:
        observation = t.get("source_observation") or {}
        title = observation.get("content_title") or t.get("task_id")
        label = f"#{t['card_number']} {title}" if t.get("card_number") is not None else title
        url = _safe_url(observation.get("content_url"))
        task_label = f'<a href="{url}">{_esc(label)}</a>' if url else _esc(label)
        tested = _esc((t.get("tested_sha") or "")[:12] or "null")
        curr = _esc((t.get("current_sha") or "")[:12] or "null")
        app = _esc(t.get("applicability"))
        task_rows.append(
            "<tr>"
            f"<td><strong>{task_label}</strong><br><small><code>{_esc(t.get('task_id'))}</code></small></td>"
            f"<td><code>{_esc(t.get('canonical_state') if t.get('canonical_state') is not None else 'unknown')}</code></td>"
            f"<td><span class=\"pill {_esc(t.get('execution'))}\">{_esc(t.get('execution'))}</span></td>"
            f"<td><span class=\"pill {app}\">{app}</span></td>"
            f"<td><code>{tested}</code> vs <code>{curr}</code></td>"
            f"<td>{_esc(t.get('owner'))}</td>"
            "</tr>"
        )
    if not task_rows:
        task_rows.append('<tr><td colspan="6" class="muted">No canonical tasks recorded.</td></tr>')

    session_rows = []
    task_by_id = {t.get("task_id"): t for t in tasks if isinstance(t, dict)}
    for s in sessions:
        ts = s.get("timestamps") or {}
        ts_str = f"start={ts.get('source_at') or 'null'}, end={ts.get('execution_at') or 'null'}"
        note_text = s.get("note") or s.get("link_reason") or "-"
        session_task = task_by_id.get(s.get("task_id")) if s.get("linked") else None
        task_link = "unlinked"
        if session_task:
            task_observation = session_task.get("source_observation") or {}
            task_title = task_observation.get("content_title") or session_task.get("task_id")
            task_url = _safe_url(task_observation.get("content_url"))
            task_label = _esc(task_title)
            if task_url:
                task_label = f'<a href="{task_url}">{task_label}</a>'
            task_state = session_task.get("canonical_state")
            task_link = f'{task_label}<br><small>Canonical: {_esc(task_state if task_state is not None else "unknown")}</small>'
        session_identity = "; ".join(
            f"{key}={s[key]}" for key in ("host", "role", "run_id", "base_sha") if s.get(key)
        )
        capture_host = (s.get("source_observation") or {}).get("capture_host")
        if capture_host and capture_host != s.get("host"):
            session_identity += f"; capture_host={capture_host} (host is first observation)"
        if session_identity:
            note_text = session_identity + "; " + note_text
        native_usage = (s.get("source_observation") or {}).get("native_usage")
        if isinstance(native_usage, dict):
            usage_text = ", ".join(
                f"{key}={native_usage[key]}" for key in (
                    "input_tokens", "cached_input_tokens", "cache_write_input_tokens",
                    "output_tokens", "reasoning_output_tokens", "total_tokens",
                ) if native_usage.get(key) is not None
            ) or "unavailable"
            note_text += "; native turn usage: " + usage_text
        missing_clocks = ts.get("missing_reasons") or {}
        if missing_clocks:
            note_text += "; " + "; ".join(str(value) for value in missing_clocks.values())
        session_rows.append(
            "<tr>"
            f"<td><code>{_esc(s.get('session_id'))}</code></td>"
            f"<td><code>{_esc(s.get('source_kind'))}</code></td>"
            f"<td>{task_link}</td>"
            f"<td><span class=\"pill {_esc(s.get('execution'))}\">{_esc(s.get('execution'))}</span></td>"
            f"<td>{_esc(note_text)} <span class=\"muted\">({ _esc(ts_str) })</span></td>"
            "</tr>"
        )
    if not session_rows:
        session_rows.append('<tr><td colspan="5" class="muted">No scoped agent sessions observed (waiting).</td></tr>')

    lane_cards = []
    for a in assessments:
        lane_key = str(a.get("lane", ""))
        title = LANE_TITLES.get(lane_key, _esc(lane_key))
        verdict = _esc(a.get("verdict") or "null")
        app = _esc(a.get("applicability"))
        prov = _esc(a.get("provenance"))
        assumptions = ", ".join(_esc(x) for x in (a.get("assumptions") or [])) or "none"
        gaps = ", ".join(_esc(x) for x in (a.get("correspondence_gaps") or [])) or "none"
        lane_cards.append(
            '<div class="card">'
            f"<h3>{title}</h3>"
            f"<p><strong>Verdict:</strong> <span class=\"pill {verdict}\">{verdict}</span> "
            f"<strong>Applicability:</strong> <span class=\"pill {app}\">{app}</span> "
            f"<strong>Provenance:</strong> <span class=\"pill {prov}\">{prov}</span></p>"
            f"<p><strong>Checker:</strong> <code>{_esc(a.get('checker'))}</code> | "
            f"<strong>Scope:</strong> {_esc(a.get('scope') or a.get('reason') or '-')}</p>"
            f"<p><strong>Assumptions:</strong> {assumptions}</p>"
            f"<p><strong>Correspondence Gaps:</strong> {gaps}</p>"
            "</div>"
        )

    staged = profile.get("staged_revisions", {})
    status_ok = status_dict.get("ok", True)
    status_banner = (
        '<div class="banner">Last collection completed. Source availability and capture age are shown separately.</div>'
        if status_ok
        else f'<div class="banner warn">Collector degraded (retained last good snapshot): {_esc(status_dict.get("error"))}</div>'
    )
    freshness_state = freshness.get("state", "unknown")
    freshness_messages = {
        "fresh": "Published observations and operational capture clocks are within the age limit.",
        "expired": "Snapshot expired. Displayed rows are retained observations; current task or agent state is not established.",
        "unknown": "Snapshot age is unknown. A missing, invalid or future timestamp cannot establish current state.",
        "unavailable": "Snapshot unavailable. Current task or agent state is not established.",
        "degraded": "Observation availability is degraded. A collector failure, mismatched publication status or stale/unavailable source prevents a current-state claim.",
    }
    freshness_message = freshness_messages.get(freshness_state, freshness_messages["unknown"])
    freshness_banner = (
        f'<div class="banner {"ok" if freshness.get("observation_ready") else "warn"}" role="status">'
        f'<strong>Observation state: {_esc(freshness_state)}.</strong> {_esc(freshness_message)} '
        f'Checked: <code>{_esc(freshness.get("evaluated_at"))}</code>. '
        '<a href="/freshness.json">Age details</a>. Evidence verdicts and native execution clocks are unchanged.</div>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="60">
<title>SRIF Observability Home</title>
<style>
  :root {{ --bg:#0f172a; --card:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --warn:#f59e0b; --bad:#ef4444; --border:#334155; }}
  body {{ font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 24px; line-height: 1.5; }}
  .wrap {{ max-width: 1200px; margin: 0 auto; }}
  header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 20px; }}
  h1 {{ margin: 0; font-size: 1.5rem; }}
  h2 {{ font-size: 1.15rem; margin-top: 28px; border-left: 3px solid var(--accent); padding-left: 10px; }}
  h3 {{ margin-top: 0; font-size: 1rem; color: var(--accent); }}
  .nav {{ display: flex; flex-wrap: wrap; gap: 10px; }}
  .btn {{ background: var(--accent); color: #0f172a; padding: 8px 14px; border-radius: 6px; text-decoration: none; font-weight: 600; font-size: 0.9rem; }}
  .btn.secondary {{ background: #334155; color: var(--text); }}
  .banner {{ padding: 10px 14px; border-radius: 6px; margin-bottom: 18px; font-size: 0.9rem; }}
  .banner.ok {{ background: rgba(34,197,94,0.12); border: 1px solid var(--ok); }}
  .banner.warn {{ background: rgba(245,158,11,0.12); border: 1px solid var(--warn); }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 14px; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 14px; }}
  table {{ width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; font-size: 0.9rem; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid var(--border); text-align: left; }}
  th {{ background: #162032; color: var(--muted); font-weight: 600; }}
  code {{ font-family: ui-monospace, SFMono-Regular, monospace; font-size: 0.85em; }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.78rem; font-weight: 600; background: #334155; }}
  .pill.ok, .pill.fresh, .pill.completed, .pill.current, .pill.verified, .pill.VERIFIED {{ background: rgba(34,197,94,0.2); color: #86efac; }}
  .pill.partial, .pill.historical, .pill.stale, .pill.expired, .pill.unknown, .pill.INCONCLUSIVE, .pill.unverified {{ background: rgba(245,158,11,0.2); color: #fde68a; }}
  .pill.unavailable, .pill.failed, .pill.NOT_VERIFIED, .pill.conflicting {{ background: rgba(239,68,68,0.2); color: #fca5a5; }}
  .muted {{ color: var(--muted); }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>SRIF VIO Observability Home</h1>
      <div class="muted">
        Repo: <code>{_esc(profile.get('repository'))}</code> |
        Target: <code>{_esc(profile.get('target_branch'))}</code> |
        Current Branch/SHA: <code>{_esc(profile.get('current_branch'))}</code> @ <code>{_esc((profile.get('current_sha') or '')[:12] or 'null')}</code>
      </div>
    </div>
    <nav class="nav">{''.join(nav_links)}</nav>
  </header>

  {freshness_banner}
  {status_banner}

  <div class="grid">
    <div class="card">
      <h3>Snapshot Metadata</h3>
      <p><strong>ID:</strong> <code>{_esc(snapshot_dict.get('id'))}</code></p>
      <p><strong>Generated:</strong> <code>{_esc(snapshot_dict.get('generated_at'))}</code></p>
      <p><strong>Publication age:</strong> {_esc((freshness.get('snapshot') or {}).get('age_seconds'))} seconds |
        <strong>Age limit:</strong> {_esc((freshness.get('snapshot') or {}).get('max_age_seconds'))} seconds</p>
      <p><strong>Infra Commit:</strong> <code>{_esc((snapshot_dict.get('infra_commit') or '')[:12] or 'null')}</code></p>
    </div>
    <div class="card">
      <h3>Staged RC-003 Revisions</h3>
      <p><strong>Board:</strong> <code>{_esc((staged.get('board_revision') or '')[:12] or 'null')}</code></p>
      <p><strong>Dispatch:</strong> <code>{_esc((staged.get('dispatch_revision') or '')[:12] or 'null')}</code></p>
      <p><strong>Code:</strong> <code>{_esc((staged.get('code_revision') or '')[:12] or 'null')}</code></p>
    </div>
    <div class="card">
      <h3>Policy &amp; Scope</h3>
      <p><strong>Auto on Prod:</strong> <code>{_esc(profile.get('allow_auto_on_production'))}</code></p>
      <p><strong>Mode:</strong> Strictly Read-Only (no dispatch/merge/write)</p>
    </div>
  </div>

  <h2>Four Independent Evidence Lanes</h2>
  <div class="grid">{''.join(lane_cards)}</div>

  <h2>Canonical Task State (Dispatcher Records Only)</h2>
  <table>
    <thead><tr><th>Task</th><th>Canonical State</th><th>Execution</th><th>Applicability</th><th>Tested vs Current SHA</th><th>Owner</th></tr></thead>
    <tbody>{''.join(task_rows)}</tbody>
  </table>

  <h2>Agent Session State (Scoped Auxiliary View)</h2>
  <table>
    <thead><tr><th>Session ID</th><th>Source Kind</th><th>Task Link</th><th>Execution</th><th>Note / Link Reason</th></tr></thead>
    <tbody>{''.join(session_rows)}</tbody>
  </table>

  <h2>Source Health</h2>
  <p class="muted">Operational age uses the successful source capture timestamp, not the latest collection attempt.
    Capture age is not a native execution or heartbeat clock. Historical evidence timestamps do not expire scientific conclusions.</p>
  <table>
    <thead><tr><th>Namespace</th><th>Health</th><th>Records</th><th>Source Timestamp</th><th>Capture Age</th><th>Reason</th></tr></thead>
    <tbody>{''.join(source_rows)}</tbody>
  </table>
  {_render_frozen_drilldown(frozen_projection, c000_receipt)}
  {_render_github_history(snapshot_dict)}
  {_render_proof_runtime(snapshot_dict)}
</div>
</body>
</html>
"""

