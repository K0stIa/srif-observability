#!/usr/bin/env python3
"""Collect read-only observations and atomically publish snapshot + static HTML."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from srif_obs.collectors import CollectorConfig, collect_snapshot, utc_now_iso
from srif_obs.blade_observation import project_blade_sessions_to_ecc_db
from srif_obs.dashboard import render_dashboard_html
from srif_obs.publisher import SnapshotPublisher


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect and publish SRIF observability snapshot")
    parser.add_argument("--config", type=Path, required=True, help="Path to private host config JSON")
    parser.add_argument("--publish-dir", type=Path, required=True, help="Output dir for snapshot.json/index.html/status.json")
    parser.add_argument("--serve", action="store_true", help="Run strict read-only HTTP server after publishing")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18443)
    args = parser.parse_args()

    raw_cfg = json.loads(args.config.read_text(encoding="utf-8"))
    cfg = CollectorConfig(
        repo_root=Path(raw_cfg["repo_root"]),
        srif_vio_checkout=Path(raw_cfg["srif_vio_checkout"]),
        rc003_accept_dir=Path(raw_cfg["rc003_accept_dir"]),
        qa_profile_path=Path(raw_cfg["qa_profile_path"]),
        qa_admission_live_path=Path(raw_cfg["qa_admission_live_path"]),
        qa_results_dir=Path(raw_cfg["qa_results_dir"]),
        srif_fleet_dir=Path(raw_cfg["srif_fleet_dir"]),
        lean_replay_dir=Path(raw_cfg["lean_replay_dir"]),
        ecc_db_path=Path(raw_cfg["ecc_db_path"]),
        nasiko_status_path=Path(raw_cfg["nasiko_status_path"]) if raw_cfg.get("nasiko_status_path") else None,
        evidence_dir=Path(raw_cfg["evidence_dir"]),
        links=dict(raw_cfg.get("links", {})),
        board_facts_path=Path(raw_cfg["board_facts_path"]) if raw_cfg.get("board_facts_path") else None,
        ecc_linkage_path=Path(raw_cfg["ecc_linkage_path"]) if raw_cfg.get("ecc_linkage_path") else None,
        qa_consume_path=Path(raw_cfg["qa_consume_path"]) if raw_cfg.get("qa_consume_path") else None,
        qa_consume_git_blob=raw_cfg.get("qa_consume_git_blob"),
        c001_freeze_dir=Path(raw_cfg["c001_freeze_dir"]) if raw_cfg.get("c001_freeze_dir") else None,
        frozen_inventory_path=Path(raw_cfg["frozen_inventory_path"]) if raw_cfg.get("frozen_inventory_path") else None,
        frozen_git_dir=Path(raw_cfg["frozen_git_dir"]) if raw_cfg.get("frozen_git_dir") else None,
        frozen_state_dir=Path(raw_cfg["frozen_state_dir"]) if raw_cfg.get("frozen_state_dir") else None,
        frozen_extras_receipt_path=Path(raw_cfg["frozen_extras_receipt_path"]) if raw_cfg.get("frozen_extras_receipt_path") else None,
        pr149_archive_path=Path(raw_cfg["pr149_archive_path"]) if raw_cfg.get("pr149_archive_path") else None,
        c000_receipt_path=Path(raw_cfg["c000_receipt_path"]) if raw_cfg.get("c000_receipt_path") else None,
        fleet_runtime_receipt_path=Path(raw_cfg["fleet_runtime_receipt_path"]) if raw_cfg.get("fleet_runtime_receipt_path") else None,
        native_sessions_dir=Path(raw_cfg["native_sessions_dir"]) if raw_cfg.get("native_sessions_dir") else None,
        native_delivery_dir=Path(raw_cfg["native_delivery_dir"]) if raw_cfg.get("native_delivery_dir") else None,
        frozen_extras_receipt_sha256=raw_cfg.get("frozen_extras_receipt_sha256"),
        c000_receipt_sha256=raw_cfg.get("c000_receipt_sha256"),
        fleet_runtime_receipt_sha256=raw_cfg.get("fleet_runtime_receipt_sha256"),
        native_delivery_receipt_sha256=raw_cfg.get("native_delivery_receipt_sha256"),
        native_delivery_receipts=raw_cfg.get("native_delivery_receipts", {}),
        native_invocation_dir=Path(raw_cfg["native_invocation_dir"]) if raw_cfg.get("native_invocation_dir") else None,
        native_invocation_receipts=raw_cfg.get("native_invocation_receipts", {}),
        native_invocation_host=raw_cfg.get("native_invocation_host"),
        github_history_projection_path=Path(raw_cfg["github_history_projection_path"]) if raw_cfg.get("github_history_projection_path") else None,
        github_history_capture_path=Path(raw_cfg["github_history_capture_path"]) if raw_cfg.get("github_history_capture_path") else None,
        github_history_projection_sha256=raw_cfg.get("github_history_projection_sha256"),
        github_history_capture_sha256=raw_cfg.get("github_history_capture_sha256"),
        board_capture_path=Path(raw_cfg["board_capture_path"]) if raw_cfg.get("board_capture_path") else None,
        board_capture_result_path=Path(raw_cfg["board_capture_result_path"]) if raw_cfg.get("board_capture_result_path") else None,
        board_expected_project_id=raw_cfg.get("board_expected_project_id"),
        blade_capture_path=Path(raw_cfg["blade_capture_path"]) if raw_cfg.get("blade_capture_path") else None,
        blade_result_path=Path(raw_cfg["blade_result_path"]) if raw_cfg.get("blade_result_path") else None,
        blade_expected_host=raw_cfg.get("blade_expected_host"),
        proof_capture_path=Path(raw_cfg["proof_capture_path"]) if raw_cfg.get("proof_capture_path") else None,
        proof_result_path=Path(raw_cfg["proof_result_path"]) if raw_cfg.get("proof_result_path") else None,
        proof_expected_host=raw_cfg.get("proof_expected_host"),
        proof_task_prefix=raw_cfg.get("proof_task_prefix", "WOR"),
    )

    publisher = SnapshotPublisher(args.publish_dir)
    prev_snap = None
    if publisher.snapshot_path.exists():
        try:
            prev_snap = json.loads(publisher.snapshot_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            prev_snap = None

    try:
        from srif_obs.collectors import project_native_sessions_to_ecc_db
        snapshot = collect_snapshot(cfg, previous_snapshot=prev_snap)
        project_native_sessions_to_ecc_db(cfg, snapshot.sessions)
        if cfg.blade_capture_path is not None or any(s.namespace == "blade_native" for s in snapshot.sessions):
            snapshot.sources.append(project_blade_sessions_to_ecc_db(cfg.ecc_db_path, snapshot.sessions, snapshot.generated_at))
        frozen_proj = None
        if cfg.frozen_state_dir:
            gen_path = cfg.frozen_state_dir / "generation.json"
            if gen_path.exists():
                gen_doc = json.loads(gen_path.read_text(encoding="utf-8"))
                frozen_proj = gen_doc.get("projection")
                frozen_rec = gen_doc.get("receipt")
                if isinstance(frozen_proj, dict) and isinstance(frozen_rec, dict):
                    from srif_obs.frozen_importer import _atomic_write_bytes
                    args.publish_dir.mkdir(parents=True, exist_ok=True)
                    _atomic_write_bytes(
                        args.publish_dir / "frozen-projection.json",
                        (json.dumps(frozen_proj, indent=2) + "\n").encode("utf-8"),
                        mode=0o644,
                    )
                    _atomic_write_bytes(
                        args.publish_dir / "frozen-receipt.json",
                        (json.dumps(frozen_rec, indent=2) + "\n").encode("utf-8"),
                        mode=0o644,
                    )
        c000_doc = None
        if cfg.c000_receipt_path and cfg.c000_receipt_path.exists():
            from srif_obs.frozen_importer import _atomic_write_bytes
            c000_raw = cfg.c000_receipt_path.read_bytes()
            c000_doc = json.loads(c000_raw.decode("utf-8"))
            args.publish_dir.mkdir(parents=True, exist_ok=True)
            _atomic_write_bytes(args.publish_dir / "c000-receipt.json", c000_raw, mode=0o644)
            blobs_src = cfg.c000_receipt_path.parent / "blobs"
            blobs_link = args.publish_dir / "c000-blobs"
            if blobs_src.exists() and not blobs_link.exists():
                blobs_link.symlink_to(blobs_src)
        html_out = render_dashboard_html(
            snapshot.to_dict(),
            {"ok": True},
            frozen_projection=frozen_proj,
            c000_receipt=c000_doc,
        )
        publisher.publish_success(snapshot, html_out)
    except Exception as exc:
        publisher.publish_failure(utc_now_iso(), f"{type(exc).__name__}: {exc}")
        if not args.serve:
            print(f"Collection failed (last good retained): {exc}", file=sys.stderr)
            return 1

    if args.serve:
        from srif_obs.server import serve_forever
        serve_forever(args.publish_dir, host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

