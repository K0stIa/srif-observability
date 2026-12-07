# srif-observability

Read-only observability snapshot, collector, static dashboard, and auxiliary proxy infrastructure.

## Architecture
- **Data contracts** (`src/srif_obs/contracts.py`): `ProjectProfile`, `TaskObservation`, `SessionObservation`, `EvidenceRecord`, `VerificationAssessment`, `EvaluationEpisode`, `LearningProposal`, and `Snapshot` with independent axes (`execution`, `verdict`, `applicability`, `provenance`, `sourcehealth`).
- **Bounded read-only collectors** (`src/srif_obs/collectors.py`): Reads explicit allowed sources without executing arbitrary artifacts or mutating source repositories. Canonical tasks come strictly from canonical board records; QA manifests map to `EvaluationEpisode` and `EvidenceRecord` only.
- **Atomic publisher & immutable evidence store** (`src/srif_obs/publisher.py`): Content-checked evidence storage rejecting ID reuse with different bytes, atomic `snapshot.json` / `index.html` / `status.json` updates, retaining the last good snapshot on failure.
- **Static SRIF Home & strict HTTP server** (`src/srif_obs/dashboard.py`, `src/srif_obs/server.py`): Allowlist `GET`/`HEAD` only, XSS-escaped rendering, URL scheme allowlist, CSP/nosniff/DENY headers, no write API.
- **ECC Control Pane narrow proxy & DB scoper** (`src/srif_obs/ecc_proxy.py`, `scripts/scope_ecc_db.py`): Validates exact `Host`/`Origin` and exact allowlist paths (`/`, `/assets/ecc-icon.svg`, `/api/health`, `/api/snapshot`), denying `/api/proximity` and `/api/control-plane`.
- **Nasiko analytics-only proxy, privacy canary & Codex hook guard** (`src/srif_obs/nasiko_proxy.py`, `scripts/nasiko_privacy_canary.py`, `scripts/nasiko_hook_guard.py`): Denies eval/deploy/chat routes and agent-card proxy wildcards, streams SSE incrementally, verifies `chat_history=false` content stripping, and guards Codex hooks by rollout `session_meta`, allowed worktree, git common-dir, exact normalized origin, and timezone-aware watermark.

## Testing
```bash
PYTHONPATH=src:. python3 -m unittest discover -s tests -v
```

## Prerequisites & Private Configuration
`scripts/install_services.sh` uses `Pull=never` for Podman Quadlets and expects host-private state under `${STATE_ROOT:-${XDG_STATE_HOME:-$HOME/.local/state}/srif-observability}` (kept outside Git):
1. **Runtime tools**: `python3 >= 3.11`, `node >= 18`, `podman >= 4.9` (with `quadlet` user generator), `systemd` user session, and at least `10 GiB` free disk on `/` for initial install.
2. **Pre-pulled pinned images**: Pull the 7 pinned container image digests referenced in `scripts/install_services.sh` (`pgvector`, `redis`, `rustfs`, `tempo`, `loki`, `otel-collector-contrib`, `nasiko-server`) before running `install`.
3. **Private ECC checkout & scoped DBs**:
   - Check out `https://github.com/affaan-m/everything-claude-code` at pinned commit `4adeee6732a12d1540f49a4d50a38ce8c97f9a53` into `$STATE_ROOT/vendor/ecc` and run `npm ci --omit=dev --ignore-scripts`.
   - Initialize `$STATE_ROOT/ecc/srif_ecc2.db` (or scope from an existing WAL DB via `scripts/scope_ecc_db.py`), `$STATE_ROOT/ecc/srif_state.db`, and `$STATE_ROOT/ecc/ecc2.toml`.
   - Optionally configure `$STATE_ROOT/ecc/proxy.env` (`0600`) with `ECC_ALLOWED_HOSTS` and `ECC_ALLOWED_ORIGINS` for any reverse-proxy hostname.
4. **Optional Nasiko CLI (`0.3.0`) for scoped native reporting**:
   - Official Linux amd64 binary blob: `https://registry.nasiko.com/v2/nasiko/nasiko/blobs/sha256:91144ba6879640a746355b137c53343e89fc5bd6e645b3cbb2a936c4ecef17a8` (`17507648` bytes, `sha256:91144ba6879640a746355b137c53343e89fc5bd6e645b3cbb2a936c4ecef17a8`). Verify both SHA-256 and byte size before `chmod +x` or execution.
   - `scripts/nasiko_hook_guard.py` guards Codex hooks by rollout `session_meta`, allowed worktree, git common-dir, exact normalized origin, and timezone-aware watermark; hooks are **not** activated when the `codex` CLI is unavailable.
5. **Private collector profile**: Create `$STATE_ROOT/profile.json` (`0600`) with your host's read-only paths (`repo_root`, `srif_vio_checkout`, `rc003_accept_dir`, `qa_profile_path`, `qa_admission_live_path`, `qa_results_dir`, `srif_fleet_dir`, `lean_replay_dir`, `ecc_db_path`, `evidence_dir`, `links`).

## Deployment & Rollback
```bash
bash scripts/install_services.sh install
bash scripts/install_services.sh rollback
bash scripts/install_services.sh restore
```

## Periodic canonical board observations

The board collector reads GitHub Project V2 state and keeps Super Board as the sole task-state owner. It never treats a closed issue or a Done card as execution, proof, or trajectory evidence.

The optional `scripts/refresh_project.py` wrapper uses a private `srif.project-refresh-scope.v1` JSON file with `owner`, `owner_id`, `repository`, `repository_id`, `project_number`, `dispatcher`, `expected_project_id`, and the absolute `gh` executable path. The owner, repository and project identities must match the collector scope. Store the file outside Git, owned by the service user, mode 0600; use an output directory mode 0700. Existing GitHub CLI authentication is reused without copying credentials into configuration.

Run `python3 scripts/refresh_project.py --scope-file /private/board-refresh-scope.json --output-root /private/board-captures --min-interval 300` as `ExecStartPre` in the collector service, allowing at least 90 seconds for startup. Keep the snapshot timer at 60 seconds. Point the private profile fields `board_capture_path` and `board_capture_result_path` to `current/capture.json` and `current/result.json` under that output root, and set `board_expected_project_id` to the actual immutable Project ID.

Every attempted capture is immutable. The current pointer advances on source failures as well as successes, so the collector shows source unavailability and retained last-good tasks. Intervening snapshot publications preserve original source timestamps. Captures are never deleted automatically. The dashboard displays issue titles and source links alongside immutable item IDs.


### Native Blade and proof-factory observations

Use the [native admission capture](docs/blade-capture.md) for qualified session metadata and the [proof-factory observer](docs/proof-runtime.md) for independent queue, review, byte-binding and completion receipts. Both reuse an existing authorized SSH channel. Native clocks stay unknown when absent; runtime receipt statuses do not become scientific verdicts or canonical task-state writes.

For newly executed Codex workers, use the [native session observation runbook](docs/native-session-observation.md). Each delivered event has its own pinned readback receipt, initial session revisions remain separate from tested code, and an external task label does not establish a canonical task link.

For an explicitly launched selected Project 2 dispatch, the [native invocation observer](docs/native-invocation-link.md) records actual process ancestry and open rollout FDs. Its separately pinned receipt can bind an observed session to the exact canonical item without giving the dashboard task-state authority.
