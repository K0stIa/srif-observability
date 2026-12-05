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
