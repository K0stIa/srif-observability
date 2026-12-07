# Web process isolation

The dashboard and the ECC/Nasiko web proxies do not need the collector's GitHub access. A read-only HTTP route alone does not remove credentials available to a process running under the same host account.

`srif_obs.web_sandbox` launches four fixed web roles through the installed `/usr/bin/bwrap`. Startup fails if the namespace cannot be created or a required input is missing. There is no unsandboxed fallback.

## Filesystem and environment

| Role | Additional read-only mounts | Payload |
|---|---|---|
| `dashboard` | Observer `src`, published projection directory, approved C000 blob directory when present | Python dashboard on loopback 18443 |
| `ecc-pane` | ECC `scripts`, `assets`, `node_modules`, `package.json`; resolved Node executable; scoped ECC projection directory | Pinned Control Pane with `--read-only --no-open`, explicit DB/config paths, loopback 18455 |
| `ecc-proxy` | Observer `src` | Existing route/Host/Origin guard on loopback 18445 |
| `nasiko-proxy` | Observer `src` | Existing analytics proxy on loopback 18444 |

Each role receives system runtime files, private PID/user/IPC/UTS namespaces, a new process session, its own `/proc` and temporary `/tmp`, and no effective capabilities. Inherited environment variables are cleared for both bubblewrap and its child. Only fixed runtime variables are set; the ECC proxy additionally receives `ECC_ALLOWED_HOSTS` and `ECC_ALLOWED_ORIGINS`. It does not receive a Nasiko or GitHub token. Incoming Nasiko session credentials continue through the existing allowed proxy routes.

The host home, host `/run` sockets, VIO worktrees, source databases, GitHub authentication files, agent credentials and Nasiko secret directory are not mounted. ECC vendor Git metadata is not mounted. The scoped ECC directory must remain a projection directory: its approved entries are the two snapshot DBs, `ecc2.toml`, `proxy.env` and the collector's temporary snapshot files. Unexpected entries or symlinks refuse startup.

Networking remains shared with the host so the proxies can reach their existing loopback backends. This is filesystem and credential isolation, not a network firewall. The user manager, collector and account owner remain trusted. The collector still reads authenticated sources and publishes projections; it is not launched through the web sandbox.

The dashboard role accepts `--max-age-seconds` as an integer from 1 through 604800, with default 900, and forwards the same integer to the dashboard server.

### Atomic updates and C000 artifacts

Directory mounts preserve visibility when the trusted collector atomically replaces a snapshot or ECC DB. Binding individual snapshot files would retain old inodes and stop live updates.

The existing `published/c000-blobs` link points outside the published directory. The launcher admits only a canonical absolute target with the layout `STATE_ROOT/c000-source/<capture>/blobs`, containing regular, non-symlink files named by lowercase 64-character SHA-256 digests. It binds that exact target read-only at the path referenced by the link. It does not mount any surrounding private state. A link to a home directory, credential directory or broader state root is rejected. The dashboard's existing receipt allowlist and content verification remain in force.

A different external C000 capture root requires a new preflight and dashboard restart. Ordinary publication and database replacement within the mounted directories do not.

## Upgrade an existing deployment

Use the tested repository revision. Required existing inputs are the scoped projections and pinned ECC installation; `/usr/bin/bwrap` must be installed. The default Node executable remains `/usr/bin/node`; set `ECC_NODE` only when the existing installation uses another executable.

```sh
REPO_ROOT=/absolute/path/to/srif-observability \
STATE_ROOT=/absolute/path/to/private/srif-observability \
  bash scripts/install_services.sh harden-web
```

This command:

1. Runs the four namespace probes before changing a unit.
2. Saves the previous four web unit files under a new private `STATE_ROOT/backups/web-before-...` directory.
3. Rewrites only those four units, preserving their resource budgets and the ECC proxy environment-file reference.
4. Reloads the user manager and rejects an effective `ExecStart` that overrides the sandbox launcher before any restart.
5. Restarts only the four web services.

It does not regenerate Nasiko credentials, restart Nasiko containers, replace collector configuration or invoke a task dispatcher. Existing `install`, `restore` and `rollback` retain their broader documented service scope; use `harden-web` for this bounded upgrade.

If an overriding drop-in prevents the effective sandbox command, restore the saved unit files before resolving the override. If activation fails, keep the affected web service stopped while inspecting its journal. The previous unit files remain available for an explicit rollback; restoring an older unsandboxed unit also restores its older credential-exposure limitation. Never treat that rollback as a successful isolation check.

## Qualification

The built-in probe does not read a credential value or start a web server:

```sh
PYTHONPATH=/absolute/path/to/srif-observability/src \
  python3 -m srif_obs.web_sandbox dashboard \
  --source-dir /absolute/path/to/srif-observability/src \
  --state-root /absolute/path/to/private/srif-observability --probe
```

Repeat with the other three role names. The JSON result records required-input visibility, absence of credential paths/authentication environment names, private PID namespace, `NoNewPrivs=1`, zero effective capabilities and rejected writes to mounted projections. It attempts to create only a random probe filename; a regression that permits creation removes that test file and fails the probe.

After activation, verify the effective unit command and the actual web payload process within its service cgroup. A wrapper/supervisor PID is not automatically the Python/Node payload PID. Check the intended HTTPS routes and the existing mutation denials, and compare canonical board digests before/after. The probes do not establish GitHub account permissions, a VIO result or dispatcher migration.

Focused tests use real bubblewrap namespaces when the test environment permits them:

```sh
PYTHONPATH=src:tests python3 -m unittest -v test_web_sandbox
```

They cover hidden synthetic credentials, read-only mounts, atomic replacement visibility, restricted ECC runtime, preserved proxy origin policy, valid external blob links and rejected broader mounts. A reported namespace-related skip is not deployment evidence; actual-host qualification remains visible separately.
