#!/usr/bin/env bash
# Idempotent installer / dry-run / restore / rollback script for srif-observability user services.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${REPO_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)}"
STATE_ROOT="${STATE_ROOT:-${XDG_STATE_HOME:-$HOME/.local/state}/srif-observability}"
NAS_DIR="$STATE_ROOT/nasiko"
QDIR="${XDG_CONFIG_HOME:-$HOME/.config}/containers/systemd"
UDIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
RESERVE_BYTES=$((10 * 1024 * 1024 * 1024))
ECC_NODE="${ECC_NODE:-/usr/bin/node}"

check_web_sandbox() {
  [ -x /usr/bin/bwrap ] || { echo "ERROR: /usr/bin/bwrap is required; refusing an unsandboxed web service." >&2; exit 1; }
  # A fresh install may not have published its first snapshot yet. The empty
  # projection directory is a valid input; freshness remains unavailable.
  mkdir -p -m 700 "$STATE_ROOT/published"
  for role in dashboard ecc-pane ecc-proxy nasiko-proxy; do
    PYTHONPATH="$REPO_ROOT/src" /usr/bin/python3 -m srif_obs.web_sandbox "$role" \
      --source-dir "$REPO_ROOT/src" --state-root "$STATE_ROOT" --node "$ECC_NODE" --probe
  done
}

check_disk_reserve() {
  local avail
  avail=$(df --output=avail -B1 / | tail -n1 | tr -d ' ')
  if [ "$avail" -lt "$RESERVE_BYTES" ]; then
    echo "ERROR: Available disk ($avail bytes) is below 10 GiB reserve ($RESERVE_BYTES bytes)." >&2
    exit 1
  fi
}

init_secrets_idempotent() {
  local sec_dir="$NAS_DIR/secrets"
  mkdir -p -m 700 "$sec_dir"
  local f_pg="$sec_dir/postgres.env"
  local f_s3="$sec_dir/rustfs.env"
  local f_srv="$sec_dir/nasiko.env"
  local count=0
  for f in "$f_pg" "$f_s3" "$f_srv"; do
    [ -f "$f" ] && count=$((count + 1))
  done
  if [ "$count" -eq 3 ]; then
    echo "Secrets already present; preserving existing passwords/keys without rotation."
    return 0
  elif [ "$count" -ne 0 ]; then
    echo "ERROR: Partial secret state ($count/3 files exist in $sec_dir); refusing to overwrite or rotate." >&2
    exit 1
  fi

  python3 - "$sec_dir" <<'PY'
import base64, os, pathlib, secrets, sys, tempfile
sec_dir = pathlib.Path(sys.argv[1])
pg_pw = secrets.token_hex(24)
s3_ak = "nasiko_" + secrets.token_hex(8)
s3_sk = secrets.token_hex(24)
enc_key = base64.b64encode(secrets.token_bytes(32)).decode()
jwt_sec = secrets.token_hex(32)
admin_pw = secrets.token_hex(20)

files = {
    "postgres.env": f"POSTGRES_USER=nasiko\nPOSTGRES_PASSWORD={pg_pw}\nPOSTGRES_DB=nasiko\n",
    "rustfs.env": f"RUSTFS_ACCESS_KEY={s3_ak}\nRUSTFS_SECRET_KEY={s3_sk}\n",
    "nasiko.env": "\n".join([
        f"DATABASE_URL=postgresql://nasiko:{pg_pw}@srif-nasiko-postgres:5432/nasiko",
        "REDIS_URL=redis://srif-nasiko-redis:6379",
        f"SECRETS_ENCRYPTION_KEY={enc_key}",
        f"JWT_SECRET={jwt_sec}",
        "ADMIN_USERNAME=admin",
        f"ADMIN_PASSWORD={admin_pw}",
        "S3_ENDPOINT=http://srif-nasiko-rustfs:9000",
        "S3_REGION=us-east-1",
        "S3_BUCKET=nasiko",
        f"S3_ACCESS_KEY={s3_ak}",
        f"S3_SECRET_KEY={s3_sk}",
        "S3_FORCE_PATH_STYLE=true",
        "S3_DISABLE_EXPRESS_SESSION_AUTH=true",
        "OTEL_COLLECTOR_ENDPOINT=http://srif-nasiko-otel:4318",
        "OTEL_EXPORTER_OTLP_ENDPOINT=http://srif-nasiko-otel:4317",
        "CODING_AGENT_OTLP_ENDPOINT=http://srif-nasiko-otel:4318",
        "TEMPO_URL=http://srif-nasiko-tempo:3200",
        "LOKI_URL=http://srif-nasiko-loki:3100",
        "AGENT_RUNTIME=simulated",
        "HARNESS_SESSIONS_ENABLED=false",
        "CODING_AGENT_CHAT_HISTORY=false",
        "OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=false",
        "SEED_AGENTS=",
        "SEED_AGENT_SETTINGS=",
        "SEED_WORKFLOWS=",
        "CP_BIND=0.0.0.0:8080",
    ]) + "\n",
}
for name, content in files.items():
    target = sec_dir / name
    fd, tmp = tempfile.mkstemp(prefix=f".{name}.", dir=str(sec_dir))
    with os.fdopen(fd, "w", encoding="utf-8") as h:
        h.write(content)
    os.chmod(tmp, 0o600)
    os.replace(tmp, target)
print("Generated 0600 Nasiko secrets atomically.")
PY
}

stage_quadlets() {
  mkdir -p -m 700 "$NAS_DIR/config"
  cp "$REPO_ROOT/deploy/nasiko/"*.yaml "$NAS_DIR/config/"
  chmod 644 "$NAS_DIR/config/"*.yaml
  mkdir -p "$QDIR"

  cat >"$QDIR/srif-nasiko.network" <<EOF
[Unit]
Description=Private Podman network for SRIF Nasiko observability stack

[Network]
DisableDNS=false
EOF

  for vol in pgdata redis rustfs tempo loki; do
    cat >"$QDIR/srif-nasiko-${vol}.volume" <<EOF
[Unit]
Description=Persistent volume for srif-nasiko-${vol}

[Volume]
EOF
  done

  cat >"$QDIR/srif-nasiko-postgres.container" <<EOF
[Unit]
Description=SRIF Nasiko Postgres (pgvector)
StartLimitIntervalSec=120
StartLimitBurst=5

[Container]
Image=docker.io/pgvector/pgvector@sha256:018b4a92e634c3a5715f613dd43497e3d8028ae051be7ba6fd127bcffb0e7957
ContainerName=srif-nasiko-postgres
Pull=never
Network=srif-nasiko.network
EnvironmentFile=$NAS_DIR/secrets/postgres.env
Volume=srif-nasiko-pgdata.volume:/var/lib/postgresql/data:Z

[Service]
Restart=on-failure
RestartSec=5
TimeoutStartSec=60
MemoryMax=1G
CPUQuota=150%
TasksMax=128

[Install]
WantedBy=default.target
EOF

  cat >"$QDIR/srif-nasiko-redis.container" <<EOF
[Unit]
Description=SRIF Nasiko Redis
StartLimitIntervalSec=120
StartLimitBurst=5

[Container]
Image=docker.io/library/redis@sha256:e4ee3e03ce8f75471f40937a7c6b2b0e500390b6812fcdf5cb32c01295ded446
ContainerName=srif-nasiko-redis
Pull=never
Network=srif-nasiko.network
Volume=srif-nasiko-redis.volume:/data:Z

[Service]
Restart=on-failure
RestartSec=5
MemoryMax=256M
CPUQuota=50%
TasksMax=64

[Install]
WantedBy=default.target
EOF

  cat >"$QDIR/srif-nasiko-rustfs.container" <<EOF
[Unit]
Description=SRIF Nasiko RustFS (S3)
StartLimitIntervalSec=120
StartLimitBurst=5

[Container]
Image=docker.io/rustfs/rustfs@sha256:d56a18b722567850f35bb11f9767d145809e5a98548d4fd3b20fd77318db8774
ContainerName=srif-nasiko-rustfs
Pull=never
Network=srif-nasiko.network
EnvironmentFile=$NAS_DIR/secrets/rustfs.env
Volume=srif-nasiko-rustfs.volume:/data:Z

[Service]
Restart=on-failure
RestartSec=5
MemoryMax=512M
CPUQuota=100%
TasksMax=128

[Install]
WantedBy=default.target
EOF

  cat >"$QDIR/srif-nasiko-tempo.container" <<EOF
[Unit]
Description=SRIF Nasiko Tempo
StartLimitIntervalSec=120
StartLimitBurst=5

[Container]
Image=docker.io/grafana/tempo@sha256:a6d09da22ebfcc11ba40701433d02738501c3c46271c769a49f4eb9228429e25
ContainerName=srif-nasiko-tempo
Pull=never
Network=srif-nasiko.network
Exec=-config.file=/etc/tempo/tempo.yaml
Volume=$NAS_DIR/config/tempo.yaml:/etc/tempo/tempo.yaml:ro,Z
Volume=srif-nasiko-tempo.volume:/var/tempo:Z

[Service]
Restart=on-failure
RestartSec=5
MemoryMax=512M
CPUQuota=100%
TasksMax=128

[Install]
WantedBy=default.target
EOF

  cat >"$QDIR/srif-nasiko-loki.container" <<EOF
[Unit]
Description=SRIF Nasiko Loki
StartLimitIntervalSec=120
StartLimitBurst=5

[Container]
Image=docker.io/grafana/loki@sha256:e9d0a18363c9c3022aef6793a7e135000d11127fb0e18b89de08b1e21e629d60
ContainerName=srif-nasiko-loki
Pull=never
Network=srif-nasiko.network
Exec=-config.file=/etc/loki/loki.yaml
Volume=$NAS_DIR/config/loki.yaml:/etc/loki/loki.yaml:ro,Z
Volume=srif-nasiko-loki.volume:/loki:Z

[Service]
Restart=on-failure
RestartSec=5
MemoryMax=512M
CPUQuota=100%
TasksMax=128

[Install]
WantedBy=default.target
EOF

  cat >"$QDIR/srif-nasiko-otel.container" <<EOF
[Unit]
Description=SRIF Nasiko OTel Collector
After=srif-nasiko-tempo.service srif-nasiko-loki.service
StartLimitIntervalSec=120
StartLimitBurst=5

[Container]
Image=docker.io/otel/opentelemetry-collector-contrib@sha256:7e1e91ffa2ebb2a029d78fc10cac344d61dcd052474cca98b97482bff1c6ae00
ContainerName=srif-nasiko-otel
Pull=never
Network=srif-nasiko.network
Exec=--config=/etc/otelcol/config.yaml
Volume=$NAS_DIR/config/otel-collector-config.yaml:/etc/otelcol/config.yaml:ro,Z

[Service]
Restart=on-failure
RestartSec=5
MemoryMax=384M
CPUQuota=100%
TasksMax=128

[Install]
WantedBy=default.target
EOF

  cat >"$QDIR/srif-nasiko-server.container" <<EOF
[Unit]
Description=SRIF Nasiko Server (loopback only)
After=srif-nasiko-postgres.service srif-nasiko-redis.service srif-nasiko-rustfs.service srif-nasiko-otel.service
StartLimitIntervalSec=120
StartLimitBurst=5

[Container]
Image=docker.io/nasiko/nasiko-server@sha256:65ebaccc4c91adf1eec76dc7dc77f06c3e5d99ea45d7e803136d029cb1719031
ContainerName=srif-nasiko-server
Pull=never
Network=srif-nasiko.network
PublishPort=127.0.0.1:18454:8080
EnvironmentFile=$NAS_DIR/secrets/nasiko.env

[Service]
Restart=on-failure
RestartSec=5
TimeoutStartSec=90
MemoryMax=1536M
CPUQuota=200%
TasksMax=256

[Install]
WantedBy=default.target
EOF
}

stage_collector_units() {
  mkdir -p "$UDIR"

  cat >"$UDIR/srif-obs-collector.service" <<EOF
[Unit]
Description=SRIF Observability Read-Only Snapshot Collector

[Service]
Type=oneshot
Environment=PYTHONPATH=$REPO_ROOT/src
ExecStart=/usr/bin/python3 $REPO_ROOT/scripts/collect_and_publish.py --config $STATE_ROOT/profile.json --publish-dir $STATE_ROOT/published
MemoryMax=256M
CPUQuota=50%
TasksMax=32
EOF

  cat >"$UDIR/srif-obs-collector.timer" <<EOF
[Unit]
Description=Periodic SRIF Observability Snapshot Collector

[Timer]
OnBootSec=15s
OnUnitActiveSec=60s

[Install]
WantedBy=timers.target
EOF
}

stage_web_units() {
  mkdir -p "$UDIR"

  cat >"$UDIR/srif-obs-dashboard.service" <<EOF
[Unit]
Description=SRIF Observability Strict Read-Only Home Server

[Service]
Environment=PYTHONPATH=$REPO_ROOT/src
ExecStart=/usr/bin/python3 -m srif_obs.web_sandbox dashboard --source-dir $REPO_ROOT/src --state-root $STATE_ROOT
NoNewPrivileges=yes
Restart=on-failure
RestartSec=3
MemoryMax=128M
CPUQuota=50%
TasksMax=32

[Install]
WantedBy=default.target
EOF

  cat >"$UDIR/srif-ecc-pane.service" <<EOF
[Unit]
Description=SRIF Scoped ECC Control Pane (--read-only)

[Service]
Environment=PYTHONPATH=$REPO_ROOT/src
ExecStart=/usr/bin/python3 -m srif_obs.web_sandbox ecc-pane --source-dir $REPO_ROOT/src --state-root $STATE_ROOT --node $ECC_NODE
NoNewPrivileges=yes
Restart=on-failure
RestartSec=3
MemoryMax=256M
CPUQuota=50%
TasksMax=64

[Install]
WantedBy=default.target
EOF

  cat >"$UDIR/srif-ecc-proxy.service" <<EOF
[Unit]
Description=SRIF Narrow Loopback Proxy for ECC Control Pane
After=srif-ecc-pane.service

[Service]
Environment=PYTHONPATH=$REPO_ROOT/src
EnvironmentFile=-$STATE_ROOT/ecc/proxy.env
ExecStart=/usr/bin/python3 -m srif_obs.web_sandbox ecc-proxy --source-dir $REPO_ROOT/src --state-root $STATE_ROOT
NoNewPrivileges=yes
Restart=on-failure
RestartSec=3
MemoryMax=128M
CPUQuota=50%
TasksMax=32

[Install]
WantedBy=default.target
EOF

  cat >"$UDIR/srif-nasiko-proxy.service" <<EOF
[Unit]
Description=SRIF Analytics-Only Reverse Proxy for Nasiko
After=srif-nasiko-server.service

[Service]
Environment=PYTHONPATH=$REPO_ROOT/src
ExecStart=/usr/bin/python3 -m srif_obs.web_sandbox nasiko-proxy --source-dir $REPO_ROOT/src --state-root $STATE_ROOT
NoNewPrivileges=yes
Restart=on-failure
RestartSec=3
MemoryMax=128M
CPUQuota=50%
TasksMax=32

[Install]
WantedBy=default.target
EOF
}

stage_user_units() {
  stage_collector_units
  stage_web_units
}

WEB_SERVICES=(srif-obs-dashboard.service srif-ecc-pane.service srif-ecc-proxy.service srif-nasiko-proxy.service)

harden_existing_web() {
  check_web_sandbox
  local backup unit effective
  backup="$STATE_ROOT/backups/web-before-$(date -u +%Y%m%dT%H%M%SZ)-$$"
  mkdir -p -m 700 "$backup"
  for unit in "${WEB_SERVICES[@]}"; do
    if [ -f "$UDIR/$unit" ]; then cp -p "$UDIR/$unit" "$backup/$unit"; else touch "$backup/$unit.absent"; fi
  done
  stage_web_units
  systemctl --user daemon-reload
  for unit in "${WEB_SERVICES[@]}"; do
    effective=$(systemctl --user show "$unit" -p ExecStart --value)
    if [[ "$effective" != *"srif_obs.web_sandbox "* ]]; then
      echo "ERROR: $unit has an overriding ExecStart; web processes were not restarted. Restore files from $backup before resolving the override." >&2
      return 1
    fi
  done
  systemctl --user restart "${WEB_SERVICES[@]}"
  echo "Replaced only web units. Previous unit files are preserved at $backup; collector, Nasiko containers, credentials and canonical dispatcher are unchanged."
}

OWNED_SERVICES=(
  srif-obs-dashboard.service
  srif-ecc-pane.service
  srif-ecc-proxy.service
  srif-nasiko-proxy.service
  srif-nasiko-postgres.service
  srif-nasiko-redis.service
  srif-nasiko-rustfs.service
  srif-nasiko-tempo.service
  srif-nasiko-loki.service
  srif-nasiko-otel.service
  srif-nasiko-server.service
)

cmd="${1:-install}"
case "$cmd" in
  install)
    check_disk_reserve
    check_web_sandbox
    init_secrets_idempotent
    stage_quadlets
    stage_user_units
    /usr/libexec/podman/quadlet -dryrun -user >/dev/null
    systemctl --user daemon-reload
    systemctl --user enable --now srif-obs-collector.timer srif-obs-dashboard.service srif-ecc-pane.service srif-ecc-proxy.service srif-nasiko-proxy.service
    systemctl --user restart "${OWNED_SERVICES[@]}"
    systemctl --user start srif-obs-collector.service
    ;;
  restore)
    check_web_sandbox
    if [ -d "$STATE_ROOT/backups/quadlets-disabled" ]; then
      mkdir -p "$QDIR"
      mv -f "$STATE_ROOT/backups/quadlets-disabled/"srif-nasiko* "$QDIR/" 2>/dev/null || true
    fi
    stage_quadlets
    stage_user_units
    /usr/libexec/podman/quadlet -dryrun -user >/dev/null
    systemctl --user daemon-reload
    systemctl --user enable --now srif-obs-collector.timer srif-obs-dashboard.service srif-ecc-pane.service srif-ecc-proxy.service srif-nasiko-proxy.service
    systemctl --user restart "${OWNED_SERVICES[@]}"
    systemctl --user start srif-obs-collector.service
    ;;
  harden-web)
    harden_existing_web
    ;;
  rollback)
    systemctl --user stop "${OWNED_SERVICES[@]}" srif-obs-collector.timer srif-obs-collector.service || true
    systemctl --user disable srif-nasiko-proxy.service srif-ecc-proxy.service srif-ecc-pane.service srif-obs-dashboard.service srif-obs-collector.timer || true
    mkdir -p -m 700 "$STATE_ROOT/backups/quadlets-disabled"
    mv -f "$QDIR/"srif-nasiko* "$STATE_ROOT/backups/quadlets-disabled/" 2>/dev/null || true
    systemctl --user daemon-reload
    echo "Stopped, disabled, and durably deactivated srif-* units and Quadlets while preserving $STATE_ROOT data."
    ;;
  *)
    echo "Usage: $0 {install|restore|harden-web|rollback}" >&2
    exit 1
    ;;
esac
