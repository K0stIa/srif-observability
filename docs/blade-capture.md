# Private SSH capture of native Blade metadata

`capture_blade.py` runs the reviewed `export_blade_admissions.py` source through
an existing authenticated SSH connection as Python stdin. It does not install
anything remotely, change authentication, execute agents, modify the board, or
export transcript text. The exporter is checked against the private scope's
SHA256 before each attempt. The host reports its own hostname and source scope;
both must match the configured values before metadata is qualified.

The wrapper is stdlib-only and has no dependency on the exporter as an imported
Python module. The final reviewed exporter for this bridge is 20,541 bytes with
SHA256 `eb4e9e2a90256184227b6ec737aa49d12c5a833318241cfcc8df2338696a79ed`.

## Private configuration

Create a user-owned mode0600 scope file. Replace every illustrative value below
with the observed host/path/scope; this example is not a live configuration.
The known-hosts file must already contain the trusted host key, be owned by the
same user, and have no group/other permissions. No `ssh-keyscan`, host-key
acceptance, password prompt, authentication migration, or remote installation
is performed by this wrapper.

```json
{
  "schema": "srif.blade-capture-scope.v1",
  "expected_host": "observed-Blade-hostname",
  "ssh_host": "existing-blade.example.test",
  "ssh_user": "operator",
  "known_hosts": "/home/operator/private/blade-known-hosts",
  "state_root": "/home/operator/.local/state/super-board/srif-vio",
  "repository": "Example/srif_vio",
  "project_number": 2,
  "target_branch": "release-condidate",
  "exporter_path": "/home/operator/code/observability/scripts/export_blade_admissions.py",
  "exporter_sha256": "eb4e9e2a90256184227b6ec737aa49d12c5a833318241cfcc8df2338696a79ed"
}
```

All local input/output path ancestors are opened without following symlinks.
The exporter may be mode0644 but cannot be writable by another user. Its
actual bytes, not a mutable filename or installed package version, are pinned.

## Invocation and timer integration

```sh
python3 /absolute/path/capture_blade.py \
  --scope-file /absolute/private/blade-scope.json \
  --output-root /absolute/private/blade-captures \
  --min-interval 300
```

The output root's parent must already exist. The wrapper creates the root and
new attempts as mode0700. `result.json`, qualified `capture.json`, and the lock
file are created as mode0600. Add this command to the collector's existing
`ExecStartPre` sequence; the existing 60-second collector timer can stay as it
is because this source has its own 300-second throttle.

SSH uses fixed arguments: BatchMode, strict host-key verification against the
explicit private known-hosts file, Ed25519 host keys, an eight-second connect
timeout, no forwarding, no local command, and no shared control socket. Global
known-hosts fallback is disabled. The only remote command is the fixed exporter
CLI with shell-quoted scope values and fixed source-read limits. The parent
environment and existing identity agent remain unchanged.

The wrapper concurrently bounds script stdin and stdout to 4 MiB, stderr to 4 KiB,
and the entire SSH child to 45 seconds. Raw stderr is discarded, never printed or
published. The source exporter retains its own bounds: 4096 directory entries,
256 records, 1 MiB per file, 32 MiB total source bytes and 4096 JSONL events per
journal. These recorded limits must match the requested limits exactly.

## Publication and reader contract

Each attempt has a new `capture-<UTC>-<random-id>` directory. The wrapper writes
and fsyncs its files, then atomically replaces the relative `current` symlink.
It never changes an earlier attempt or deletes attempts. An exclusive advisory
lock prevents concurrent publishers. The throttle uses the scope hash and the
local attempt's `finished_at`; historical native execution times do not throttle
or refresh a capture.

`result.json` uses `schema="srif.blade-native-result.v1"` and these exact fields:

| Field | Meaning |
|---|---|
| `outcome` | `complete`, `partial`, or `unavailable` |
| `replacement_allowed` | True only for a fully qualified complete source |
| `merge_allowed` | True for complete or partial; false for unavailable |
| `artifact` | `capture.json` only when the capture passed transport/scope validation; otherwise null |
| `artifact_bytes`, `artifact_sha256` | Exact original exporter stdout bytes and digest; null with no qualified artifact |
| `started_at`, `finished_at` | Actual local capture-attempt clocks, separate from source/native clocks |
| `scope_sha256` | Canonical private scope identity used by the throttle |
| `exporter_sha256`, `known_hosts_sha256` | Executed source pin and read host-key-file identity |
| `returncode`, `stderr_bytes` | Observed transport result when available; no stderr content |
| `error_code` | Bounded local diagnostic code; null when the exporter supplied a fully qualified response |
| `source_health` | Exporter's `ok`/`partial`/`unavailable`, or null when no capture qualified |

A complete source requires health `ok`, complete enumeration, no truncation,
and no reported source errors/incomplete sessions. Partial captures allow the
collector to merge only qualified rows while retaining unseen last-good rows.
Unavailable captures never authorize replacing or merging source records.

An SSH failure, timeout, oversized pipe, wrong host/scope, or reduced fatal
exporter response **advances `current` to an unavailable receipt and exits 0**.
The collector can therefore observe the failure and retain prior observations.
When stdout did not qualify, no `capture.json` is published and artifact fields
are null. The collector must inspect the receipt before opening its artifact.
A fully scoped exporter response with health unavailable may retain its exact
capture bytes, but still never authorizes a merge.

Configuration or publication errors exit 2 and do not report publication as
confirmed. Neither an unavailable capture nor a missed refresh should remove
previous observations or rewrite their native timestamps.

## Verification performed locally

Ten focused offline tests cover exact success receipts and modes, partial and
unavailable captures, failure visibility with prior retention, reduced fatal
JSON, host/scope/privacy/limit rejection, atomic publication and failure,
throttling by real attempt time and scope, private/symlink/pin checks, and
concurrent pipe timeout/size limits. SSH is replaced in these tests; only the
pipe tests launch local throwaway Python children. No live Blade capture,
credentials, deployment, scientific checker or agent execution is involved.
