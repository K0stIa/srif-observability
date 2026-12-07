# Collect native state on its new host

`scripts/capture_blade.py` supports an explicit `local` transport in addition to
its existing SSH transport. The script and schema names remain compatible with
saved captures. The `blade_native` and `blade_proof_factory` namespaces identify
source families; they are not a statement that current collection runs on Blade.

With `transport: "local"`, the wrapper runs the SHA256-pinned exporter bytes as
stdin to the current Python interpreter in isolated mode. It does not use SSH,
read known-host keys, import the exporter from a mutable search path, run agents,
or write the native state tree. Bounds, host/scope checks, private capture files,
atomic publication, failure receipts and last-good retention are unchanged.

Omitting `transport` preserves SSH behavior. Local scopes must omit `ssh_host`,
`ssh_user` and `known_hosts`. Mixed transport fields and unknown fields fail
configuration validation. `expected_host` must equal the actual hostname reported
by the exporter. Changing transport does not waive that check.

## Private scope

Use the existing scope fields for the relevant source variant. For local native
admissions, an illustrative scope is:

```json
{
  "schema": "srif.blade-capture-scope.v1",
  "transport": "local",
  "expected_host": "new-observer-host",
  "state_root": "/home/new-user/.local/state/super-board/srif-vio",
  "reference_root": "/home/old-user/.local/state/super-board/srif-vio",
  "repository": "Example/vio",
  "project_number": 2,
  "target_branch": "release-condidate",
  "exporter_path": "/home/new-user/code/srif-observability/scripts/export_blade_admissions.py",
  "exporter_sha256": "REPLACE_WITH_EXACT_REVIEWED_EXPORTER_SHA256"
}
```

These are placeholders, not a deployed scope. The private file remains
user-owned mode0600. The exporter pin must be recomputed from the reviewed bytes
after an exporter change; a stale or incorrect pin prevents execution.

The proof variant uses `srif.blade-proof-runtime-scope.v1`, `repository_path` and
`task_prefix` instead of project and branch. Its `state_root` is the parent of
`queue/` and `evidence/`, not the queue directory itself. Its exporter is
`export_blade_proof_runtime.py`.

## Preserve historical references without editing evidence

Copied native reservations and proof receipts may contain absolute paths from
the old host. Two optional, local-only scope fields handle those references:

* `reference_root` is the exact old state root. An absolute reference under that
  root is translated to a relative name and read only beneath the new
  `state_root`. The exporter never opens the old absolute path. Unrelated roots,
  prefix lookalikes, `..` and symlinks remain rejected.
* `repository_reference_path` is proof-only. It is the exact former repository
  path accepted in an unchanged historical dossier. The current
  `repository_path` and repository slug remain accepted as before.

No receipt, dossier, replay binding, log or source artifact is rewritten by this
mapping. Artifact names and byte hashes remain stable. Existing mismatches and
missing fields remain mismatched or missing. This is source observation, not
scientific acceptance or a bypass of the native execution verifier.

## Establish the first local observation before restarting writers

After copying the stopped source state, change the private scope to local
transport and the new hostname. Keep the existing published snapshot as the
previous observation. Run one capture and collector pass before starting new
writers, then check its source coverage and retained/failed counts.

When the configured capture host changes, a prior session or proof record is
updated only if its immutable identity and complete artifact fingerprint list
match. A changed artifact retains the prior observation and reports
`native_transfer_artifact_mismatch` or `runtime_transfer_artifact_mismatch`.
Do not discard the previous snapshot to make that failure disappear; reconcile
the copy or obtain an explicit fresh checkpoint.

Native session IDs, run IDs, canonical task links and namespaces are unchanged.
Their `host` remains the host of the first qualified observation. The separate
`source_observation.capture_host` records where the files are now read. New
sessions first observed on the new host use that host. Capture location does not
establish an execution heartbeat or manufacture execution timestamps.

Proof records keep `proof-factory:<task>` IDs and domain `linear-proof`.
`source_observation.host` and `capture_host` identify the current capture host;
`first_observed_host` preserves origin across cache reloads. Later updates from
that already-qualified host retain the existing receipt/byte-binding checks.

The collector still owns no canonical task state. ECC projection stays
read-only and existing source freshness rules continue to use the qualified
capture clock, independently of execution clocks and evidence validity.
