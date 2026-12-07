# Blade proof-factory observation

The proof-factory adapter reads existing runtime receipts over an already
authorized SSH channel. It does not run Lean, start a worker, update a task,
change a checkout, or create an ECC/Nasiko session from a queue record.

## Source and claim boundaries

The exporter reads `queue/<TASK>/result.json`, the optional completion receipt,
and the exact review path referenced by the queue. Review paths must remain
under `evidence/<TASK>/<base>/<head>/`. It reads bounded originals to compute
their hashes. Prompts, review prose, dossier material, and log contents never
leave the source machine.

The dashboard stores these observations in `Snapshot.runtime_records`, under
`blade_proof_factory` and task domain `linear-proof`. They are separate from
scientific evidence, agent sessions, and the canonical GitHub board. A task such
as `WOR-147` is never joined to GitHub issue 147 by number.

The following are separate source assertions:

| Field | Meaning |
| --- | --- |
| Queue status and exit code | Values recorded by the factory; neither overrides the other. |
| Queue last attempt | The producer's epoch-seconds attempt clock; not a session start, completion or heartbeat. |
| Review verdict and replay exit | Historical reported results, scoped by their own base/head/run IDs. |
| Completion / GitHub receipt | A recorded publication outcome; not a fresh query of Linear or GitHub. |
| Byte and identity comparisons | What the read-only exporter could compare against existing originals. |
| Mathematical proof, numerical verification, trajectory quality | No new assessment is created by this adapter. |

The canonical review binding is computed from the producer's sorted compact JSON
object containing repository, issue, stage, base, head, run ID, ticket digest and
material digest. The material digest uses UTF-8 bytes of the source dossier's
`review_material`; stage comes from the replay request. This is an explicitly
labelled semantic reconstruction, not the raw hash of `review.replay.json` or a
fresh Lean execution. Missing required fields remain unknown.

## Private capture configuration

Use `scripts/capture_blade.py` with a private file whose schema is
`srif.blade-proof-runtime-scope.v1`. Required fields are:

- `expected_host`, `ssh_host`, `ssh_user`, and `known_hosts` for the existing
  connection, with the actual SSH host key verified through a trusted channel.
- `state_root`, `repository`, `repository_path`, and `task_prefix` for the exact
  source scope.
- `exporter_path` and `exporter_sha256` pinning
  `scripts/export_blade_proof_runtime.py`.

The scope and known-hosts file must be owned by the observer and mode 0600.
Use a separate private output directory for proof captures and admission
captures; the wrapper rejects mixing their schemas. No credentials or private
configuration belong in this repository.

```sh
python3 scripts/capture_blade.py \
  --scope-file /path/to/private/proof-scope.json \
  --output-root /path/to/private/proof-captures \
  --min-interval 300
```

For a host migration, [local capture](local-capture.md) supports pinned local
execution and explicit historical path references without editing evidence.

SSH sends only the reviewed exporter on stdin, with strict host-key verification,
forwarding disabled, a bounded timeout, and bounded output. The source exporter
uses fixed limits of 4096 directory entries, 128 task records, 2 MiB per file and
64 MiB total source reads. A limit is reported as partial/truncated coverage.

Each attempt is immutable. The relative `current` symlink advances atomically
only after its receipt and any capture are durable. An unavailable attempt may
have no `capture.json`; consumers read `result.json` first, expose the failure,
and retain prior records with their original clocks. Partial results merge
qualified observations without claiming full replacement.

## Collector integration

Add these fields to the private collector profile:

```json
{
  "proof_capture_path": "/path/to/private/proof-captures/current/capture.json",
  "proof_result_path": "/path/to/private/proof-captures/current/result.json",
  "proof_expected_host": "actual-source-hostname",
  "proof_task_prefix": "WOR"
}
```

A deployment can run the capture as an `ExecStartPre` step before the existing
collector. Include the configured time bounds of every pre-step in the service
timeout. Capture source failures return zero after publishing an unavailable
receipt so the dashboard can retain last-good observations; invalid private
configuration or failed publication returns a nonzero status.

The SRIF dashboard is the main view. ECC provides the separate metadata view of
qualified native admission sessions. Nasiko detailed execution analytics require
native session/turn identity and clocks; queue receipts and untimed admission
streams are not converted into invented timed traces.
