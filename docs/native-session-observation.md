# Observe new native worker sessions

Selected rollout capture records completed native Codex turns without copying
prompts, responses, tool arguments or tool output into Nasiko. Delivery receipts
qualify telemetry delivery; they do not establish a canonical task assignment,
scientific acceptance or a tested code revision. The collector never changes a
canonical task state.

## Inputs and revision meaning

For each real session, retain its native rollout, its original source session and
turn IDs, the dispatcher run ID, and the exact Git root of `session_meta.cwd`.
The root can be the canonical checkout when the lane starts `codex exec -C`
there, even if the worker later creates another worktree. Do not substitute that
later worktree for the session's recorded root.

The supported primary capture path requires native `session_meta.git` fields
`repository_url` and `commit_hash`. Capture verifies the native origin, recorded
revision and working directory against the supplied binding and the local Git
repository. The compatibility argument `--candidate-sha` means the native
session's **initial revision**, not the worker's eventual output or tested SHA.

```bash
python3 scripts/selected_rollout.py \
  --rollout /absolute/path/to/the/real/rollout.jsonl \
  --repo-root /absolute/git/root/of/native/session/cwd \
  --repo-remote https://github.com/K0stIa/srif_vio.git \
  --task-id ACTUAL_EXTERNAL_TASK_REFERENCE \
  --run-id ACTUAL_DISPATCHER_RUN_ID \
  --candidate-sha FULL_NATIVE_INITIAL_COMMIT_HASH \
  --enqueue
```

The paths and uppercase values above are placeholders. Use the service user's
existing home and Codex home; do not create another identity merely to make a
capture pass. Omitting `--enqueue` validates the selected projection but does
not enqueue or deliver it. An external task reference in these arguments is a
caller claim, so it alone never links a session to a canonical board item.

If native Git metadata is absent, the existing fallback accepts only a private
`srif.codex-readonly-run.v1` receipt under
`~/.local/state/srif-observability/run-bindings/<run-id>.json`. Its session, task,
run, repository and interval must match; both recorded pre/post heads must equal
the supplied SHA. This fallback supports an actually unchanged audited head.
It cannot qualify a Build invocation that changes HEAD. Do not copy an earlier
audit receipt or write an inferred unchanged-head receipt for a new worker.

The snapshot exposes revision meaning explicitly:

| Binding scope | Session `base_sha` | Session `sha` | Scientific `tested_sha` |
| --- | --- | --- | --- |
| `session_initial_revision` | Native initial revision | Unknown | Unknown |
| `invocation_pre_post_head` | Unknown | Observed unchanged audited head | Unknown |
| Legacy binding without a scope | Unknown | Unknown; raw observed revision retained in source metadata | Unknown |

The original bound revision is retained as
`source_observation.observed_revision_sha`. ECC marks `revision_scope` and
`tested_sha=unknown` in its derived session description. ECC's `worktree_base`
remains the observed bound revision for compatibility; it is not a test result.
Only a separately verified scientific receipt can establish a tested revision.

## Independent delivery pins

Before enqueue, the existing Nasiko Codex integration must have content capture
and chat history disabled. `selected_rollout.py` writes metadata sidecars beneath
`~/.local/state/srif-observability/session-bindings/<destination-hash>/` and the
native Nasiko queue beneath `~/.nasiko/integrations/queue/<cluster-hash>/`.
Capture itself makes no network request. The normal `nasiko agents sync` command
drains all due native queue records, not only the selected session.

After delivery, independently read back the exact native event from the Nasiko
database and its correlated Tempo trace and Loki log. Persist the verified
`srif.native-delivery-readback.v1` receipt in the configured private
`native_delivery_dir`, then pin the SHA256 of the exact receipt bytes. A receipt
claim or queue acknowledgement alone is insufficient evidence for this step.

The private collector profile accepts the following fields:

```json
{
  "native_sessions_dir": "/home/kos/.local/state/srif-observability/session-bindings",
  "native_delivery_dir": "/private/native-delivery-receipts",
  "native_delivery_receipt_sha256": "KEEP_THE_EXISTING_LEGACY_AUDIT_RECEIPT_PIN",
  "native_delivery_receipts": {
    "ACTUAL_NEW_EVENT_UUID": "SHA256_OF_ITS_INDEPENDENT_VERIFIED_READBACK_RECEIPT"
  }
}
```

This is a configuration template, not a deployed configuration. The new mapping
is keyed by **event UUID**, because a session can contain multiple completed
turns. Each receipt must match the sidecar's event, session, turn, run, revision,
event hash, complete binding, native clocks and usage. Adding a new mapping does
not replace the old audit's independent legacy pin. An explicitly supplied
event pin takes precedence over the legacy pin, including an invalid or
mismatching value. Missing, altered or wrongly bound receipts leave that event
unverified. A bad new receipt does not invalidate another event's valid receipt.

The existing bounded scan limits still apply: at most 20 delivery JSON files and
20 sidecar JSON files per destination are collected in one scan. Check source
coverage and truncation before claiming every session is visible.

## Canonical task links stay independent

This route publishes validated session metadata to the SRIF snapshot and
projects independently verified deliveries to the derived ECC database. It
leaves `task_id=null` and `linked=false` unless a separate implemented source
adapter can establish the canonical identity. Supplying a non-null
`canonical_vio_task_id` in a selected-rollout sidecar is rejected. A receipt
delivery pin cannot promote a caller-supplied task reference to a canonical
assignment. A generic ECC linkage entry does not override an already observed
native session.

Native admission capture is a different route. Its session ID belongs to the
admission reviewer and must not be reused for a Build worker. A proof-factory
queue or replay receipt is a runtime/scientific record, not a Codex session.
GitHub Project items and standalone Linear issues remain separate task domains.

The optional [native invocation observer](native-invocation-link.md) can supply
the separate source binding for a newly launched selected Project 2 invocation.
It observes actual kernel process ancestry and the Codex process's open rollout
FD, then requires an independently pinned receipt and an exact canonical item
join. It does not change the selected-rollout sidecar's authority or infer a link
from its caller-supplied task label.

The inspected native lane/wave output provides lane results and QA head
receipts, but no worker session ID. It cannot by itself prove a worker session
to dispatcher run binding. That missing source link must be observed from the
actual invocation before adding a task join; similarity of issue strings,
timestamps, branch names or directories is insufficient.

## Bounded acceptance for a fresh real worker

1. Confirm the actual completed rollout, session/turn IDs, native initial Git
   revision and source working directory. Record absent metadata as unknown.
2. Capture metadata once, sync through the existing native integration, and
   compare the database payload, Tempo trace and Loki correlation for that exact
   event. Keep this receipt separate from historical audit receipts.
3. Add the event's independent receipt pin and publish one collector snapshot.
   Check source coverage, the real session/run IDs, revision scope, original
   clocks and usage, and preservation of the historical audit verification.
4. Read back the same session in SRIF and the derived ECC database. Verify the
   canonical task link only when an implemented adapter can validate its actual
   source binding; otherwise report the link as unknown. Neither delivery nor
   dashboard visibility is a mathematical proof, numerical verification or
   trajectory-quality result.

For a re-enabled native hook, review its exact `allowed_roots`,
`allowed_common_dirs`, `allowed_origins`, `allowed_transcript_roots` and
`watermark_iso` against the new local checkouts. Avoid a broad home-directory
allowlist. The hook guard and selected-rollout capture use different validation
paths; enabling the hook does not establish missing canonical task provenance.
