# Bind a real selected dispatcher session to its canonical item

This is an opt-in observation path for the already authorized Project 2
dispatcher. `capture_native_invocation.py` launches the exact existing pinned
poller with one `--issue` and optional `--admit`. The poller remains the only
task-state writer. The dashboard never calls this wrapper, starts a worker,
admits a card, sets a status, or changes a gate.

## What establishes the link

The wrapper records the real Linux process ID and start-time ticks of the
launched dispatcher. It samples only descendants of that process. A session
qualifies when all of the following are observed together:

1. The native `codex exec` process is descended from that exact PID/start-time
   identity. A nested Codex command launched inside another Codex process is
   excluded.
2. An ancestor is the pinned `super-board-codex-wave.sh` script, including its
   native `python3 - SCRIPT` invocation. Following that script's CLI contract,
   `--cards` supplies an inline JSON array when its value starts with `[` after
   leading whitespace; otherwise it names a JSON file. The bounded original
   argument or file bytes must contain exactly the selected issue and are
   hashed without whitespace normalization. The script bytes match the
   deployment manifest. The observer reads no process environment or stdin.
3. The Codex process has the rollout JSONL open for writing in append mode.
   The owner's `/proc/.../fdinfo` flags are recorded; a read-only history reader
   cannot qualify. The kernel FD and path refer to the same device/inode.
   During execution the observer inspects a bounded prefix and retains only its
   first `session_meta` record. `pread` preserves the writer's file position.
4. That native header supplies the source session ID, canonical working root,
   repository and initial Git SHA. The process ancestry is reread afterward to
   reject PID reuse, reparenting or command replacement during observation.
5. The existing read-only board capture binds the selected issue to one exact
   repository/project/item/content tuple. A caller label, matching time, branch
   name, rollout directory or human-readable CLI banner is insufficient.
6. After the dispatcher exits, the existing native rollout parser reads back
   the same observed file/header and retains completed turn IDs, original turn
   clocks and precise event-envelope clocks within the actual invocation.
   Earlier or later resumed turns are excluded. Prompts, responses, tool output
   and instruction contents are never copied into receipts or telemetry.

The recorded role is `selected_dispatch_descendant`. The wrapper does not
infer Build, QA, admission or review roles. The initial Git SHA remains
distinct from the code later produced or tested. No mathematical, numerical,
trajectory or task-completion verdict is created.

Linux lists a child under the thread that spawned it. Discovery therefore reads
the `children` files of every observed thread of each already-qualified process,
deduplicates their child PIDs and verifies each child's PPID against the process
leader. It does not scan unrelated `/proc` processes. The bounds are 512 threads
per process, 64 KiB per thread's child list, 512 distinct child PIDs per process
and 512 processes in the invocation tree. Disappearing threads are skipped
individually; the existing ancestry and PID/start-time checks still apply.

## Explicit launch

Complete the single-owner cutover first. Use the existing service user's
authorized environment and a fresh board capture containing the new issue.
Replace every uppercase placeholder with an actually observed value:

```bash
PYTHONPATH=src python3 scripts/capture_native_invocation.py \
  --launcher /ABSOLUTE/PINNED/project-2-poll.py \
  --manifest /ABSOLUTE/PINNED/manifest.json \
  --manifest-sha256 ACTUAL_MANIFEST_SHA256 \
  --board-capture /ABSOLUTE/READ_ONLY_ATTEMPT/capture.json \
  --board-result /ABSOLUTE/READ_ONLY_ATTEMPT/result.json \
  --project-id ACTUAL_PROJECT_NODE_ID \
  --issue ACTUAL_NEW_ISSUE_NUMBER \
  --admit \
  --output-dir /ABSOLUTE/PRIVATE/NEW_INVOCATION_DIRECTORY
```

Only launcher SHA256
`b7dab5da59f3b5e94e30d453243dee2f190be3f12ec1002f9c66add15b311630`
is supported. The launcher itself still verifies the entire manifest before
dispatching. The wrapper preserves arguments and environment, and redirects
stdout/stderr to new private files. It does not reinterpret model output.

The output directory must not exist. It contains a pre-launch record, private
stdout/stderr logs and `<invocation-uuid>.json`. The invocation UUID is an
observation identity for this actual dispatcher process; it is not represented
as a native admission run ID. No earlier run receipt is reused.

The monitor samples open FDs every 200 ms. `observation_complete` means it
finished with the launched dispatcher and preserved source pins; it is **not**
a guarantee that every short-lived child was observed. Coverage is explicitly
`observed_open_fds_only`. Missing Git metadata, missing open FDs, unsupported
ancestry or ambiguous sessions produce no link. The monitor never kills a
dispatcher or worker when observation fails or is interrupted.

## Qualify and project

Read back the actual receipt, selected-wave source and native rollout identity.
Keep the receipt private and pin the SHA256 of its exact bytes independently in
the collector profile. Copy only the validated receipt into the configured
private receipt directory; do not publish raw logs or native rollouts.

```json
{
  "native_invocation_dir": "/PRIVATE/INVOCATION_RECEIPTS",
  "native_invocation_host": "ACTUAL_EXECUTION_HOST",
  "native_invocation_receipts": {
    "ACTUAL_INVOCATION_UUID": "SHA256_OF_EXACT_INDEPENDENTLY_READ_BACK_RECEIPT"
  }
}
```

The map is limited to 128 explicit receipts, each bounded to 2 MiB. A receipt
must bind the configured host, project and exact launcher. Two receipts claiming
the same session remove that link instead of selecting one. Changed, missing,
malformed or unpinned receipts cannot link sessions.

If a previously observed sidecar is missing from the current bounded scan, its
historical session and original clocks are retained, while its current canonical
link is removed from SRIF and the derived ECC label. The prior binding is kept
only as `historical_task_link` metadata. It can become a current link again only
after the sidecar and pinned invocation qualify together in a later scan.

For each actually observed completed worker, use `selected_rollout.py` with:

- `--run-id` equal to this actual invocation UUID;
- `--task-id` equal to the exact GitHub issue URL recorded by the selected scope;
- the native source session/working root and its initial revision, unchanged.

The existing native Nasiko sync and independent DB/Tempo/Loki delivery readback
remain separate. Delivery receipts do not establish task identity, and invocation
receipts do not establish successful telemetry delivery. The collector links only
when the selected-rollout session/turn identity, original clocks and exact
canonical item match the pinned invocation observation. Precise native event
envelope clocks qualify interval containment, while epoch-second turn clocks
retain their original resolution. Later turns of a resumed session cannot reuse
that link. The interval is a containment check, not the source of task identity.
It exposes the link in SRIF and the derived ECC row;
Nasiko continues to identify the same real source session and turn through its
native metadata event. No additional arbitrary fields are injected into Nasiko's
wire format.

ECC projects only delivery-verified turns. It copies a canonical link from the
session snapshot only when source session, turn, event and invocation identities
match that exact delivered sidecar. A later linked turn in a resumed session
cannot label an earlier delivered turn's timestamps or usage.
Existing derived ECC canonical labels are cleared and requalified from current
exact-turn deliveries within one transaction. A newly linked but undelivered
turn cannot preserve an older turn's label after that older sidecar disappears.

## Verification scope

Unit tests use explicitly synthetic process and board records, including wrong
issue, changed source pin, broken ancestry, duplicate session ownership, incorrect
initial SHA, malformed nested receipts, early dispatcher exit, resumed turns and
stale caller labels. A local Linux FD test confirms that reading the first
native-style record leaves an append writer's position untouched and excludes
read-only history readers. These
checks do not constitute a real VIO dispatch or host migration acceptance.

Host acceptance still requires one fresh authorized dispatch on minis, the real
descendant process/open-FD evidence, a matching completed rollout, independent
telemetry delivery and readback in SRIF/ECC/Nasiko. Keep a missing link unknown
until those facts exist.
