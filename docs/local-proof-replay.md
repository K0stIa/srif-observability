# Prepare local proof replay on minis

Use this procedure for the deployed proof-factory transport whose SHA-256 is
`9141aa31ae8049589e491a67c5422b12c4ac4905489782b56ce49ce9569c3388`.
Keep the original release available for rollback. Prepare a separate inactive
release copy before switching its service configuration.

1. Set absolute paths for the original module, its counterpart in the inactive
   release copy, and a private preparation receipt. Leave the output module path
   absent. If the inactive copy already contains that module, move that copy
   aside first. The helper never replaces an existing file, including an
   unmodified copy of the original module.
2. Run the preparation helper.

```bash
python3 deploy/prepare_local_proof_replay.py \
  --source "$ORIGINAL_RELEASE/scripts/proof-factory/openhands/replay_transport.py" \
  --output "$STAGED_RELEASE/scripts/proof-factory/openhands/replay_transport.py" \
  --receipt "$MIGRATION_STATE/local-proof-replay-preparation.json"
```

3. Check the receipt and output hash. The prepared module must have SHA-256
   `fc2abc5c5fdb4a0925aea3b57c3739e0760f8f322ae044c99f15a3145603e480`.
   A repeat invocation verifies the existing output and preserves its receipt.
4. Qualify the prepared transport using the original deployed source as the
   private fixture. Keep that source outside this repository.

```bash
SRIF_REPLAY_SOURCE="$ORIGINAL_RELEASE/scripts/proof-factory/openhands/replay_transport.py" \
  PYTHONPATH=src:scripts:tests python3 -m unittest test_local_proof_replay -v
```

5. Run the original proof-factory `test_openhands_replay.py` against a private
   copy of the runtime containing the prepared module. Keep the default transport
   for that regression run.
6. Set `VIO_OPENHANDS_REPLAY_TRANSPORT=local` only for the relocated queue
   worker after its original owner is fenced. Keep the existing
   `VIO_OPENHANDS_REPLAY_DEPS` binding.
7. Complete a new bounded task through the actual queue and independent reviewer.
   Record its exact candidate, review, Lean log, and completion receipts.

The local command invokes the same installed receiver at
`$HOME/.local/share/srif-openhands-review/replay-v1/replay_transport.py`
with the current Python executable. The receiver still owns its private stage,
lock, independent OpenHands container, and review identity. The request archive,
review validation, candidate binding, checker hash, and Lean log hash retain the
original implementation. An unset variable keeps SSH. An unsupported value fails
before any subprocess starts.

The helper opens each parent component without following symlinks and keeps those
directory descriptors open through preparation. It atomically creates each final
name without replacing an existing entry. A concurrent winner must contain the
expected bytes. The helper verifies the receipt after creation or a lost race and
completes every source, output, and receipt content check before its final pass
that confirms each recorded parent path still names the opened directory. That
final pass is the preparation handoff point; no artifact reads or writes follow
it before success is returned. The checks cannot prevent later path or file
changes by a process with the same user's permissions. Verify the output and
receipt again at the deployment gate.

A failure can leave an unclaimed prepared module. Repeat preparation with the
same paths to recover a missing receipt. A conflicting receipt remains unchanged
and causes failure. Keep staging inactive until preparation succeeds. The helper
does not activate services or alter the original release, task records,
credentials, or acceptance rules.

The host tests use a synthetic local receiver and Git fixture. They check the
transport and receipt validation. They do not run Lean, OpenHands, or a real task.
The filesystem race tests use synthetic source pins and run without private
fixtures. They exercise a replaced staging parent, a competing output file, and
two preparations sharing one receipt.
The seven tests that require the deployed source are explicitly skipped when
`SRIF_REPLAY_SOURCE` is absent. A deployment qualification must supply the
pinned source and complete all sixteen tests without skips, then perform step 7.

To roll back, fence the relocated worker and restore the original release and
its previous transport setting through the migration runbook. Keep both the
original release and preparation receipt.
