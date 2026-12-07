# Preserve historical proof receipts after relocation

Historical `result.json` records contain absolute review paths from Blade. The
queue and Linear finalizer both validate those paths through `review_matches`.
This adapter preserves all existing result, review, dossier, and ticket bytes
while resolving their references against the copied state on minis.

## Runtime contract

Set both variables explicitly in the new, inactive proof runtime before cutover:

```sh
VIO_PROOF_LEGACY_STATE_ROOT=/home/k0stia/.local/state/srif-proof-factory
VIO_QUEUE_STATE=/home/kos/.local/state/srif-proof-factory
```

With the legacy variable absent, the resolver returns the original path. Setting
only `VIO_QUEUE_STATE` does not enable relocation. An empty or invalid legacy
configuration fails. Configured mode accepts only the exact old or copied root
followed by `evidence/ISSUE/BASE/HEAD/review.json`, optionally with `superseding/`
immediately before `review.json`. The three identity components must match the
arguments supplied to `review_matches`. There is no lookup by basename, directory
search, fallback to the old host, or old-home alias.

The resolver checks every directory in the new path and all three sibling files
with `lstat`. Symlinks, traversal, other identities, missing copied files and
non-regular evidence are rejected. It never reads the old root. The existing
PASS line, repository identity, issue/base/head, dossier hash and ticket digest
checks are unchanged. The sibling resolver is loaded by explicit filename rather
than by an unqualified module search.

These are path checks for a private, quiescent evidence tree. The original
verifier opens the files after resolution. The adapter does not prevent changes
between those checks and opens, malicious same-user rewrites, or hard-linked
files from being modified elsewhere. Fence the old writers, complete the final
copy, preserve historical files as immutable operational data, and retain one
dispatcher before using it. It does not resume unfinished attempts containing
other historical absolute workspace paths.

## Prepare without changing the deployed source

Use the preparation helper together with the reviewed
`prepare_local_proof_replay.py` from the same checkout. It reuses that helper's
anchored-directory, no-symlink, no-overwrite file installation functions. The
standalone runtime resolver has no dependency on either preparation helper.

Create an inactive output directory first. Its `lean_queue.py`,
`srif_proof_paths_v1.py` and `legacy-proof-paths-v1.receipt.json` must be absent or
already contain this exact preparation. The output queue must differ from the
source path. The source queue must match SHA-256
`afd1178cbaf3177fd48cdb018a8b29c4dc3d282fba54d25b79552c51fbf775b9`.

```sh
python3 -B deploy/prepare_legacy_proof_paths.py \
  --source /absolute/original/proof/lean_queue.py \
  --output-dir /absolute/inactive/proof
```

The helper checks the complete source hash and unique exact known function,
adds the sibling loader and one resolver call, and leaves the original function
body intact. It pins the resolver bytes, reads both sources again after writing,
and records deterministic source, output and resolver hashes. The source and
existing different outputs are never replaced. Partial exact preparations may
be retried; a conflicting file or receipt fails without overwriting it.
The receipt deliberately contains no host-specific source or output location.

## Qualification boundary

`tests/test_legacy_proof_paths.py` uses a synthetic queue containing the exact
observed `review_matches` function. Its source hash override exists only in the
tests; production preparation has no override flag. These tests exercise real
temporary files, old/new and superseding references, unchanged evidence bytes,
tamper rejection, sibling loading, wrong source rejection, no-overwrite retries,
and directory/receipt race regressions. They do not execute the full private
deployed queue.

Before deployment, run the helper against that actual queue, record the generated
queue hash, run its original tests, and validate all copied historical PASS
records read-only with the actual patched `review_matches`. Compare hashes of the
historical files before and after. Keep the new runtime inactive until those
checks and the existing migration cutover gates pass. This change makes no new
mathematical or trajectory-quality claim and modifies no proof policy.
