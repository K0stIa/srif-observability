# Observation freshness

The HTTP server evaluates observation age when a page or status is requested. It
renders the homepage from the preserved `snapshot.json` and current `status.json`,
so a stopped collector or a failed collection does not leave a saved green HTML
banner visible indefinitely. The page reloads every 60 seconds without JavaScript.

The default maximum age is **900 seconds**, allowing three normal 300-second
capture intervals. Set an explicit deployment value with:

```sh
python3 -m srif_obs.server --publish-dir /absolute/published/path \
  --host 127.0.0.1 --port 18443 --max-age-seconds 900
```

The accepted range is 1–604800 seconds. This is an observation availability policy;
it does not change scientific thresholds, candidate SHA applicability, task state,
or evidence verdicts.

## Independent clocks

- **Publication age** uses the snapshot's original `generated_at`.
- **Operational capture age** uses `source_at` for `canonical_board`, `blade_native`
  and `blade_proof_factory`. These fields record successful source captures. A new
  collection attempt never substitutes for a missing or old capture timestamp.
- Historical evidence mtimes and native execution/heartbeat clocks are outside
  this age policy. A historical proof does not expire because it is old.

An unavailable operational source remains unavailable even when a prior capture
is retained. A partial/truncated capture may be fresh: its reported source health
and limitations remain visible separately. Missing, malformed, timezone-free or
future timestamps cannot establish freshness.
The collector status must name the same snapshot ID. During atomic publication of
separate files, an old status cannot certify a newly written snapshot.

## Read-only endpoints

| Endpoint | Behavior |
|---|---|
| `/`, `/index.html` | Current age warning and retained rows; HTTP 200 even when observation data is unavailable, so the reason stays visible. |
| `/freshness.json` | Derived publication/capture age and `observation_ready`; includes evaluation time and the original snapshot ID. |
| `/status.json` | Original collector status fields plus derived `freshness` and `observation_ready`. An unreadable status returns 503. |
| `/healthz` | Same derived status; 503 for an expired/unknown/unavailable snapshot, collector failure, mismatched publication status, or unavailable/expired/unknown operational capture. |
| `/snapshot.json` | Original published bytes, including retained data and scientific conclusions, unchanged. Use the freshness endpoint to assess current observation availability. |

Read-time views send `Cache-Control: no-store` and
`X-SRIF-Observation-State`. They do not rewrite published files, dispatch work,
renew clocks or mutate the canonical board. All POST/PUT/PATCH/DELETE requests
remain rejected.

The focused HTTP qualification starts the real handler, advances a controlled
clock without republishing, and verifies fresh-to-expired behavior, cached-source
age after a new publication, failures, invalid/future clocks, exact snapshot byte
preservation and mutation rejection. Run it with:

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -p 'test_freshness_http.py' -v
```
