# SRIF observability Canvas publisher

The bundle targets `K0stIa/srif-observability`, branch `main`, Project 5, and
publisher `c0de-b0tik` (358874608). The isolated read-only agent profile is
`686a88fd-d31c-43c8-b6c0-5270d6d607c8`. The bundle denies the original VIO
automation ID and the four IDs already reserved by the publisher. It uses the
new enrollment's own Canvas KV namespace.

## Build and verify locally

Use Python 3.11 or later and the operator's captured VIO Canvas archive, with
SHA-256 `083a325be8dfb253b1f12aeaa392dd88fb0a27dccea8cc9d2bf63018f504f7d1`.
Keep the archive outside the repository. Set `capture` and `out` to the
local archive and a new output directory.

```bash
capture=/absolute/path/to/template.tar.gz
out=/absolute/path/to/publisher-build
python3 -B ops/super_board/publisher_bundle.py --template "$capture" --output-dir "$out"
SRIF_CANVAS_PUBLISHER_TEMPLATE="$capture" PYTHONPATH=src:. \
  python3 -B -m unittest discover -s tests -p test_super_board_publisher.py -v
sha256sum "$out/publisher.tar.gz" "$out/manifest.json"
```

Compare the bundle digest with `bundle_sha256` in `manifest.json`. The
manifest also records the input digest, each output member's digest, and the
target scope. The tests rebuild from the real archive, compile each Python
member, and exercise the generated guards with local fixtures.

## Enroll inactive

1. Upload only the verified `publisher.tar.gz` through the current Canvas
   bundle-upload API. Capture the exact `tarball_path` returned by the upload.
2. Set `uploaded_tarball_path` to that returned value and render the local
   enrollment template. It starts with a null path.

   ```bash
   jq -e --arg path "${uploaded_tarball_path:?Set the path returned by Canvas upload}" \
     'select(.active == false and .tarball_path == null) | .tarball_path = $path' \
     "$out/inactive-enrollment.json" > "$out/enrollment-values.json"
   ```

3. Map those values into the current Canvas create-automation API. Confirm
   that the API supports creating the automation inactive in the same request.
   Create a new registration with the reviewed polling schedule, the uploaded
   `tarball_path`, the isolated profile ID, and entry point
   `python3 publisher.py --config config.json` from the archive root.
4. Read back the new registration. Record the returned ID, inactive status,
   uploaded path, entry point, and profile ID. The ID must differ from
   `08ec9899-c732-451c-b5e6-0078f3dd8647` and the four reserved IDs. Leave the
   registration inactive.

## Activation prerequisites

- `SRIF_OBSERVABILITY_OPENHANDS_GITHUB_TOKEN` and
  `SRIF_OBSERVABILITY_GITHUB_READ` are intended credential references.
  Provisioning and qualification are pending. Qualify the actual target
  publisher for its expected identity and scoped review write. Qualify the
  review agent's separate read-only access. The existing actor probe returned
  `push=false` for the target repository and `INSUFFICIENT_SCOPES`
  (`read:project`) for Project 5.
- Confirm at the Canvas boundary that this automation receives only the
  observability read secret in its agent profile and that the publisher write
  secret is unavailable to the review agent. The VIO publisher requires its
  own exact singleton read-secret set under the same profile ID. Verify
  per-automation secret isolation before activation. A repository grant to
  the shared GitHub account may broaden the reach of the existing
  `repo`-scoped VIO credential.
- Verify the target subscription and profile bindings through the authorized
  activation process. An inactive registration completes enrollment. An
  end-to-end result requires observed publication for the current trusted QA
  handoff and exact head, followed by the native Reviewer and human merge
  gate.
