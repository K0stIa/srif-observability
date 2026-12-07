# Qualify the pinned AgentShield scanner

Use `scripts/qualify_agentshield.py` to check AgentShield's static scanner and evidence-pack verifier before using its findings as an infrastructure baseline.

The helper expects `affaan-m/agentshield` commit `b0891303bdcd6037376a94263d45cfd2ff3dfb98`, package version `1.6.0`, and Node.js 20 or newer. It verifies `package.json`, `package-lock.json`, and `dist/index.js` before executing the scanner. Install the pinned production dependencies with lifecycle scripts disabled. No global package, hook, service, hosted model key, or online supply-chain check is required.

```sh
python3 scripts/qualify_agentshield.py \
  --scanner-root /absolute/path/to/agentshield \
  --node /absolute/path/to/node \
  --output-root /absolute/path/to/new-private-controls-directory
```

The output directory must not exist. Its parent must exist. The helper creates private fixtures and reports with a restrictive umask and passes a reduced environment to Node.

## Controls

The benign configuration must scan without critical findings. A planted, invalid secret and broad shell permission must trigger their named critical rules. The same broad permission in an example directory must receive the scanner's example classification.

Every unchanged evidence pack must pass the native verifier and independent artifact length and SHA-256 checks. Separate copies with changed report bytes and a changed declared digest must both fail verification. Input fixture hashes must remain unchanged.

The helper exits zero only when every control passes. `controls.json` records the source pins, command outcomes, fixture hashes, and original evidence-pack manifest digests. The final console output contains only summary metadata.

## Baseline scope and limits

These controls contain synthetic data. They do not scan active project configurations or establish VIO correctness.

For a real baseline, select actual supported agent configuration files explicitly and preserve their source identities and global or project context. Record each discovered file. An arbitrary observer JSON, service unit, or other unsupported schema remains outside semantic scanner coverage. A zero-file scan is not a qualified baseline.

Keep raw scan JSON and logs private. Secret findings can retain values in `fix.before`. An evidence pack's redaction and integrity checks do not make its raw report safe to publish.

Pack verification checks consistency with the supplied manifest. It does not authenticate the author. Retain the original manifest digest in a separate trusted receipt. A valid pack can contain security findings and does not imply a clean security verdict.

Do not use auto-fix, execute candidate hooks, or change canonical task state as part of this qualification.

## Upstream references

- [Pinned package and runtime requirements](https://github.com/affaan-m/agentshield/blob/b0891303bdcd6037376a94263d45cfd2ff3dfb98/package.json)
- [Static scanner and CLI exit codes](https://github.com/affaan-m/agentshield/blob/b0891303bdcd6037376a94263d45cfd2ff3dfb98/src/index.ts)
- [Supported configuration discovery](https://github.com/affaan-m/agentshield/blob/b0891303bdcd6037376a94263d45cfd2ff3dfb98/src/scanner/discovery.ts)
- [Evidence-pack format and verification](https://github.com/affaan-m/agentshield/blob/b0891303bdcd6037376a94263d45cfd2ff3dfb98/src/evidence-pack/index.ts)
