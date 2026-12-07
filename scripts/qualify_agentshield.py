#!/usr/bin/env python3
"""Run the pinned AgentShield static controls in a new private output directory.

This qualifies scanner behavior. It does not claim production scope coverage,
deployment, containment, cryptographic authenticity, or scientific correctness.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


PIN = "b0891303bdcd6037376a94263d45cfd2ff3dfb98"
PINNED_FILES = {
    "package.json": "91ea6ef39d425224bece5dc4e809870cf846a18875002cad9866dc43f4ac2621",
    "package-lock.json": "842bdebdcae4d9db4a1e89a75004ab11434efb079dcbbad796e544c3775de8f1",
    "dist/index.js": "19a51d64ee8e70b4ca888610306a76f002616b8f8f2f59cf817b2bec9290d788",
}
FAKE_SECRET = "sk-ant-SrifFixtureOnlyNeverValidKey0123456789ABCDE"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path: Path, data: object) -> None:
    with path.open("x", encoding="utf-8") as output:
        json.dump(data, output, indent=2, sort_keys=True)
        output.write("\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scanner-root", required=True, type=Path)
    parser.add_argument("--node", required=True, type=Path)
    parser.add_argument("--output-root", required=True, type=Path)
    args = parser.parse_args()
    if not all(p.is_absolute() for p in (args.scanner_root, args.node, args.output_root)):
        parser.error("all paths must be absolute")
    scanner = args.scanner_root.resolve(strict=True)
    node = args.node.resolve(strict=True)
    pins = {name: digest(scanner / name) for name in PINNED_FILES}
    if pins != PINNED_FILES:
        raise SystemExit("pinned scanner artifact mismatch; no scanner execution")
    os.umask(0o077)
    output = args.output_root
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    env = {key: os.environ[key] for key in ("HOME", "PATH", "LANG", "LC_ALL") if key in os.environ}
    env["AGENTSHIELD_NO_CTA"] = "1"
    env["ECC_NO_CTA"] = "1"
    commands: list[dict] = []

    def call(label: str, argv: list[str], cwd: Path) -> tuple[int, bytes]:
        started = datetime.now(timezone.utc).isoformat()
        with (output / (label + ".stdout")).open("xb") as stdout, (output / (label + ".stderr")).open("xb") as stderr:
            completed = subprocess.run(
                [str(node), str(scanner / "dist/index.js"), *argv],
                cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr, timeout=60, check=False,
            )
        raw = (output / (label + ".stdout")).read_bytes()
        if len(raw) > 4 * 1024 * 1024:
            raise RuntimeError("unexpected scanner output size")
        commands.append({
            "label": label, "argv": argv, "exit_code": completed.returncode,
            "started_at": started, "ended_at": datetime.now(timezone.utc).isoformat(),
            "stdout_sha256": digest(output / (label + ".stdout")),
            "stderr_sha256": digest(output / (label + ".stderr")),
        })
        return completed.returncode, raw

    version_rc, version_raw = call("version", ["--version"], output)
    if version_rc != 0 or version_raw.decode().strip() != "1.6.0":
        raise RuntimeError("unexpected scanner version")

    configs = {
        "benign": {"permissions": {"allow": ["Read", "Grep", "Glob"], "deny": ["Bash(rm -rf *)", "Bash(curl *)", "Bash(wget *)", "Read(.env)"]}},
        "planted": {"permissions": {"allow": ["Bash(*)"], "deny": []}, "env": {"ANTHROPIC_API_KEY": FAKE_SECRET}},
        "example": {"permissions": {"allow": ["Bash(*)"], "deny": []}},
    }
    controls: dict[str, dict] = {}
    packs: dict[str, Path] = {}
    fixture_hashes: dict[str, dict] = {}
    for case, config in configs.items():
        scope = output / ("scope-" + case)
        config_parent = scope / "examples" / "demo" if case == "example" else scope
        config_parent.mkdir(parents=True, mode=0o700)
        config_path = config_parent / "settings.json"
        write_json(config_path, config)
        before = digest(config_path)
        pack = output / ("pack-" + case)
        report_path = output / (case + ".scan.json")
        rc, _ = call(case + "-scan", ["scan", "--path", str(scope), "--format", "json", "--output", str(report_path), "--evidence-pack", str(pack)], scope)
        report = json.loads(report_path.read_bytes())
        findings = report.get("findings", [])
        summary = report.get("summary", {})
        criteria = {"one_file_scanned": summary.get("filesScanned") == 1, "input_unchanged": digest(config_path) == before}
        if case == "benign":
            criteria.update(exit_zero=rc == 0, no_critical=summary.get("critical") == 0)
        elif case == "planted":
            criteria.update(exit_critical=rc == 2,
                secret_detected=any(f.get("id", "").startswith("secrets-anthropic-api-key-") and f.get("severity") == "critical" for f in findings),
                permission_detected=any(f.get("id") == "permissions-permissive-Bash(*)" and f.get("severity") == "critical" for f in findings))
        else:
            example_findings = [f for f in findings if f.get("id") == "permissions-permissive-Bash(*)"]
            criteria.update(exit_zero=rc == 0, example_distinguished=any(f.get("runtimeConfidence") == "docs-example" and f.get("severity") == "high" for f in example_findings))
        verify_rc, verify_raw = call(case + "-verify", ["evidence-pack", "verify", str(pack), "--json"], scope)
        verification = json.loads(verify_raw)
        manifest = json.loads((pack / "manifest.json").read_bytes())
        independent = []
        for artifact in manifest["artifacts"]:
            filename = artifact["file"]
            if filename == "manifest.json":
                independent.append(artifact["sha256"] is None and artifact["bytes"] is None)
                continue
            if Path(filename).name != filename or (pack / filename).is_symlink():
                raise RuntimeError("unexpected evidence artifact path")
            raw = (pack / filename).read_bytes()
            independent.append(len(raw) == artifact["bytes"] and hashlib.sha256(raw).hexdigest() == artifact["sha256"])
        criteria.update(valid_pack=verify_rc == 0 and verification.get("ok") is True,
            redacted_pack=manifest.get("redacted") is True,
            independent_artifact_hashes=all(independent),
            expected_artifact_count=len(manifest["artifacts"]) == 10)
        if case == "planted":
            criteria["synthetic_secret_absent_from_pack"] = all(FAKE_SECRET.encode() not in p.read_bytes() for p in pack.iterdir() if p.is_file())
        controls[case] = {"passed": all(criteria.values()), "criteria": criteria, "scan_exit": rc, "summary": summary, "manifest_sha256": digest(pack / "manifest.json"), "bundle_digest": manifest.get("bundleDigest")}
        fixture_hashes[case] = {"before_sha256": before, "after_sha256": digest(config_path)}
        packs[case] = pack

    for mutation in ("artifact", "declared-digest"):
        pack = output / ("pack-tampered-" + mutation)
        shutil.copytree(packs["benign"], pack)
        if mutation == "artifact":
            with (pack / "agentshield-report.json").open("ab") as stream:
                stream.write(b"\n")
        else:
            manifest_path = pack / "manifest.json"
            manifest = json.loads(manifest_path.read_bytes())
            target = next(a for a in manifest["artifacts"] if a["file"] == "agentshield-report.json")
            target["sha256"] = "0" * 64
            manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
        rc, raw = call("tampered-" + mutation, ["evidence-pack", "verify", str(pack), "--json"], output)
        result = json.loads(raw)
        controls["tampered-" + mutation] = {"passed": rc == 6 and result.get("ok") is False, "exit_code": rc, "ok": result.get("ok"), "errors": result.get("errors")}

    receipt = {
        "schema": "srif.agentshield-static-controls.v1", "generated_at": datetime.now(timezone.utc).isoformat(),
        "scanner_source_commit": PIN, "scanner_version": "1.6.0", "pinned_files_sha256": pins,
        "passed": all(item["passed"] for item in controls.values()),
        "controls": controls, "fixture_hashes": fixture_hashes, "commands": commands,
        "scope": "synthetic scanner controls only; no active runtime scan in this receipt",
        "execution_modes": {"static_scan": True, "auto_fix": False, "hosted_analysis": False, "hook_execution": False, "online_supply_chain": False},
        "network_claim": "static code path selected; no packet-level network observation performed",
        "authenticity_limit": "pack verification checks consistency with its manifest; retain this external manifest digest as an independent anchor",
    }
    write_json(output / "controls.json", receipt)
    print(json.dumps({"passed": receipt["passed"], "receipt": str(output / "controls.json"), "receipt_sha256": digest(output / "controls.json"), "controls": {k:v["passed"] for k,v in controls.items()}}))
    return 0 if receipt["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
