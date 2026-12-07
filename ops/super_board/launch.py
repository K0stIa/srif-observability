#!/usr/bin/python3 -IBS
"""Verify the bound release before loading an installed entry point."""
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import stat
import sys


def fingerprint(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected a regular file at {path}")
    return {"sha256": sha256(path.read_bytes()).hexdigest(),
            "mode": stat.S_IMODE(path.stat().st_mode)}


def verify_runtime(runtime, digest):
    if runtime.resolve() != runtime:
        raise ValueError("runtime directory must not be a symlink")
    manifest = runtime / "manifest.json"
    if fingerprint(manifest)["sha256"] != digest:
        raise ValueError("installed runtime manifest digest changed")
    files = json.loads(manifest.read_text())["files"]
    for name, pinned in files.items():
        path = runtime / name
        if not path.is_relative_to(runtime) or path.resolve() != path or fingerprint(path) != pinned:
            raise ValueError(f"installed runtime file changed: {name}")
    installed = {str(path.relative_to(runtime)) for path in runtime.rglob("*") if not path.is_dir() or path.is_symlink()}
    if installed != files.keys() | {"manifest.json"}:
        raise ValueError("unexpected file in installed runtime")


def main():
    home = Path.home()
    config = home / ".config/super-board/srif-observability"
    releases = home / ".local/share/srif-observability-pipeline"
    binding_path = config / "binding.json"
    if config.resolve() != config or binding_path.is_symlink():
        raise ValueError("binding path is redirected")
    binding = json.loads(binding_path.read_text())
    digest = binding["runtime_sha256"]
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("invalid release digest")
    runtime = releases / ("release-" + digest)
    if binding["runtime"] != str(runtime):
        raise ValueError("binding names a different release")
    verify_runtime(runtime, digest)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(runtime))
    if sys.argv[1:] == ["broker"]:
        broker_config = config / "broker.json"
        fingerprint(broker_config)
        broker_binding = json.loads(broker_config.read_text())
        if any(broker_binding[name] != binding[name] for name in ("runtime", "runtime_sha256", "profile_sha256")):
            raise ValueError("role broker config differs from the installed release binding")
        template = json.loads((runtime / "broker/clients/broker.example.json").read_text())
        if broker_binding["branch"] != template["branch"]:
            raise ValueError("role broker branch differs from the installed release")
        sys.argv[1:] = ["--config", str(broker_config)]
        runpy.run_path(str(runtime / "broker/role_broker.py"), run_name="__main__")
    else:
        runpy.run_path(str(runtime / "dispatch.py"), run_name="__main__", init_globals={"VERIFIED_BINDING": binding})


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Super Board held: {error}", file=sys.stderr)
        sys.exit(75)
