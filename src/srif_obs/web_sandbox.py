"""Launch only observer web roles in a minimal, credential-free filesystem.

The collector is deliberately outside this launcher: it reads authenticated
sources and publishes bounded snapshots. Web roles receive those projections.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
from typing import Mapping


ROLES = ("dashboard", "ecc-pane", "ecc-proxy", "nasiko-proxy")
PORTS = {"dashboard": 18443, "ecc-pane": 18455, "ecc-proxy": 18445, "nasiko-proxy": 18444}
PROXY_ENV = ("ECC_ALLOWED_HOSTS", "ECC_ALLOWED_ORIGINS")


def _path(path: Path, *, directory: bool) -> Path:
    resolved = path.resolve(strict=True)
    if (directory and not resolved.is_dir()) or (not directory and not resolved.is_file()):
        raise ValueError(f"wrong input type: {path}")
    return resolved


def _c000_blob_target(published: Path, state: Path) -> Path | None:
    """Admit only the existing content-addressed C000 artifact store."""
    link = published / "c000-blobs"
    if not link.is_symlink():
        if link.exists() and not link.is_dir():
            raise ValueError("c000-blobs must be a directory or an approved artifact-store symlink")
        return None
    target = _path(link, directory=True)
    try:
        relative = target.relative_to(state)
    except ValueError as error:
        raise ValueError("C000 blob store is outside the private observer artifact root") from error
    if len(relative.parts) != 3 or relative.parts[0] != "c000-source" or relative.parts[2] != "blobs":
        raise ValueError("C000 blob store must be c000-source/<capture>/blobs")
    if Path(os.readlink(link)) != target:
        raise ValueError("C000 blob link must name the canonical absolute artifact store")
    for item in target.iterdir():
        if item.is_symlink() or not item.is_file() or re.fullmatch(r"[0-9a-f]{64}", item.name) is None:
            raise ValueError("C000 blob store contains an unexpected non-artifact entry")
    return target


def build_command(
    role: str,
    *,
    source_dir: Path,
    state_root: Path,
    node: Path = Path("/usr/bin/node"),
    port: int | None = None,
    max_age_seconds: int = 900,
    probe: bool = False,
    environment: Mapping[str, str] | None = None,
) -> tuple[list[str], dict[str, str]]:
    """Build a fixed-role command. No arbitrary command or extra mount option."""
    if role not in ROLES:
        raise ValueError("unknown web role")
    listen_port = PORTS[role] if port is None else port
    if not 1 <= listen_port <= 65535:
        raise ValueError("invalid port")
    if type(max_age_seconds) is not int or not 1 <= max_age_seconds <= 604_800:
        raise ValueError("max_age_seconds must be an integer between 1 and 604800")
    state = _path(state_root, directory=True)
    source = _path(source_dir, directory=True)
    _path(source / "srif_obs" / "__init__.py", directory=False)
    env_in = os.environ if environment is None else environment

    command = [
        "/usr/bin/bwrap", "--die-with-parent", "--new-session",
        "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
        "--cap-drop", "ALL", "--ro-bind", "/usr", "/usr",
    ]
    for system_path in ("/bin", "/lib", "/lib64"):
        if Path(system_path).exists():
            command.extend(["--ro-bind", system_path, system_path])
    # Runtime metadata only. No host home, /run sockets, auth stores or worktree.
    for system_path in ("/etc/ld.so.cache", "/etc/passwd", "/etc/group", "/etc/localtime"):
        if Path(system_path).exists():
            command.extend(["--ro-bind", system_path, system_path])
    command.extend([
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--dir", "/root", "--chdir", "/", "--clearenv",
    ])
    child_env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC"}
    visible_paths: list[str] = []
    write_targets: list[str] = []

    if role == "ecc-pane":
        runtime = _path(state / "vendor" / "ecc", directory=True)
        scoped = _path(state / "ecc", directory=True)
        expected = {"srif_ecc2.db", "srif_state.db", "ecc2.toml", "proxy.env"}
        for item in scoped.iterdir():
            snapshot_temporary = item.name.startswith((".srif_ecc2.db.", ".srif_state.db."))
            if item.is_symlink() or not item.is_file() or (item.name not in expected and not snapshot_temporary):
                raise ValueError(f"unexpected file in ECC projection directory: {item.name}")
        for name in ("srif_ecc2.db", "srif_state.db", "ecc2.toml"):
            _path(scoped / name, directory=False)
        # The approved projection directory has no auth material. A directory
        # bind, unlike individual file binds, observes atomic DB replacements.
        for name in ("scripts", "assets", "node_modules"):
            part = _path(runtime / name, directory=True)
            command.extend(["--ro-bind", str(part), f"/ecc-runtime/{name}"])
        package = _path(runtime / "package.json", directory=False)
        executable = _path(node, directory=False)
        if not os.access(executable, os.X_OK):
            raise ValueError("Node runtime is not executable")
        command.extend([
            "--ro-bind", str(package), "/ecc-runtime/package.json",
            "--ro-bind", str(executable), "/runtime/node",
            "--ro-bind", str(scoped), "/ecc",
        ])
        visible_paths = ["/ecc/srif_ecc2.db", "/ecc/srif_state.db", "/ecc/ecc2.toml", "/ecc-runtime/scripts/control-pane.js"]
        write_targets = ["/ecc"]
        payload = [
            "/runtime/node", "/ecc-runtime/scripts/control-pane.js", "--read-only", "--no-open",
            "--host", "127.0.0.1", "--port", str(listen_port),
            "--db", "/ecc/srif_ecc2.db", "--state-db", "/ecc/srif_state.db", "--config", "/ecc/ecc2.toml",
        ]
    else:
        module = {"dashboard": "server", "ecc-proxy": "ecc_proxy", "nasiko-proxy": "nasiko_proxy"}[role]
        _path(source / "srif_obs" / f"{module}.py", directory=False)
        command.extend(["--ro-bind", str(source), "/app"])
        child_env.update({"PYTHONPATH": "/app", "PYTHONDONTWRITEBYTECODE": "1"})
        visible_paths = [f"/app/srif_obs/{module}.py"]
        write_targets = ["/app"]
        payload = ["/usr/bin/python3", "-B", "-m", f"srif_obs.{module}"]
        if role == "dashboard":
            published = _path(state / "published", directory=True)
            command.extend(["--ro-bind", str(published), "/published"])
            visible_paths.append("/published")
            write_targets.append("/published")
            blob_target = _c000_blob_target(published, state)
            if blob_target is not None:
                # The published link is absolute. Materialize only its exact
                # read-only target, never the surrounding private state/home.
                command.extend(["--ro-bind", str(blob_target), str(blob_target)])
                visible_paths.append("/published/c000-blobs")
                write_targets.append("/published/c000-blobs")
            payload.extend(["--publish-dir", "/published", "--host", "127.0.0.1", "--port", str(listen_port), "--max-age-seconds", str(max_age_seconds)])
        else:
            payload.extend(["--listen-host", "127.0.0.1", "--listen-port", str(listen_port)])
            if role == "ecc-proxy":
                for name in PROXY_ENV:
                    value = env_in.get(name, "")
                    if len(value) > 4096 or "\x00" in value or "\n" in value:
                        raise ValueError(f"invalid {name}")
                    if value:
                        child_env[name] = value

    for name, value in child_env.items():
        command.extend(["--setenv", name, value])
    if probe:
        # No secret is opened. A failed write to a random name verifies the bind
        # is read-only; if a regression permits it, remove only that new file.
        probe_config = {
            "role": role, "visible": visible_paths, "write_targets": write_targets,
            "forbidden": [str(Path.home() / ".config/gh/hosts.yml"), str(Path.home() / ".ssh"), str(state / "nasiko/secrets"), "/run/user"],
        }
        probe_code = """
import errno,json,os,uuid
from pathlib import Path
c=json.loads(__import__('sys').argv[1])
checks={'role':c['role'],'pid':os.getpid(),'visible':{p:Path(p).exists() for p in c['visible']},'forbidden_visible':{p:Path(p).exists() for p in c['forbidden']},'auth_environment_names':[k for k in os.environ if k.startswith(('GH_','GITHUB_','AWS_')) or k in ('SSH_AUTH_SOCK','ANTHROPIC_API_KEY','OPENAI_API_KEY')],'readonly':{}}
status=dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
checks['no_new_privileges']=status.get('NoNewPrivs','').strip()=='1'
checks['effective_capabilities']=status.get('CapEff','').strip()
for directory in c['write_targets']:
 p=Path(directory)/('.sandbox-probe-'+str(uuid.uuid4()))
 try:
  fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.close(fd);p.unlink();checks['readonly'][directory]=False
 except OSError as e: checks['readonly'][directory]=(e.errno==errno.EROFS)
checks['ok']=all(checks['visible'].values()) and not any(checks['forbidden_visible'].values()) and not checks['auth_environment_names'] and all(checks['readonly'].values()) and checks['pid']<=2 and checks['no_new_privileges'] and int(checks['effective_capabilities'],16)==0
print(json.dumps(checks,sort_keys=True))
raise SystemExit(0 if checks['ok'] else 1)
"""
        payload = ["/usr/bin/python3", "-I", "-B", "-c", probe_code, json.dumps(probe_config)]
    command.extend(["--", *payload])
    # Clear inherited authority for bwrap itself as well as its web child.
    return command, {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=ROLES)
    parser.add_argument("--source-dir", required=True, type=Path)
    parser.add_argument("--state-root", required=True, type=Path)
    parser.add_argument("--node", type=Path, default=Path("/usr/bin/node"))
    parser.add_argument("--port", type=int)
    parser.add_argument("--max-age-seconds", type=int, default=900)
    parser.add_argument("--probe", action="store_true")
    args = parser.parse_args()
    try:
        command, environment = build_command(**vars(args))
        os.execve(command[0], command, environment)
    except (OSError, ValueError) as error:
        print(f"web sandbox refused startup: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
