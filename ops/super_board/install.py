"""Install an inactive, verified Super Board profile from the native minis toolkit."""
import argparse
from hashlib import sha256
import fcntl
import json
import os
from pathlib import Path
import shutil
import tempfile

from launch import fingerprint, verify_runtime
from qa_transfer import atomic_write

SOURCE = Path(__file__).resolve().parent
FILES = ("dispatch.py", "launch.py", "lane_exec.py", "lane_network.py", "qa_transfer.py", "native_evidence.py",
         "scope.json", "broker/client_setup.py", "broker/role_broker.py", "broker/role_client.py",
         "broker/clients/broker.example.json", "broker/clients/queries.json",
         "broker/clients/srif-observability-role-broker.service")
SLUG = "srif-observability"


def scoped_lane(text):
    def replace(before, after, count=1):
        nonlocal text
        if text.count(before) != count:
            raise ValueError("native lane patch no longer matches")
        text = text.replace(before, after)

    replace("os.chdir(root)\n", """os.chdir(root)
sys.path.insert(0, str(script_path.parent.parent))
from lane_exec import LANE_STATE, read_result, start_lane
from qa_transfer import lane_transfer
""")
    replace("child = subprocess.Popen(command, stdin=", """child = start_lane(command, root, config_path, script_path.parent.parent,
                           Path(temporary), os.environ, lane=args.lane, stdin=""")
    replace("json.loads(output.read_text())", "read_result(output)")
    replace("move = subprocess.run([sys.executable, str(script_path.with_name('super-board-qa-return.py'))",
            "move = lane_transfer([sys.executable, str(script_path.with_name('super-board-qa-return.py'))")
    replace("transfer = subprocess.run([sys.executable, str(script_path.with_name('super-board-qa-advance.py'))",
            "transfer = lane_transfer([sys.executable, str(script_path.with_name('super-board-qa-advance.py'))")
    replace("],\n                stdout=sys.stderr)", "], parsed, card)", 1)
    replace("receipt['handoff_id']], stdout=sys.stderr)", "receipt['handoff_id']], parsed, card)")
    replace("counts = {key:", """runtime = script_path.parent.parent
prompt = prompt.replace('.claude/bin/', str(runtime / 'bin') + '/')
prompt = prompt.replace('.claude/skills/', str(runtime / 'skills') + '/')
branch = json.loads((runtime / 'broker/clients/broker.example.json').read_text())['branch']
prompt += f'\\nUse the dedicated candidate branch {branch} for this card.\\n'
if args.lane == 'qa':
    prompt = prompt.replace('<unique-test-run-id>', card['qa_run_id'])

counts = {key:""")
    replace("    grants = '{'", """    filesystem[LANE_STATE] = 'write'
    grants = '{'""")
    return text


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def install(native, releases):
    pinned = json.loads((SOURCE / "native-files.json").read_text())
    with tempfile.TemporaryDirectory(dir=releases) as temporary:
        stage = Path(temporary) / "release"
        runtime_files = {}
        for name, expected in pinned["files"].items():
            src = native / name
            if src.resolve() != src or fingerprint(src) != expected:
                raise ValueError(f"native toolkit pin mismatch: {name}")
            # The native reader prefers a sibling gh to the role client's PATH.
            dest = stage / ("github/gh" if name == "bin/gh" else name)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
            if name == "bin/super-board-codex-lane.sh":
                dest.write_text(scoped_lane(dest.read_text()))
            runtime_files[str(dest.relative_to(stage))] = fingerprint(dest)
        for name in FILES:
            dest = stage / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(SOURCE / name.removeprefix("broker/"), dest)
            runtime_files[name] = fingerprint(dest)
        manifest = json_bytes({
            "source_manifest_sha256": pinned["source_manifest_sha256"],
            "files": runtime_files,
        })
        digest = sha256(manifest).hexdigest()
        (stage / "manifest.json").write_bytes(manifest)
        release = releases / ("release-" + digest)
        if not release.exists():
            stage.rename(release)
        verify_runtime(release, digest)
    return release, digest


def inactive_file(path, data):
    if path.exists() or path.is_symlink():
        if fingerprint(path)["sha256"] != sha256(data).hexdigest():
            raise ValueError(f"preserving existing config at {path}")
    else:
        with path.open("xb") as stream:
            stream.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", required=True, type=Path, help="installed native .claude directory")
    parser.add_argument("--replace-inactive", action="store_true", help="rebind an inactive installation")
    args = parser.parse_args()
    home = Path.home()
    config = home / ".config/super-board" / SLUG
    releases = home / ".local/share/srif-observability-pipeline"
    state = home / ".local/state/super-board" / SLUG
    for directory in (config, releases, state):
        if directory.resolve() != directory:
            raise ValueError(f"expected dedicated, canonical directory: {directory}")
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (state / "dispatch.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        activation = config / "activation.json"
        if activation.exists() or activation.is_symlink():
            raise ValueError("active installation cannot be rebound")
        if args.replace_inactive:
            pending = (state / "native/codex-wave.pid", state / "native/inflight/workflow-wave.lock")
            if any(path.exists() or path.is_symlink() for path in pending):
                raise ValueError("native wave requires reconciliation before rebinding")
            journals = [*state.glob("issue-*/run-*/attempt.json"), *state.glob("issue-*/admission.json")]
            if any(json.loads(path.read_text())["phase"] not in {"settled", "confirmed"} for path in journals):
                raise ValueError("unfinished dispatch journal requires recovery before rebinding")
        bind_inactive(config, releases, state, args.native.absolute(), args.replace_inactive)


def bind_inactive(config, releases, state, native, replace):
    binding = config / "binding.json"
    profile = (SOURCE / "profile.json").read_bytes()
    launcher = (SOURCE / "launch.py").read_bytes()
    for name in ("profile.json", "binding.json", "launch", "git-excludes"):
        if (config / name).is_symlink():
            raise ValueError(f"refusing redirected config {name}")
    inactive_file(config / "git-excludes", b"/.claude/\n")
    release, digest = install(native, releases)
    content = json_bytes({
        "profile_sha256": sha256(profile).hexdigest(), "runtime": str(release),
        "runtime_sha256": digest, "state": str(state),
    })
    for path, data, mode in ((config / "profile.json", profile, 0o600),
                             (config / "launch", launcher, 0o700), (binding, content, 0o600)):
        if replace:
            atomic_write(path, data, mode)
        else:
            inactive_file(path, data)
            path.chmod(mode)
    print(json.dumps({"runtime": str(release), "manifest_sha256": digest, "binding": str(binding)}))


if __name__ == "__main__":
    os.umask(0o077)
    main()
