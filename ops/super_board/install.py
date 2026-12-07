"""Install an inactive, verified Super Board profile from the native minis toolkit."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import stat
import tempfile

SOURCE = Path(__file__).resolve().parent
FILES = ("dispatch.py", "qa_transfer.py", "scope.json")
SLUG = "srif-observability"


def fingerprint(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected a regular file at {path}")
    return {"sha256": sha256(path.read_bytes()).hexdigest(),
            "mode": stat.S_IMODE(path.stat().st_mode)}


def scoped_lane(text):
    def replace(before, after, count=1):
        nonlocal text
        if text.count(before) != count:
            raise ValueError("native lane patch no longer matches")
        text = text.replace(before, after)

    replace("os.chdir(root)\n", """os.chdir(root)
sys.path.insert(0, str(script_path.parent.parent))
from qa_transfer import lane_transfer
""")
    replace("child = subprocess.Popen(command, stdin=", """child_env = {key: value for key, value in os.environ.items()
                     if not key.startswith('SB_INFRA_')}
        child = subprocess.Popen(command, env=child_env, stdin=""")
    replace("move = subprocess.run([sys.executable, str(script_path.with_name('super-board-qa-return.py'))",
            "move = lane_transfer([sys.executable, str(script_path.with_name('super-board-qa-return.py'))")
    replace("transfer = subprocess.run([sys.executable, str(script_path.with_name('super-board-qa-advance.py'))",
            "transfer = lane_transfer([sys.executable, str(script_path.with_name('super-board-qa-advance.py'))")
    replace("],\n                stdout=sys.stderr)", "], parsed, card, stdout=sys.stderr)", 1)
    replace("receipt['handoff_id']], stdout=sys.stderr)",
            "receipt['handoff_id']], parsed, card, stdout=sys.stderr)")
    replace("counts = {key:", """if 'SB_INFRA_PROFILE' in os.environ:
    runtime = script_path.parent.parent
    prompt = prompt.replace('.claude/bin/', str(runtime / 'bin') + '/')
    prompt = prompt.replace('.claude/skills/', str(runtime / 'skills') + '/')

counts = {key:""")
    replace("    grants = '{'", """    if 'SB_INFRA_PROFILE' in os.environ:
        filesystem[str(Path(os.environ['SB_CARD_CACHE_DIR']).parent)] = 'write'
        filesystem[str((root / '.claude/super-board/inflight').resolve())] = 'write'
    grants = '{'""")
    return text


def verify_runtime(runtime, digest):
    if runtime.resolve() != runtime:
        raise ValueError("runtime directory must not be a symlink")
    manifest = runtime / "manifest.json"
    if fingerprint(manifest)["sha256"] != digest:
        raise ValueError("installed runtime manifest digest changed")
    for name, pinned in json.loads(manifest.read_text())["files"].items():
        path = runtime / name
        if path.resolve() != path or fingerprint(path) != pinned:
            raise ValueError(f"installed runtime file changed: {name}")
    manifest_paths = set(json.loads(manifest.read_text())["files"])
    installed_paths = {str(path.relative_to(runtime)) for path in runtime.rglob("*")
                       if path.is_file() or path.is_symlink()}
    if installed_paths != manifest_paths | {"manifest.json"}:
        raise ValueError("unexpected file in installed runtime")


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
            # Native hardened reads fall back to PATH when no sibling gh exists.
            # The bundled binary is still pinned and used for the board probe.
            dest = stage / ("github/gh" if name == "bin/gh" else name)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
            if name == "bin/super-board-codex-lane.sh":
                dest.write_text(scoped_lane(dest.read_text()))
            runtime_files[str(dest.relative_to(stage))] = fingerprint(dest)
        for name in FILES:
            shutil.copy2(SOURCE / name, stage / name)
            runtime_files[name] = fingerprint(stage / name)
        shutil.copy2(Path(__file__), stage / "install.py")
        runtime_files["install.py"] = fingerprint(stage / "install.py")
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
    release, digest = install(args.native.absolute(), releases)
    profile = config / "profile.json"
    inactive_file(profile, (SOURCE / "profile.json").read_bytes())
    binding = config / "binding.json"
    content = json_bytes({
        "profile_sha256": fingerprint(profile)["sha256"], "runtime": str(release),
        "runtime_sha256": digest, "state": str(state),
    })
    if args.replace_inactive:
        if (config / "activation.json").exists() or binding.is_symlink():
            raise ValueError("active or redirected config cannot be rebound")
        with tempfile.NamedTemporaryFile(dir=config, delete=False) as stream:
            stream.write(content)
        Path(stream.name).replace(binding)
    else:
        inactive_file(binding, content)
    inactive_file(config / "git-excludes", b"/.claude/\n")
    print(json.dumps({"runtime": str(release), "manifest_sha256": digest, "binding": str(binding)}))


if __name__ == "__main__":
    main()
