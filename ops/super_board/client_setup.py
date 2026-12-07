"""Generate standalone, pinned gh and git executables for all five roles."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import tempfile

SOURCE = Path(__file__).resolve().parent
if __package__:
    from .role_client import ROLES, SOCKETS
else:
    sys.path.insert(0, str(SOURCE))
    from role_client import ROLES, SOCKETS


def generate(output, sockets=SOCKETS):
    if output.exists() or output.is_symlink() or output.parent.resolve() != output.parent:
        raise ValueError("client output must be a new directory under a canonical parent")
    if sockets.resolve() != sockets:
        raise ValueError("socket directory must be a canonical absolute path")
    source = (SOURCE / "role_client.py").read_bytes()
    pins = {}
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        stage = Path(directory) / "clients"
        stage.mkdir(mode=0o700)
        for role in ROLES:
            socket = str(sockets / (role + ".sock"))
            if len(os.fsencode(socket)) >= 108:
                raise ValueError("socket pathname exceeds the Unix limit")
            target = stage / role
            target.mkdir(mode=0o700)
            pins[role] = {}
            for name in ("gh", "git"):
                path = target / name
                entry = f"\nraise SystemExit(main({name!r}, {socket!r}))\n".encode()
                payload = b"#!/usr/bin/python3 -I\n" + source + entry
                path.write_bytes(payload)
                path.chmod(0o700)
                pins[role][name] = sha256(payload).hexdigest()
        stage.rename(output)
    return pins


def main():
    options = argparse.ArgumentParser(description=__doc__)
    options.add_argument("--output", type=Path, required=True)
    args = options.parse_args()
    print(json.dumps(generate(args.output.absolute()), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
