#!/usr/bin/env python3
"""Prepare the pinned proof transport in a distinct, inactive runtime copy."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile

SOURCE_SHA256 = "9141aa31ae8049589e491a67c5422b12c4ac4905489782b56ce49ce9569c3388"
OUTPUT_SHA256 = "fc2abc5c5fdb4a0925aea3b57c3739e0760f8f322ae044c99f15a3145603e480"
TRANSPORT_ENV = "VIO_OPENHANDS_REPLAY_TRANSPORT"
OLD_ENTRY = 'def blade_review(repository, request, body, deps, output):\n'
NEW_ENTRY = 'def blade_review(repository, request, body, deps, output):\n    transport = os.environ.get("VIO_OPENHANDS_REPLAY_TRANSPORT", "ssh")\n    if transport not in ("ssh", "local"):\n        raise ValueError("unsupported OpenHands replay transport")\n'
OLD_COMMAND = '            remote = shlex.join(["python3", "-B", REMOTE, "receive", request["run_id"], deps])\n            response = subprocess.run(\n                ["ssh", "-oBatchMode=yes", "-oConnectTimeout=15", "minis", remote],\n'
NEW_COMMAND = '            if transport == "local":\n                command = [sys.executable, "-B", str(Path.home() / REMOTE),\n                           "receive", request["run_id"], deps]\n            else:\n                remote = shlex.join(["python3", "-B", REMOTE, "receive", request["run_id"], deps])\n                command = ["ssh", "-oBatchMode=yes", "-oConnectTimeout=15", "minis", remote]\n            response = subprocess.run(\n                command,\n'


def checked_path(path):
    path = Path(path)
    if not path.is_absolute() or path.resolve() != path or not path.parent.is_dir():
        raise ValueError("use absolute paths with existing, non-symlink parents")
    return path


def read_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_size > 65536:
            raise ValueError("expected a bounded regular file")
        body = stream.read(65537)
        if len(body) != meta.st_size:
            raise ValueError("file changed while reading")
    return body


def write_atomic(path, body, mode):
    fd, name = tempfile.mkstemp(prefix=".local-replay-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.chmod(mode)
        temporary.replace(path)
        parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
    finally:
        temporary.unlink(missing_ok=True)


def prepare(source, output, receipt):
    source, output, receipt = map(checked_path, (source, output, receipt))
    if len({source, output, receipt}) != 3:
        raise ValueError("source, staged output and receipt must be distinct")
    for left, right in ((source, output), (source, receipt), (output, receipt)):
        if left.exists() and right.exists() and left.samefile(right):
            raise ValueError("source, staged output and receipt cannot share an inode")
    original = read_regular(source)
    if hashlib.sha256(original).hexdigest() != SOURCE_SHA256:
        raise ValueError("source SHA-256 does not match the deployed proof transport")
    text = original.decode("utf-8")
    if text.count(OLD_ENTRY) != 1 or text.count(OLD_COMMAND) != 1:
        raise ValueError("pinned transport replacement is not unique")
    result = text.replace(OLD_ENTRY, NEW_ENTRY).replace(OLD_COMMAND, NEW_COMMAND).encode()
    if hashlib.sha256(result).hexdigest() != OUTPUT_SHA256:
        raise ValueError("prepared transport SHA-256 differs from the reviewed result")
    record = {
        "schema": "srif.local-proof-replay-preparation.v1",
        "source": str(source), "output": str(output),
        "source_sha256": SOURCE_SHA256, "output_sha256": OUTPUT_SHA256,
        "transport_env": TRANSPORT_ENV, "default_transport": "ssh",
        "local_receiver": ".local/share/srif-openhands-review/replay-v1/replay_transport.py",
    }
    receipt_bytes = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode()
    prior = read_regular(output) if output.exists() else None
    if prior is not None and prior not in (original, result):
        raise ValueError("staged output differs from both pinned versions")
    if receipt.exists() and read_regular(receipt) != receipt_bytes:
        raise ValueError("receipt belongs to a different preparation")
    changed = prior != result
    if changed:
        write_atomic(output, result, stat.S_IMODE(source.stat().st_mode) & 0o755)
    if not receipt.exists():
        write_atomic(receipt, receipt_bytes, 0o600)
    if read_regular(source) != original or read_regular(output) != result:
        raise ValueError("source or staged output changed during preparation")
    return {"changed": changed, **record}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(prepare(args.source, args.output, args.receipt), sort_keys=True))
    except (OSError, ValueError, UnicodeError) as exc:
        parser.exit(1, f"local proof replay: {exc}\n")


if __name__ == "__main__":
    main()
