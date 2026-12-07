#!/usr/bin/env python3
"""Prepare the pinned proof transport in a distinct, inactive runtime copy."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat

SOURCE_SHA256 = "9141aa31ae8049589e491a67c5422b12c4ac4905489782b56ce49ce9569c3388"
OUTPUT_SHA256 = "fc2abc5c5fdb4a0925aea3b57c3739e0760f8f322ae044c99f15a3145603e480"
TRANSPORT_ENV = "VIO_OPENHANDS_REPLAY_TRANSPORT"
OLD_ENTRY = 'def blade_review(repository, request, body, deps, output):\n'
NEW_ENTRY = 'def blade_review(repository, request, body, deps, output):\n    transport = os.environ.get("VIO_OPENHANDS_REPLAY_TRANSPORT", "ssh")\n    if transport not in ("ssh", "local"):\n        raise ValueError("unsupported OpenHands replay transport")\n'
OLD_COMMAND = '            remote = shlex.join(["python3", "-B", REMOTE, "receive", request["run_id"], deps])\n            response = subprocess.run(\n                ["ssh", "-oBatchMode=yes", "-oConnectTimeout=15", "minis", remote],\n'
NEW_COMMAND = '            if transport == "local":\n                command = [sys.executable, "-B", str(Path.home() / REMOTE),\n                           "receive", request["run_id"], deps]\n            else:\n                remote = shlex.join(["python3", "-B", REMOTE, "receive", request["run_id"], deps])\n                command = ["ssh", "-oBatchMode=yes", "-oConnectTimeout=15", "minis", remote]\n            response = subprocess.run(\n                command,\n'


def checked_path(path):
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts or not path.name:
        raise ValueError("use absolute paths without parent traversal")
    return path


def open_parent(path):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for part in path.parent.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def verify_parent(path, parent_fd):
    current_fd = open_parent(path)
    try:
        current, anchored = os.fstat(current_fd), os.fstat(parent_fd)
        if (current.st_dev, current.st_ino) != (anchored.st_dev, anchored.st_ino):
            raise ValueError("parent directory changed during preparation")
    finally:
        os.close(current_fd)


def fingerprint(meta):
    return meta.st_dev, meta.st_ino, meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns


def read_regular(parent_fd, name):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                 dir_fd=parent_fd)
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_size > 65536:
            raise ValueError("expected a bounded regular file")
        body = stream.read(65537)
        if len(body) != meta.st_size or fingerprint(meta) != fingerprint(os.fstat(stream.fileno())):
            raise ValueError("file changed while reading")
    return body, meta


def read_existing(parent_fd, name):
    try:
        return read_regular(parent_fd, name)
    except FileNotFoundError:
        return None


def install_once(parent_fd, name, body, mode):
    existing = read_existing(parent_fd, name)
    if existing is not None:
        if existing[0] != body:
            raise ValueError("existing artifact differs from this preparation")
        return False
    temporary = ".local-replay-" + secrets.token_hex(16)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=parent_fd)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(body)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        try:
            os.link(temporary, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd,
                    follow_symlinks=False)
            created = True
        except FileExistsError:
            created = False
        if read_regular(parent_fd, name)[0] != body:
            raise ValueError("concurrent artifact belongs to another preparation")
        return created
    finally:
        try:
            os.unlink(temporary, dir_fd=parent_fd)
        except FileNotFoundError:
            pass
        os.fsync(parent_fd)


def prepare(source, output, receipt):
    source, output, receipt = map(checked_path, (source, output, receipt))
    if len({source, output, receipt}) != 3:
        raise ValueError("source, staged output and receipt must be distinct")
    with ExitStack() as stack:
        parents = []
        for path in (source, output, receipt):
            parent_fd = open_parent(path)
            stack.callback(os.close, parent_fd)
            parents.append(parent_fd)
        return prepare_anchored(source, output, receipt, parents)


def prepare_anchored(source, output, receipt, parents):
    source_fd, output_fd, receipt_fd = parents
    original, source_meta = read_regular(source_fd, source.name)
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
    prior = read_existing(output_fd, output.name)
    prior_receipt = read_existing(receipt_fd, receipt.name)
    metadata = [source_meta] + [item[1] for item in (prior, prior_receipt) if item is not None]
    if len({(item.st_dev, item.st_ino) for item in metadata}) != len(metadata):
        raise ValueError("source, staged output and receipt cannot share an inode")
    if prior is not None and prior[0] != result:
        raise ValueError("output must be absent or already contain the prepared module")
    if prior_receipt is not None and prior_receipt[0] != receipt_bytes:
        raise ValueError("receipt belongs to a different preparation")

    for path, parent_fd in zip((source, output, receipt), parents):
        verify_parent(path, parent_fd)
    changed = install_once(output_fd, output.name, result, stat.S_IMODE(source_meta.st_mode) & 0o755)
    for path, parent_fd in zip((source, output, receipt), parents):
        verify_parent(path, parent_fd)
    install_once(receipt_fd, receipt.name, receipt_bytes, 0o600)
    current_source, current_meta = read_regular(source_fd, source.name)
    if (current_source != original or fingerprint(current_meta) != fingerprint(source_meta)
            or read_regular(output_fd, output.name)[0] != result):
        raise ValueError("source or staged output changed during preparation")
    if read_regular(receipt_fd, receipt.name)[0] != receipt_bytes:
        raise ValueError("receipt belongs to a different preparation")
    for path, parent_fd in zip((source, output, receipt), parents):
        verify_parent(path, parent_fd)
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
