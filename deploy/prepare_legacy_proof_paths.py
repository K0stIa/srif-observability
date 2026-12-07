#!/usr/bin/env python3
"""Prepare the pinned queue and sibling resolver in an inactive directory."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import stat

from prepare_local_proof_replay import (
    checked_path, fingerprint, install_once, open_parent, read_existing,
    read_regular, verify_parent,
)

SOURCE_SHA256 = "afd1178cbaf3177fd48cdb018a8b29c4dc3d282fba54d25b79552c51fbf775b9"
RESOLVER_NAME = "srif_proof_paths_v1.py"
RESOLVER_SHA256 = "8b5de0db2129324f57ba6680db5d349a9b31ac14a772ccbb8d0a055b727169cf"
RECEIPT_NAME = "legacy-proof-paths-v1.receipt.json"
FUNCTION_SOURCE = b'''def review_matches(review, key, base, head, description):
    response = read_json(review)
    verdict = response.get("review") if isinstance(response, dict) else None
    if not isinstance(verdict, str) or verdict.strip().splitlines()[:1] != ["PASS " + head]:
        return False
    dossier = (review.parent / "dossier.json").read_bytes()
    packet = json.loads(dossier)
    identity = (key, base, head)
    return (
        isinstance(packet, dict)
        and packet.get("repo") == "K0stIa/srif_vio"
        and all(tuple(doc.get(k) for k in ("issue", "base", "head")) == identity
                for doc in (packet, response))
        and response.get("dossier_sha256") == hashlib.sha256(dossier).hexdigest()
        and (review.parent / "ticket.sha256").read_text().strip() == description
    )
'''
RESOLVER_LOADER = b'''from runpy import run_path as _srif_load_proof_paths_v1
_srif_resolve_review_v1 = _srif_load_proof_paths_v1(
    str(Path(__file__).with_name("srif_proof_paths_v1.py"))
)["resolve_review"]


'''
RESOLVER_CALL = b"    review = _srif_resolve_review_v1(review, key, base, head)\n"


def transform_source(original):
    if hashlib.sha256(original).hexdigest() != SOURCE_SHA256:
        raise ValueError("source SHA-256 does not match the deployed proof queue")
    if original.count(FUNCTION_SOURCE) != 1:
        raise ValueError("pinned review_matches function is not unique")
    first, rest = FUNCTION_SOURCE.split(b"\n", 1)
    replacement = RESOLVER_LOADER + first + b"\n" + RESOLVER_CALL + rest
    return original.replace(FUNCTION_SOURCE, replacement, 1)


def prepare(source, output_dir):
    source, output_dir = map(checked_path, (source, output_dir))
    resolver = checked_path(Path(__file__).absolute().with_name(RESOLVER_NAME))
    output = output_dir / "lean_queue.py"
    if source == output or output_dir == resolver.parent:
        raise ValueError("use a distinct staged directory without the original queue")
    with ExitStack() as stack:
        paths = (source, resolver, output)
        parents = []
        for path in paths:
            fd = open_parent(path)
            stack.callback(os.close, fd)
            parents.append(fd)
        source_fd, resolver_fd, output_fd = parents
        original, source_meta = read_regular(source_fd, source.name)
        result = transform_source(original)
        resolver_body, resolver_meta = read_regular(resolver_fd, resolver.name)
        if hashlib.sha256(resolver_body).hexdigest() != RESOLVER_SHA256:
            raise ValueError("resolver SHA-256 differs from the reviewed module")
        record = {
            "schema": "srif.legacy-proof-paths-preparation.v1",
            "source_sha256": SOURCE_SHA256,
            "queue_sha256": hashlib.sha256(result).hexdigest(),
            "resolver": RESOLVER_NAME,
            "resolver_sha256": RESOLVER_SHA256,
            "legacy_root_env": "VIO_PROOF_LEGACY_STATE_ROOT",
            "copied_root_env": "VIO_QUEUE_STATE",
            "default": "unmodified-path",
        }
        receipt = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode()
        artifacts = ((RESOLVER_NAME, resolver_body, 0o600),
                     (output.name, result, stat.S_IMODE(source_meta.st_mode) & 0o755),
                     (RECEIPT_NAME, receipt, 0o600))
        identities = {(source_meta.st_dev, source_meta.st_ino),
                      (resolver_meta.st_dev, resolver_meta.st_ino)}
        for name, body, _ in artifacts:
            existing = read_existing(output_fd, name)
            if existing is not None:
                content, meta = existing
                identity = (meta.st_dev, meta.st_ino)
                if identity in identities or content != body:
                    raise ValueError("staged artifact differs or aliases a source file")
                identities.add(identity)
        for path, fd in zip(paths, parents):
            verify_parent(path, fd)
        changed = False
        for name, body, mode in artifacts:
            changed |= install_once(output_fd, name, body, mode)
            for path, fd in zip(paths, parents):
                verify_parent(path, fd)
        for path, fd, body, meta in (
                (source, source_fd, original, source_meta),
                (resolver, resolver_fd, resolver_body, resolver_meta)):
            current, current_meta = read_regular(fd, path.name)
            if current != body or fingerprint(current_meta) != fingerprint(meta):
                raise ValueError("a source file changed during preparation")
        for name, body, _ in artifacts:
            if read_regular(output_fd, name)[0] != body:
                raise ValueError("staged artifact changed during preparation")
        for path, fd in zip(paths, parents):
            verify_parent(path, fd)
        return {"changed": changed, **record}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(prepare(args.source, args.output_dir), sort_keys=True))
    except (OSError, ValueError, UnicodeError) as exc:
        parser.exit(1, f"legacy proof paths: {exc}\n")


if __name__ == "__main__":
    main()
