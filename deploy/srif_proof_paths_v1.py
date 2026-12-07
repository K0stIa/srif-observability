"""Resolve relocated proof evidence without rewriting historical receipts."""
import os
from pathlib import Path
import stat


def _absolute_path(value):
    raw = os.fspath(value)
    path = Path(raw)
    if (not path.is_absolute() or path == Path("/") or "\x00" in raw
            or any(part in (".", "..") for part in raw.split("/"))):
        raise ValueError("proof evidence paths must be absolute without traversal")
    return path


def _component(value):
    if (not isinstance(value, str) or not value or value in (".", "..")
            or any(char in value for char in ("/", "\\", "\x00"))):
        raise ValueError("proof identity must contain single path components")
    return value


def resolve_review(review, key, base, head, *, environ=None):
    """Return an exact copied evidence path, or retain unconfigured behavior.

    Call only against a private, quiescent evidence tree. The existing verifier
    subsequently opens paths, so these checks are not a concurrent-write sandbox.
    """
    env = os.environ if environ is None else environ
    if "VIO_PROOF_LEGACY_STATE_ROOT" not in env:
        return review
    legacy = _absolute_path(env["VIO_PROOF_LEGACY_STATE_ROOT"])
    state = _absolute_path(env.get("VIO_QUEUE_STATE", ""))
    supplied = _absolute_path(review)
    relative = Path("evidence", *map(_component, (key, base, head)))
    for suffix in (relative / "review.json", relative / "superseding/review.json"):
        if supplied in (legacy / suffix, state / suffix):
            target = state / suffix
            break
    else:
        raise ValueError("review path does not match the configured proof identity")

    current = Path(target.anchor)
    for part in target.parent.parts[1:]:
        current /= part
        if not stat.S_ISDIR(current.lstat().st_mode):
            raise ValueError("proof evidence directories must not be symlinks")
    for name in ("review.json", "dossier.json", "ticket.sha256"):
        if not stat.S_ISREG((target.parent / name).lstat().st_mode):
            raise ValueError("proof evidence must be regular files without symlinks")
    return target
