"""Build the inactive Canvas publisher artifacts from the pinned VIO capture."""

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile


TEMPLATE_SHA256 = "083a325be8dfb253b1f12aeaa392dd88fb0a27dccea8cc9d2bf63018f504f7d1"
MEMBERS = frozenset({
    "agent_conversation.py",
    "config.json",
    "github_client.py",
    "main.py",
    "maintainer_handoff.py",
    "publication.py",
    "publisher.py",
    "worker.py",
})
VIO_AUTOMATION = "08ec9899-c732-451c-b5e6-0078f3dd8647"
REPOSITORY = "K0stIa/srif-observability"
PUBLISHER_LOGIN = "c0de-b0tik"
PUBLISHER_ID = 358874608
TEMPLATE_REVIEW_PROFILE = "686a88fd-d31c-43c8-b6c0-5270d6d607c8"
REVIEW_PROFILE = "a53be2a1-ec87-403f-a8a5-d435505d6e9f"
CONFIG = {
    "repository": REPOSITORY.lower(),
    "base_branch": "main",
    "project_number": 5,
    "github_token_secret": "SRIF_OBSERVABILITY_OPENHANDS_GITHUB_TOKEN",
    "review_read_token_secret": "SRIF_OBSERVABILITY_GITHUB_READ",
    "review_profile_read_only": True,
    "structured_publication": True,
    "super_board_review_requests": True,
    "trigger_label": "openhands-review",
}
TEMPLATE_SCOPE = {
    "repository": "k0stia/srif_vio",
    "base_branch": "release-condidate",
    "project_number": 2,
    "github_token_secret": "SRIF_VIO_OPENHANDS_GITHUB_TOKEN",
    "review_read_token_secret": "SB_QUALIFICATION_GITHUB_READ",
}


def read_members(archive: bytes) -> dict[str, bytes]:
    members = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as source:
        for member in source:
            if (member.name not in MEMBERS or member.name in members
                    or member.type != tarfile.REGTYPE):
                raise ValueError(f"Unexpected template member: {member.name!r}")
            members[member.name] = source.extractfile(member).read()
    if members.keys() != MEMBERS:
        raise ValueError(f"Missing template members: {', '.join(sorted(MEMBERS - members.keys()))}")
    return members


def scope_publisher(source: bytes) -> bytes:
    for retained in (
        f'PUBLISHER = ("{PUBLISHER_LOGIN}", {PUBLISHER_ID})\n',
        f'TRIGGER_LABEL = "{CONFIG["trigger_label"]}"\n',
    ):
        if source.count(retained.encode()) != 1:
            raise ValueError(f"Unexpected publisher declaration: {retained.strip()}")

    source = replace_once(source, f'PROFILE = UUID("{TEMPLATE_REVIEW_PROFILE}")\n'.encode(),
                          f'PROFILE = UUID("{REVIEW_PROFILE}")\n'.encode())
    for constant, field in (
        ("REPOSITORY", "repository"),
        ("BASE_BRANCH", "base_branch"),
        ("PROJECT_NUMBER", "project_number"),
        ("WRITE_SECRET", "github_token_secret"),
        ("READ_SECRET", "review_read_token_secret"),
    ):
        old = f"{constant} = {json.dumps(TEMPLATE_SCOPE[field])}\n".encode()
        new = f"{constant} = {json.dumps(CONFIG[field])}\n".encode()
        source = replace_once(source, old, new)

    owner, repo = REPOSITORY.split("/")
    source = replace_once(
        source, b'repository(owner: "K0stIa", name: "srif_vio")',
        f'repository(owner: "{owner}", name: "{repo}")'.encode(),
    )
    for old, new in (
        (b"QA-bound Project 2 handoffs", b"QA-bound Project 5 handoffs"),
        (b"Project 2 production publisher configuration", b"Project 5 production publisher configuration"),
        (b"outside Project 2 scope", b"outside Project 5 scope"),
    ):
        source = replace_once(source, old, new)

    reserved = b"RESERVED_AUTOMATIONS = {UUID(value) for value in (\n"
    if VIO_AUTOMATION.encode() in source:
        raise ValueError("Unexpected VIO automation reference in template publisher")
    return replace_once(source, reserved, reserved + f'    "{VIO_AUTOMATION}",\n'.encode())


def replace_once(source: bytes, old: bytes, new: bytes) -> bytes:
    if source.count(old) != 1:
        raise ValueError(f"Expected one publisher scope match for {old.strip()!r}")
    return source.replace(old, new)


def json_bytes(data: dict) -> bytes:
    return (json.dumps(data, sort_keys=True, indent=2) + "\n").encode()


def tarball(members: dict[str, bytes]) -> bytes:
    output = io.BytesIO()
    with gzip.GzipFile(filename="", fileobj=output, mode="wb", mtime=0) as encoded:
        with tarfile.open(fileobj=encoded, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name, payload in sorted(members.items()):
                entry = tarfile.TarInfo(name)
                entry.size = len(payload)
                entry.mode = 0o600
                archive.addfile(entry, io.BytesIO(payload))
    return output.getvalue()


def build(template: Path, output_dir: Path) -> None:
    original = template.read_bytes()
    digest = hashlib.sha256(original).hexdigest()
    if digest != TEMPLATE_SHA256:
        raise ValueError(f"Template SHA-256 mismatch: expected {TEMPLATE_SHA256}, got {digest}")
    members = read_members(original)
    if json.loads(members["config.json"]) != CONFIG | TEMPLATE_SCOPE:
        raise ValueError("Unexpected VIO template configuration")

    vio_scope = (
        b"srif_vio", b"release-condidate", b"project 2",
        b"srif_vio_openhands_github_token", b"sb_qualification_github_read",
    )
    for name, payload in members.items():
        if name not in {"config.json", "publisher.py"} and any(
            token in payload.lower() for token in (*vio_scope, VIO_AUTOMATION.encode())
        ):
            raise ValueError(f"VIO scope reference outside the publisher: {name}")
    members["publisher.py"] = scope_publisher(members["publisher.py"])
    if any(token in members["publisher.py"].lower() for token in vio_scope):
        raise ValueError("Unreplaced VIO scope reference in publisher")
    members["config.json"] = json_bytes(CONFIG)

    bundle = tarball(members)
    manifest = {
        "template_sha256": digest,
        "bundle_sha256": hashlib.sha256(bundle).hexdigest(),
        "member_sha256": {
            name: hashlib.sha256(payload).hexdigest() for name, payload in members.items()
        },
        "target": CONFIG | {
            "repository": REPOSITORY,
            "publisher_login": PUBLISHER_LOGIN,
            "publisher_id": PUBLISHER_ID,
            "agent_profile_id": REVIEW_PROFILE,
        },
        "excluded_vio_automation_id": VIO_AUTOMATION,
    }
    enrollment = {
        "name": "SRIF Observability Project 5 OpenHands publisher",
        "description": "Publish QA-bound OpenHands reviews for K0stIa/srif-observability/main, Project 5.",
        "agent_profile_id": REVIEW_PROFILE,
        "trigger": {"type": "cron", "schedule": "*/5 * * * *", "timezone": "Europe/Kiev"},
        "tarball_path": None,
        "entrypoint": "python3 publisher.py --config config.json",
        "timeout": 900,
        "keep_alive": False,
        "state": "INACTIVE",
    }
    output_dir.mkdir(parents=True)
    (output_dir / "publisher.tar.gz").write_bytes(bundle)
    (output_dir / "manifest.json").write_bytes(json_bytes(manifest))
    (output_dir / "inactive-enrollment.json").write_bytes(json_bytes(enrollment))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path, help="new directory for the artifacts")
    args = parser.parse_args()
    try:
        build(args.template, args.output_dir)
    except (OSError, ValueError, tarfile.TarError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
    print(args.output_dir / "manifest.json")


if __name__ == "__main__":
    main()
