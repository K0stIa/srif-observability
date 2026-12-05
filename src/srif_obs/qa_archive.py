"""Read-only signed QA import. Verification is historical, never a new proof run.

ProfileContract values must come from independently trusted profile definitions,
not the receipt being checked. No profile is inferred from archive filenames.
"""
from __future__ import annotations

import ast
import base64
from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile
from typing import Mapping

MAX_ARCHIVE = 4 * 1024 * 1024
MAX_MEMBER = 256 * 1024
MAX_MEMBERS = 32
JOB_SCHEMA = "srif-vio-qa-job-v1"
RECEIPT_SCHEMA = "srif-vio-qa-v1"
PRINCIPAL = "independent-qa"
ADMISSION_FIELDS = frozenset({"repository", "pr", "base", "head", "profile", "bundle_sha256"})
RESET_V2_LOGS = frozenset({
    "IdentityProbe.lean.log", "ResetIdentity.lean.log", "WrongIdentity.lean.log",
    "lean-version.log", "proof.log", "qa-probe.log", "volume.log", "wrong-fixture.log",
})
# Exact envelope inventory observed by the root agent on minis for these profiles.
# This is a parser contract, not independent approval of receipt values.
SUPPORTED_PROFILE_LOGS = {
    "reset-identity-v1": RESET_V2_LOGS,
    "reset-identity-v2": RESET_V2_LOGS,
}


class ImportRejected(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def require(condition: bool, code: str) -> None:
    if not condition:
        raise ImportRejected(code)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def hex_value(value: object, length: int) -> bool:
    return isinstance(value, str) and re.fullmatch(rf"[0-9a-f]{{{length}}}", value) is not None


def decode_object(raw: bytes) -> dict:
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate-json-key")
            result[key] = value
        return result

    def invalid_constant(_):
        raise ImportRejected("nonfinite-json-number")

    try:
        value = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid_constant)
    except (UnicodeError, json.JSONDecodeError, RecursionError, OverflowError) as error:
        raise ImportRejected("invalid-json") from error
    require(isinstance(value, dict), "expected-json-object")
    return value


@dataclass(frozen=True)
class Artifact:
    name: str
    data: bytes
    sha256: str


@dataclass(frozen=True)
class Snapshot:
    manifest: bytes
    signature: bytes
    archive: bytes


@dataclass(frozen=True)
class TrustedSigner:
    public_key: str
    fingerprint: str
    source_path: str
    source_git_blob: str
    source_sha256: str


@dataclass(frozen=True)
class ProfileContract:
    name: str
    repository: str
    base_sha: str
    base_tree_sha: str
    head_tree_sha: str
    driver_sha256: str
    scope_digest: str
    log_names: frozenset[str]
    source_ref: str

    def __post_init__(self):
        require(bool(self.source_ref) and bool(self.name) and bool(self.repository), "unbound-profile-contract")
        require(all(hex_value(x, 40) for x in (self.base_sha, self.base_tree_sha, self.head_tree_sha)),
                "invalid-profile-revision")
        require(all(hex_value(x, 64) for x in (self.driver_sha256, self.scope_digest)),
                "invalid-profile-digest")
        require(isinstance(self.log_names, frozenset) and 0 < len(self.log_names) <= MAX_MEMBERS - 2,
                "invalid-profile-log-count")
        require(all(re.fullmatch(r"[A-Za-z0-9_.-]+\.log", x) for x in self.log_names),
                "invalid-profile-log-name")
        require(self.name != "reset-identity-v2" or self.log_names == RESET_V2_LOGS,
                "reset-v2-log-contract-mismatch")


@dataclass(frozen=True)
class NormalizedQA:
    job_id: str
    repository: str
    pr: int
    base_sha: str
    tested_head_sha: str
    base_tree_sha: str
    tested_tree_sha: str
    profile: str
    driver_sha256: str
    scope_digest: str
    bundle_sha256: str
    reported_status: str
    reported_qa_run_id: str
    profile_contract_ref: str | None
    signer: TrustedSigner
    signature_namespaces: tuple[str, ...] = (JOB_SCHEMA, RECEIPT_SCHEMA)
    signer_principal: str = PRINCIPAL
    provenance: str = "signatures-and-digests-verified"
    assessment_scope: str = "historical-signed-receipt"
    execution_started_at: None = None
    execution_finished_at: None = None
    execution_time_reason: str = "not-established-by-this-receipt-contract"
    fresh_proof_verified: bool = False
    current_production_qualification: str = "not-assessed"
    independent_profile_qualification: str = "not-assessed"
    profile_mismatches: tuple[str, ...] = ()
    implementation_correspondence: str = "not-assessed"
    trajectory_quality: str = "not-assessed"


@dataclass(frozen=True)
class ImportedQA:
    record: NormalizedQA
    artifacts: tuple[Artifact, ...]


def capture_file(path, limit: int, *, dir_fd=None, owner_uid=None, mode=None) -> bytes:
    """Open once, reject links/special files, and hash later from these exact bytes."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode), "input-not-regular")
        require(before.st_size <= limit, "input-too-large")
        if owner_uid is not None:
            require(before.st_uid == owner_uid, "untrusted-code-owner")
            require(not before.st_mode & 0o022, "untrusted-code-writable")
        if mode is not None:
            require(stat.S_IMODE(before.st_mode) == mode, "untrusted-code-mode")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    require(len(raw) <= limit and len(raw) == before.st_size, "input-length-mismatch")
    require((before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
            (after.st_size, after.st_mtime_ns, after.st_ctime_ns), "input-changed-during-read")
    return raw


def signer_from_pinned_code(path: str | Path, expected_git_blob: str, *,
                            owner_uid: int = 0, mode: int = 0o644) -> TrustedSigner:
    """Extract one literal PUBLIC_KEY only after owner, mode and byte-pin checks."""
    require(hex_value(expected_git_blob, 40), "invalid-trust-pin")
    raw = capture_file(path, MAX_MEMBER, owner_uid=owner_uid, mode=mode)
    blob = hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
    require(blob == expected_git_blob, "trusted-code-pin-mismatch")
    try:
        tree = ast.parse(raw)
    except (SyntaxError, ValueError, RecursionError) as error:
        raise ImportRejected("invalid-trusted-code-ast") from error
    assignments = [node for node in tree.body if isinstance(node, ast.Assign)
                   and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
                   and node.targets[0].id == "PUBLIC_KEY"]
    stores = [node for node in ast.walk(tree) if isinstance(node, ast.Name)
              and node.id == "PUBLIC_KEY" and isinstance(node.ctx, ast.Store)]
    require(len(assignments) == len(stores) == 1, "ambiguous-public-key")
    value = assignments[0].value
    require(isinstance(value, ast.Constant) and isinstance(value.value, str), "nonliteral-public-key")
    key = value.value
    require(re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]+={0,2}", key) is not None, "invalid-public-key")
    try:
        decoded = base64.b64decode(key.split(" ")[1], validate=True)
    except ValueError as error:
        raise ImportRejected("invalid-public-key") from error
    require(decoded[:19] == b"\0\0\0\x0bssh-ed25519\0\0\0\x20" and len(decoded) == 51,
            "invalid-ed25519-key")
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(decoded).digest()).decode().rstrip("=")
    return TrustedSigner(key, fingerprint, str(path), blob, sha256(raw))


def capture_job(directory: str | Path) -> Snapshot:
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        return Snapshot(capture_file("manifest.json", MAX_MEMBER, dir_fd=fd),
                        capture_file("manifest.json.sig", MAX_MEMBER, dir_fd=fd),
                        capture_file("evidence.tar", MAX_ARCHIVE, dir_fd=fd))
    finally:
        os.close(fd)


def check_mtime_pax(raw: bytes) -> None:
    """One bounded local PAX record, used only as archive metadata."""
    require(0 < len(raw) <= 256, "invalid-pax-size")
    length, separator, record = raw.partition(b" ")
    require(separator == b" " and re.fullmatch(rb"[1-9][0-9]{0,2}", length) is not None,
            "invalid-pax-record-length")
    require(int(length) == len(raw), "invalid-pax-record-length")
    require(re.fullmatch(rb"mtime=-?[0-9]+(?:\.[0-9]+)?\n", record) is not None,
            "unsupported-pax-record")


def archive_members(raw: bytes, names: frozenset[str]) -> dict[str, bytes]:
    """Flat uncompressed TAR plus observed local mtime-only PAX metadata."""
    require(1024 <= len(raw) <= MAX_ARCHIVE and len(raw) % 512 == 0, "invalid-archive-size")
    members = {}
    offset = 0
    headers = 0
    pending_pax = False
    while offset + 512 <= len(raw):
        block = raw[offset:offset + 512]
        if block == bytes(512):
            require(not pending_pax, "orphan-pax-header")
            require(len(raw) - offset >= 1024 and not any(raw[offset:]), "invalid-tar-ending")
            require(set(members) == names, "missing-archive-members")
            return members
        headers += 1
        require(headers <= 2 * MAX_MEMBERS, "too-many-tar-headers")
        kind = block[156:157]
        require(kind in (b"0", b"\0", b"x"), "nonregular-tar-member")
        try:
            member = tarfile.TarInfo.frombuf(block, "ascii", "strict")
            name = block[:100].split(b"\0", 1)[0].decode("ascii")
        except (tarfile.TarError, UnicodeError, ValueError) as error:
            raise ImportRejected("invalid-tar-header") from error
        require(name == member.name, "unexpected-exact-member-path")
        require(not member.linkname and 0 <= member.size <= MAX_MEMBER, "invalid-tar-member-size-or-link")
        start = offset + 512
        end = start + member.size
        next_offset = start + ((member.size + 511) // 512) * 512
        require(next_offset <= len(raw), "truncated-tar-member")
        require(not any(raw[end:next_offset]), "nonzero-member-padding")
        if kind == b"x":
            require(not pending_pax, "chained-pax-headers")
            require(name == "././@PaxHeader", "unexpected-pax-header-path")
            check_mtime_pax(raw[start:end])
            pending_pax = True
            offset = next_offset
            continue
        require(len(members) < MAX_MEMBERS, "too-many-archive-members")
        require(name in names, "unexpected-exact-member-path")
        require(name not in members, "duplicate-archive-member")
        members[name] = raw[start:end]
        pending_pax = False
        offset = next_offset
    raise ImportRejected("missing-tar-ending")


def verify_signature(payload: bytes, signature: bytes, namespace: str, signer: TrustedSigner) -> None:
    require(0 < len(signature) <= MAX_MEMBER, "invalid-signature-size")
    with tempfile.TemporaryDirectory(prefix="srif-qa-readonly-") as directory:
        allowed = Path(directory) / "allowed-signers"
        detached = Path(directory) / "signature"
        allowed.write_text(f"{PRINCIPAL} {signer.public_key}\n", encoding="ascii")
        detached.write_bytes(signature)
        try:
            result = subprocess.run(
                ["/usr/bin/ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", PRINCIPAL,
                 "-n", namespace, "-s", str(detached)], input=payload, capture_output=True,
                timeout=10, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, check=False)
        except (OSError, subprocess.SubprocessError) as error:
            raise ImportRejected("signature-verifier-unavailable") from error
    require(result.returncode == 0, "invalid-signature:" + namespace)


def import_integrity(snapshot: Snapshot, signer: TrustedSigner, *,
                     expected_job_id: str | None = None) -> ImportedQA:
    """Verify historical bytes and signatures; preserve signed reported policy fields."""
    require(all(type(x) is bytes for x in (snapshot.manifest, snapshot.signature, snapshot.archive)),
            "snapshot-must-be-immutable-bytes")
    require(0 < len(snapshot.manifest) <= MAX_MEMBER and len(snapshot.archive) <= MAX_ARCHIVE,
            "snapshot-size-limit")
    manifest = decode_object(snapshot.manifest)
    fields = ADMISSION_FIELDS | {"schema", "job_id", "receipt_sha256", "evidence_sha256"}
    require(set(manifest) == fields and manifest.get("schema") == JOB_SCHEMA, "manifest-schema")
    require(snapshot.manifest == canonical(manifest) + b"\n", "noncanonical-manifest")
    admission = {key: manifest[key] for key in ADMISSION_FIELDS}
    require(type(admission["pr"]) is int and 0 < admission["pr"] < 2**31, "invalid-pr")
    require(all(hex_value(manifest[k], 40) for k in ("base", "head")) and
            manifest["base"] != manifest["head"], "invalid-admission-revision")
    require(all(hex_value(manifest[k], 64) for k in
                ("job_id", "bundle_sha256", "receipt_sha256", "evidence_sha256")), "invalid-manifest-digest")
    job_id = sha256(canonical(admission))
    require(manifest["job_id"] == job_id and (expected_job_id is None or expected_job_id == job_id),
            "manifest-job-id-mismatch")
    require(isinstance(manifest["profile"], str) and manifest["profile"] in SUPPORTED_PROFILE_LOGS,
            "unsupported-profile-contract")
    require(manifest["repository"] == "K0stIa/srif_vio", "unsupported-repository")
    log_names = SUPPORTED_PROFILE_LOGS[manifest["profile"]]
    require(sha256(snapshot.archive) == manifest["evidence_sha256"], "evidence-digest-mismatch")
    names = log_names | {"qa-result.json", "qa-result.json.sig"}
    members = archive_members(snapshot.archive, names)
    receipt_raw = members["qa-result.json"]
    require(sha256(receipt_raw) == manifest["receipt_sha256"], "receipt-digest-mismatch")
    receipt = decode_object(receipt_raw)
    require(receipt.get("schema") == RECEIPT_SCHEMA and receipt.get("status") == "pass", "receipt-schema-or-status")
    expected = {"repository": manifest["repository"], "base_sha": manifest["base"],
                "head_sha": manifest["head"]}
    require(type(receipt.get("pr")) is int and receipt["pr"] == manifest["pr"] and
            all(receipt.get(k) == v for k, v in expected.items()), "receipt-tuple-mismatch")
    require(all(hex_value(receipt.get(k), 40) for k in ("base_tree_sha", "tree_sha")) and
            all(hex_value(receipt.get(k), 64) for k in ("driver_sha256", "scope_digest")),
            "invalid-reported-receipt-digest")
    require(isinstance(receipt.get("qa_run_id"), str) and bool(receipt["qa_run_id"]), "missing-qa-run-id")
    require(receipt.get("logs") == {name: sha256(members[name]) for name in log_names},
            "receipt-log-digest-mismatch")
    verify_signature(snapshot.manifest, snapshot.signature, JOB_SCHEMA, signer)
    verify_signature(receipt_raw, members["qa-result.json.sig"], RECEIPT_SCHEMA, signer)
    record = NormalizedQA(job_id, manifest["repository"], manifest["pr"], manifest["base"],
                          manifest["head"], receipt["base_tree_sha"], receipt["tree_sha"], manifest["profile"],
                          receipt["driver_sha256"], receipt["scope_digest"], manifest["bundle_sha256"],
                          receipt["status"], receipt["qa_run_id"], None, signer)
    originals = {"manifest.json": snapshot.manifest, "manifest.json.sig": snapshot.signature,
                 "evidence.tar": snapshot.archive, **members}
    artifacts = tuple(Artifact(name, raw, sha256(raw)) for name, raw in sorted(originals.items()))
    return ImportedQA(record, artifacts)


def qualify_profile(imported: ImportedQA, contract: ProfileContract) -> ImportedQA:
    """Assess an independently supplied contract without overwriting integrity facts."""
    record = imported.record
    expected = {"profile": contract.name, "repository": contract.repository, "base_sha": contract.base_sha,
                "base_tree_sha": contract.base_tree_sha, "tested_tree_sha": contract.head_tree_sha,
                "driver_sha256": contract.driver_sha256, "scope_digest": contract.scope_digest}
    mismatches = [key for key, value in expected.items() if getattr(record, key) != value]
    if {item.name for item in imported.artifacts if item.name.endswith(".log")} != contract.log_names:
        mismatches.append("log_names")
    status = "mismatch" if mismatches else "matched-independent-contract"
    return replace(imported, record=replace(record, profile_contract_ref=contract.source_ref,
                   independent_profile_qualification=status, profile_mismatches=tuple(mismatches)))


def import_snapshot(snapshot: Snapshot, profiles: Mapping[str, ProfileContract],
                    signer: TrustedSigner, *, expected_job_id: str | None = None) -> ImportedQA:
    """Strict compatibility API: require both integrity and an independent profile match."""
    imported = import_integrity(snapshot, signer, expected_job_id=expected_job_id)
    require(imported.record.profile in profiles, "unsupported-independent-profile")
    qualified = qualify_profile(imported, profiles[imported.record.profile])
    require(not qualified.record.profile_mismatches, "independent-profile-mismatch")
    return qualified
