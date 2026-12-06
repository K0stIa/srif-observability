#!/usr/bin/env python3
"""Run one private read-only SRIF audit; create metadata receipts, never enqueue."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess

REMOTE = "https://github.com/K0stIa/srif_vio.git"
PROMPT = """Perform a bounded documentation audit for the Linear infrastructure task {task}.
Read README.md and at most two relevant documentation files selected from the actual Git tree.
Identify up to five concrete claims about mathematical proof, numerical verification, or
trajectory quality. State the supporting repository paths and missing SHA/profile/log bindings.
Do not edit files, build, run tests or scientific checkers, fetch, use network tools, spawn
subagents, or change task state. Do not claim a fresh proof or VIO execution. This is an
infrastructure audit, not execution of a canonical Project 2 task. Keep the final audit under
600 words. Return the audit in your final response; write no report file.
"""


class AuditError(Exception):
    pass


def require(ok, code):
    if not ok:
        raise AuditError(code)


def now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def private_file(path):
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb")


def save_json(path, value):
    with private_file(path) as stream:
        stream.write((json.dumps(value, sort_keys=True) + "\n").encode())
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def git(root, *args):
    git_env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    git_env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
                   GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="file")
    call = subprocess.run(["git", "--no-replace-objects", "-c", "core.fsmonitor=false",
                           "-c", "core.hooksPath=/dev/null", "-C", str(root), *args],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, env=git_env)
    require(call.returncode == 0 and len(call.stdout) <= 8192, "git_observation_failed")
    return call.stdout.decode().strip()


def rollout_paths(root):
    stack, found, count = [root], set(), 0
    while stack:
        with os.scandir(stack.pop()) as entries:
            for entry in entries:
                count += 1
                require(count <= 20000, "session_inventory_limit")
                if entry.is_dir(follow_symlinks=False):
                    stack.append(Path(entry.path))
                elif entry.is_file(follow_symlinks=False) and entry.name.startswith("rollout-") and entry.name.endswith(".jsonl"):
                    found.add(Path(entry.path))
    return found


def header(path, line_limit=16):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid(), "unsafe_metadata_file")
        remaining = 4 * 1024 * 1024
        for _ in range(line_limit):
            line = stream.readline(remaining + 1)
            if not line:
                break
            remaining -= len(line)
            require(remaining >= 0 and line.endswith(b"\n"), "metadata_header_limit")
            value = json.loads(line)
            require(isinstance(value, dict), "invalid_metadata_record")
            yield value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--candidate-sha", required=True)
    parser.add_argument("--task-id", default="WOR-256")
    parser.add_argument("--codex", required=True, type=Path)
    parser.add_argument("--timeout", type=int, default=600)
    args = parser.parse_args()
    result = {"schema": "srif.native-audit-result.v1", "outcome": "failed", "run_id": args.run_id,
              "task_id": args.task_id, "task_domain": "linear-infrastructure", "canonical_vio_task_id": None}
    run_dir = None
    try:
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,127}", args.run_id), "invalid_run_id")
        require(re.fullmatch(r"[0-9a-f]{40}", args.candidate_sha), "invalid_candidate_sha")
        require(re.fullmatch(r"WOR-[1-9][0-9]*", args.task_id), "invalid_infrastructure_task")
        require(args.checkout.is_absolute() and args.codex.is_absolute() and 1 <= args.timeout <= 900, "invalid_arguments")
        os.umask(0o077)
        root = args.checkout.resolve(strict=True)
        require(Path(git(root, "rev-parse", "--show-toplevel")).resolve() == root, "checkout_root_mismatch")
        require(git(root, "remote", "get-url", "origin") == REMOTE, "checkout_remote_mismatch")
        sessions = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex") / "sessions"
        require(sessions.is_absolute(), "sessions_root_must_be_absolute")
        sessions = sessions.resolve(strict=True)
        before_paths = rollout_paths(sessions)
        state = Path.home() / ".local/state/srif-observability"
        runs, bindings = state / "native-audits", state / "run-bindings"
        runs.mkdir(parents=True, exist_ok=True, mode=0o700)
        bindings.mkdir(parents=True, exist_ok=True, mode=0o700)
        candidate_dir = runs / args.run_id
        candidate_dir.mkdir(mode=0o700)
        run_dir = candidate_dir
        result["result_path"] = str(run_dir / "result.json")
        with private_file(run_dir / "prompt.txt") as prompt:
            prompt.write(PROMPT.format(task=args.task_id).encode())
        before = git(root, "rev-parse", "HEAD")
        require(before == args.candidate_sha, "candidate_head_mismatch")
        result.update(head_before=before, started_at=now())
        with (run_dir / "prompt.txt").open("rb") as prompt, private_file(run_dir / "exec.jsonl") as out, private_file(run_dir / "stderr.log") as err:
            process = subprocess.Popen([str(args.codex), "exec", "--sandbox", "read-only", "--json", "-"],
                                       cwd=root, stdin=prompt, stdout=out, stderr=err, start_new_session=True)
            try:
                code = process.wait(timeout=args.timeout)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                result.update(exit_code=process.returncode, ended_at=now())
                raise AuditError("codex_timeout") from None
            for stream in (out, err):
                stream.flush()
                os.fsync(stream.fileno())
        result.update(exit_code=code, ended_at=now())
        result["head_after"] = git(root, "rev-parse", "HEAD")
        require(code == 0, "codex_failed")
        require(result["head_after"] == before, "head_changed_during_audit")
        starts = [row for row in header(run_dir / "exec.jsonl", 64) if row.get("type") == "thread.started"]
        require(len(starts) == 1, "native_thread_identity_missing_or_ambiguous")
        sid = starts[0].get("thread_id")
        require(isinstance(sid, str) and 0 < len(sid) <= 512, "invalid_native_thread_id")
        matches = []
        for path in sorted(rollout_paths(sessions) - before_paths):
            try:
                row = next((row for row in header(path) if row.get("type") == "session_meta"), None)
            except (AuditError, OSError, ValueError):
                continue  # A concurrent unrelated writer is not this run's evidence.
            meta = row.get("payload", {}) if row else {}
            if isinstance(meta, dict) and meta.get("id") == sid:
                require(Path(meta["cwd"]).is_absolute() and Path(meta["cwd"]).resolve() == root, "native_cwd_mismatch")
                matches.append(path)
        require(len(matches) == 1, "new_native_rollout_missing_or_ambiguous")
        receipt = {"schema": "srif.codex-readonly-run.v1", "source_session_id": sid,
                   "repo_root": str(root), "repo_remote": REMOTE, "task_id": args.task_id, "run_id": args.run_id,
                   **{key: result[key] for key in ("head_before", "head_after", "started_at", "ended_at")}}
        save_json(bindings / (args.run_id + ".json"), receipt)
        result.update(outcome="complete", source_session_id=sid, rollout=str(matches[0]), enqueue_invoked=False)
    except AuditError as error:
        result["error_code"] = str(error)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError):
        result["error_code"] = "local_audit_failure"
    if run_dir is not None:
        try:
            save_json(run_dir / "result.json", result)
        except OSError:
            result.update(outcome="failed", error_code="result_write_failed")
    print(json.dumps(result, sort_keys=True))
    return 0 if result["outcome"] == "complete" else 2


if __name__ == "__main__":
    raise SystemExit(main())
