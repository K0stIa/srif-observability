#!/usr/bin/env python3
"""Run the pinned selected dispatcher unchanged; observe kernel session provenance.

Requires Linux /proc and an existing authorized Project 2 deployment. No task
state is set by this observer. It never cancels workers, reads environment/stdin,
uses a Codex banner, or derives task identity from a matching path or clock.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import itertools
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import time
import uuid

import selected_rollout

from srif_obs.board_projection import ExpectedScope, normalize_capture
from srif_obs.native_invocation import (
    LAUNCHER_SHA256, REPOSITORY, REMOTE, SCHEMA, SHA40, SHA64, UUID,
    json_unique, read_regular, require,
)

WAVE = ".claude/bin/super-board-codex-wave.sh"
MAX_PROCESSES = 512
MAX_THREADS = 512
MAX_CHILDREN_BYTES = 65536


def now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def save(path, value):
    raw = (json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n").encode()
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def canonical_scope(capture, result, project, issue):
    raw = read_regular(capture, 16 * 1024 * 1024)
    normalized = normalize_capture(raw, json_unique(read_regular(result)), ExpectedScope(
        REPOSITORY, 1274539300, "K0stIa", 1167576, project, 2, "Super Board", "release-condidate"))
    matches = [row for row in normalized["tasks"] if row.get("card_number") == issue]
    require(len(matches) == 1, "selected issue must have one canonical Project 2 item")
    row, source = matches[0], matches[0]["source_observation"]
    require(source["content_kind"] == "Issue" and not source["archived"], "selected issue is unavailable or archived")
    return {"repository": REPOSITORY, "project_number": 2, "project_id": project,
            "dispatcher": "Super Board", "issue_number": issue, "item_id": row["task_id"],
            "content_id": source["content_id"], "capture_sha256": digest(raw)}


def pinned_launch(launcher, manifest, manifest_sha, issue, admit):
    require(digest(read_regular(launcher)) == LAUNCHER_SHA256, "unsupported dispatcher launcher bytes")
    raw = read_regular(manifest)
    require(SHA64.fullmatch(manifest_sha) and digest(raw) == manifest_sha, "manifest pin mismatch")
    obj = json_unique(raw)
    root = Path(obj["checkout"])
    require(root.is_absolute() and root.resolve(strict=True) == root, "noncanonical checkout")
    require(SHA40.fullmatch(obj["checkout_head"]), "missing checkout head")
    wave = obj["files"][WAVE]
    require(SHA64.fullmatch(wave) and digest(read_regular(root / WAVE)) == wave, "native wave pin mismatch")
    argv = ["/usr/bin/python3", str(launcher), "run", str(manifest), manifest_sha, "--issue", str(issue)]
    if admit:
        argv.append("--admit")
    return {"launcher": str(launcher), "launcher_sha256": LAUNCHER_SHA256,
            "manifest": str(manifest), "manifest_sha256": manifest_sha,
            "checkout": str(root), "checkout_head": obj["checkout_head"],
            "wave_sha256": wave, "admit": admit, "argv": argv, "sources_unchanged": False}


def proc(pid):
    """Read one stable kernel PID/start-time tuple; no environment or process input."""
    directory = Path("/proc") / str(pid)
    raw = (directory / "stat").read_text()
    end = raw.rindex(")")
    tail = raw[end + 2:].split()
    before = (int(tail[1]), int(tail[19]))
    args_raw = (directory / "cmdline").read_bytes()
    require(len(args_raw) <= 65536, "process command exceeds observation bound")
    args = [p.decode() for p in args_raw.split(b"\0") if p]
    after = (directory / "stat").read_text()
    after_tail = after[after.rindex(")") + 2:].split()
    require(before == (int(after_tail[1]), int(after_tail[19])), "process changed while observed")
    return {"pid": pid, "ppid": before[0], "start_ticks": before[1],
            "comm": raw[raw.index("(") + 1:end], "argv_sha256": digest(args_raw), "argv": args}


def process_tree(root_pid, root_ticks):
    """Only descend from the launched process; do not inventory unrelated users."""
    root = proc(root_pid)
    require(root["start_ticks"] == root_ticks, "dispatcher PID was reused")
    found, stack = {root_pid: root}, [root_pid]
    while stack:
        pid = stack.pop()
        try:
            with os.scandir(Path("/proc") / str(pid) / "task") as entries:
                threads = list(itertools.islice(entries, MAX_THREADS + 1))
        except (OSError, ValueError):
            continue
        require(len(threads) <= MAX_THREADS, "process thread count exceeds observation bound")
        children = set()
        for thread in threads:
            require(thread.name.isdecimal(), "invalid kernel thread identity")
            try:
                # Linux records children on the spawning thread, not only its leader.
                with (Path(thread.path) / "children").open(encoding="ascii") as stream:
                    raw = stream.read(MAX_CHILDREN_BYTES + 1)
            except (OSError, ValueError):
                continue  # A thread can exit while another remains observable.
            require(len(raw) <= MAX_CHILDREN_BYTES, "thread children exceed observation bound")
            for value in raw.split():
                require(value.isdecimal(), "invalid kernel child identity")
                children.add(int(value))
                require(len(children) <= MAX_PROCESSES, "process children exceed observation bound")
        for child_pid in sorted(children):
            if child_pid in found:
                continue
            require(len(found) < MAX_PROCESSES, "dispatcher process tree exceeds observation bound")
            try:
                child = proc(child_pid)
            except (OSError, ValueError, UnicodeError):
                continue  # A child can exit during a passive sample.
            if child["ppid"] != pid:
                continue
            found[child_pid] = child
            stack.append(child_pid)
    return found


def ancestry(table, pid, root_pid):
    rows, seen = [], set()
    while pid in table and pid not in seen and len(rows) < 32:
        seen.add(pid)
        row = table[pid]
        rows.append(row)
        if pid == root_pid:
            return list(reversed(rows))
        pid = row["ppid"]
    return None


def is_codex_exec(row):
    return row["comm"] == "codex" and "exec" in row["argv"][1:3]


def selected_wave(chain, launch, issue):
    expected = launch["checkout"] + "/" + WAVE
    matches = []
    for row in chain[:-1]:
        args = row["argv"]
        # Only a native script argv entry qualifies; shell command text is never parsed.
        if expected not in args or args.count("--cards") != 1:
            continue
        index = args.index("--cards")
        require(index + 1 < len(args), "native wave cards argument missing")
        value = args[index + 1]
        # Match the pinned wave CLI: an inline JSON array or a JSON file.
        # Hash the original bytes; whitespace is ignored only for dispatch.
        if value.lstrip().startswith("["):
            raw = value.encode("utf-8")
            require(len(raw) <= 1024 * 1024, "native wave cards argument exceeds bound")
        else:
            raw = read_regular(Path(value), 1024 * 1024)
        cards = json_unique(raw)
        require(isinstance(cards, list) and len(cards) == 1 and isinstance(cards[0], dict)
                and type(cards[0].get("number")) is int and cards[0]["number"] == issue,
                "wave is not confined to the selected issue")
        require(digest(read_regular(Path(expected))) == launch["wave_sha256"], "wave source changed")
        matches.append({"pid": row["pid"], "start_ticks": row["start_ticks"], "script": expected,
                        "script_sha256": launch["wave_sha256"], "cards_sha256": digest(raw),
                        "issue_number": issue})
    require(len(matches) == 1, "missing or ambiguous native selected wave ancestry")
    return matches[0]


def remote(value):
    # Native Git metadata permits the already approved HTTPS and Git SSH spellings.
    require(value in ("https://github.com/K0stIa/srif_vio", "https://github.com/K0stIa/srif_vio.git",
                      "git@github.com:K0stIa/srif_vio.git"), "native repository differs")
    return REMOTE


def open_rollouts(pid, sessions_root):
    directory = Path("/proc") / str(pid) / "fd"
    entries = list(directory.iterdir())
    require(len(entries) <= 2048, "process FD bound exceeded")
    records = []
    for fd_path in entries:
        try:
            # Read the owner's FD flags, not flags on this observer's duplicate.
            fdinfo_path = Path("/proc") / str(pid) / "fdinfo" / fd_path.name
            fdinfo = dict(line.split(":", 1) for line in fdinfo_path.read_text().splitlines() if ":" in line)
            flags = int(fdinfo["flags"].strip(), 8)
            if flags & os.O_ACCMODE not in (os.O_WRONLY, os.O_RDWR) or not flags & os.O_APPEND:
                continue
            target = Path(os.readlink(fd_path))
            if (not target.is_absolute() or not target.is_relative_to(sessions_root)
                    or not target.name.startswith("rollout-") or target.suffix != ".jsonl"):
                continue
            require(target.resolve(strict=True) == target, "noncanonical rollout FD target")
            with os.fdopen(os.open(fd_path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK), "rb") as stream:
                info = os.fstat(stream.fileno())
                require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid(), "unsafe rollout FD")
                # pread preserves the writer's position; only session_meta is retained.
                raw = os.pread(stream.fileno(), 1024 * 1024 + 1, 0).split(b"\n", 1)
                require(len(raw) == 2 and len(raw[0]) <= 1024 * 1024, "session metadata exceeds bound")
                row = json_unique(raw[0])
                require(row.get("type") == "session_meta" and isinstance(row.get("payload"), dict),
                        "FD lacks a native session_meta header")
                current = target.lstat()
                require((info.st_dev, info.st_ino) == (current.st_dev, current.st_ino), "rollout FD target changed")
                latest_info = dict(line.split(":", 1) for line in fdinfo_path.read_text().splitlines() if ":" in line)
                require(int(latest_info["flags"].strip(), 8) == flags
                        and int(latest_info["ino"].strip()) == info.st_ino, "owner rollout FD changed")
                records.append((target, row["payload"], {"fd": int(fd_path.name), "device": info.st_dev,
                                "inode": info.st_ino, "owner_flags": flags,
                                "session_meta_sha256": digest(raw[0] + b"\n")}))
        except FileNotFoundError:
            continue  # FD closure during a sample is normal.
    return records


def sample(table, root_pid, launch, issue, sessions_root):
    found = []
    for pid, process in table.items():
        if not is_codex_exec(process):
            continue
        chain = ancestry(table, pid, root_pid)
        if not chain or any(is_codex_exec(row) for row in chain[:-1]):
            continue  # A worker's own nested Codex command cannot impersonate its launcher.
        try:
            wave = selected_wave(chain, launch, issue)
        except ValueError:
            continue  # Admission reviewers and unrelated helpers have no native wave ancestry.
        for target, meta, fd in open_rollouts(pid, sessions_root):
            git = meta.get("git") or {}
            sid = meta.get("id")
            require(isinstance(sid, str) and UUID.fullmatch(sid), "invalid native session identity")
            require(meta.get("cwd") == launch["checkout"]
                    and git.get("commit_hash") == launch["checkout_head"], "native initial checkout differs")
            repository = remote(git.get("repository_url"))
            # Re-read every ancestor identity after the FD read to exclude PID reuse/reparenting.
            for old in chain:
                current = proc(old["pid"])
                require(all(current[k] == old[k] for k in ("pid", "ppid", "start_ticks", "argv_sha256")),
                        "process ancestry changed during FD observation")
            found.append({"session_id": sid, "source": "kernel_process_open_rollout_fd",
                          "role": "selected_dispatch_descendant", "nested_codex": False, "codex_exec": True,
                          "observed_at": now(), "rollout": str(target), "rollout_fd": fd, "wave_scope": wave,
                          "native_meta": {"id": sid, "cwd": meta["cwd"], "repository": repository,
                                          "initial_sha": git["commit_hash"]},
                          "process_chain": [{k: r[k] for k in ("pid", "ppid", "start_ticks", "comm", "argv_sha256")}
                                            for r in chain]})
    return found


def completed_turns(row, launch, scope, run_id, start, end):
    """Read back the same observed writer file; retain only bounded native metadata."""
    path = Path(row["rollout"])
    require(path.is_absolute() and path.resolve(strict=True) == path, "rollout readback path changed")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        info = os.fstat(stream.fileno())
        require((info.st_dev, info.st_ino) == (row["rollout_fd"]["device"], row["rollout_fd"]["inode"]),
                "rollout readback inode changed")
        first = stream.readline(1024 * 1024 + 1)
        require(first.endswith(b"\n") and digest(first) == row["rollout_fd"]["session_meta_sha256"],
                "rollout session header changed")
    projection = selected_rollout.project(path, selected_rollout.Binding(
        launch["checkout"], "https://github.com/K0stIa/srif_vio.git",
        f"https://github.com/{REPOSITORY}/issues/{scope['issue_number']}", run_id, launch["checkout_head"]),
        expected_file_identity=(row["rollout_fd"]["device"], row["rollout_fd"]["inode"]),
        expected_header_sha256=row["rollout_fd"]["session_meta_sha256"])
    require(projection["session_id"] == row["session_id"], "native readback session changed")
    after = path.lstat()
    require((after.st_dev, after.st_ino) == (info.st_dev, info.st_ino), "rollout replaced during readback")
    low, high = selected_rollout._stamp(start)[1], selected_rollout._stamp(end)[1]
    turns = []
    for turn in projection["turns"]:
        event_start, event_end = turn.get("start_event"), turn.get("end_event")
        if not event_start or not event_end or "start" not in turn or "end" not in turn:
            continue
        if not low <= event_start[1] <= event_end[1] <= high:
            continue  # Earlier or later resumed turns cannot inherit this link.
        require(UUID.fullmatch(turn["id"]), "invalid native completed turn identity")
        turns.append({"turn_id": turn["id"], "started_at": turn["start"][0], "ended_at": turn["end"][0],
                      "start_event_at": event_start[0], "end_event_at": event_end[0]})
    require(len(turns) <= 256, "native completed turn bound exceeded")
    return dict(row, native_turns=turns, rollout_readback={
        key: projection["source"][key] for key in ("prefix_bytes", "prefix_sha256")})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("launcher", "manifest", "board-capture", "board-result", "output-dir"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--project-id", required=True)
    parser.add_argument("--issue", required=True, type=int)
    parser.add_argument("--admit", action="store_true")
    args = parser.parse_args()
    require(args.issue > 0, "invalid selected issue")
    os.umask(0o077)
    scope = canonical_scope(args.board_capture, args.board_result, args.project_id, args.issue)
    launch = pinned_launch(args.launcher, args.manifest, args.manifest_sha256, args.issue, args.admit)
    sessions = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex") / "sessions"
    require(sessions.is_absolute() and sessions.resolve(strict=True) == sessions, "noncanonical Codex sessions root")
    out = args.output_dir
    require(out.is_absolute() and out.parent.resolve(strict=True) == out.parent, "noncanonical output parent")
    out.mkdir(mode=0o700)  # Existing directory is never overwritten.
    run = str(uuid.uuid4())
    receipt = {"schema": SCHEMA, "fixture": False, "invocation_id": run, "host": socket.gethostname(),
               "started_at": now(), "canonical_scope": scope, "launch": launch,
               "observation_complete": False, "coverage_basis": "observed_open_fds_only", "sessions": []}
    save(out / "launch.json", receipt)
    observations, ambiguities, failures = {}, set(), 0
    with open(out / "stdout.log", "xb") as stdout, open(out / "stderr.log", "xb") as stderr:
        process = subprocess.Popen(launch["argv"], stdout=stdout, stderr=stderr, start_new_session=True)
        try:
            first = proc(process.pid)
            receipt["root_process"] = {k: first[k] for k in ("pid", "start_ticks")}
            while process.poll() is None:
                try:
                    table = process_tree(process.pid, first["start_ticks"])
                    for row in sample(table, process.pid, launch, args.issue, sessions):
                        sid = row["session_id"]
                        previous = observations.get(sid)
                        if previous and (previous["process_chain"] != row["process_chain"]
                                         or previous["rollout_fd"]["inode"] != row["rollout_fd"]["inode"]):
                            ambiguities.add(sid)
                        observations.setdefault(sid, row)
                except (OSError, ValueError, KeyError, UnicodeError):
                    failures += 1  # No observation is manufactured from a missed sample.
                time.sleep(0.2)
            receipt["exit_code"] = process.returncode
            end_launch = pinned_launch(args.launcher, args.manifest, args.manifest_sha256, args.issue, args.admit)
            launch["sources_unchanged"] = all(end_launch[k] == launch[k] for k in end_launch if k != "sources_unchanged")
            receipt["observation_complete"] = launch["sources_unchanged"] and not ambiguities
        except (OSError, ValueError, KeyError, UnicodeError) as error:
            receipt["observation_error"] = type(error).__name__
            # The existing dispatcher still owns its lifecycle. Do not relaunch
            # or terminate it merely because observation was unavailable.
            receipt["exit_code"] = process.wait()
        finally:
            receipt["ended_at"] = now()
            for sid, row in sorted(observations.items()):
                if sid in ambiguities:
                    continue
                try:
                    row = completed_turns(row, launch, scope, run, receipt["started_at"], receipt["ended_at"])
                    if row["native_turns"]:
                        receipt["sessions"].append(row)
                except (OSError, ValueError, KeyError, UnicodeError):
                    failures += 1
            receipt["sample_failures"] = failures
            receipt["ambiguous_sessions"] = len(ambiguities)
            receipt["dispatcher_still_running"] = process.poll() is None
            save(out / (run + ".json"), receipt)
    print(json.dumps({"invocation_id": run, "receipt": str(out / (run + ".json")),
                      "observed_sessions": len(receipt["sessions"]), "exit_code": process.returncode,
                      "observation_complete": receipt["observation_complete"]}, sort_keys=True))
    return process.returncode if process.returncode is not None else 2


if __name__ == "__main__":
    raise SystemExit(main())
