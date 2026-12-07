"""Standalone client code embedded in each generated role executable."""
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import sys
import time


ROLES = ("board", "builder", "reviewer", "qa", "openhands")
REPOSITORY = "K0stIa/srif-observability"
REMOTE = f"https://github.com/{REPOSITORY}"
BRANCH = re.compile(r"issue-11-[a-z0-9]+(?:-[a-z0-9]+)*")
SHA = re.compile(r"[0-9a-f]{40}")
SOCKETS = Path("/home/kos/.local/state/super-board/srif-observability/broker/sockets")
MAX_TEXT = 512 * 1024
MAX_REPLY = 8 * 1024 * 1024
MAX_PACK = 64 * 1024 * 1024
GIT = "/usr/bin/git"


class Held(ValueError):
    pass


def need(condition, message="command outside role scope"):
    if not condition:
        raise Held(message)


def unique(pairs):
    result = dict(pairs)
    need(len(result) == len(pairs), "duplicate JSON key")
    return result


def decode(data):
    return json.loads(data, object_pairs_hook=unique)


def receive(sock, count, deadline):
    data = bytearray()
    while len(data) < count:
        remaining = deadline - time.monotonic()
        need(remaining > 0, "socket request expired")
        sock.settimeout(remaining)
        block = sock.recv(min(count - len(data), 65536))
        need(block, "truncated socket frame")
        data.extend(block)
    return bytes(data)


def read_frame(sock, maximum, deadline):
    count, = struct.unpack("!I", receive(sock, 4, deadline))
    need(0 < count <= maximum, "socket frame exceeds limit")
    return receive(sock, count, deadline)


def send_frame(sock, value):
    data = json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode()
    sock.sendall(struct.pack("!I", len(data)))
    sock.sendall(data)


def rpc(path, request, pack=b""):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(20)
        sock.connect(path)
        send_frame(sock, request)
        if pack:
            sock.sendall(pack)
        sock.shutdown(socket.SHUT_WR)
        timeout = 240 if pack or request.get("argv", [])[:2] == ["pr", "merge"] else 25
        return decode(read_frame(sock, MAX_REPLY, time.monotonic() + timeout))


def file_text(name):
    if name == "-":
        data = sys.stdin.buffer.read(MAX_TEXT + 1)
    else:
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            need(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "input must be a regular file")
            data = stream.read(MAX_TEXT + 1)
    need(len(data) <= MAX_TEXT, "input exceeds limit")
    return data.decode("utf-8")


def github(path, args):
    inputs, projection, command = None, None, []
    pending = iter(args)
    for arg in pending:
        if arg in ("--body-file", "-F", "--field", "--input", "--jq", "-q"):
            value = next(pending, None)
            need(value is not None, "missing flag argument")
            if arg in ("--jq", "-q"):
                need(projection is None, "duplicate projection")
                projection = value
            elif arg == "--input":
                need(inputs is None, "duplicate input")
                inputs = decode(file_text(value))
            elif arg == "--body-file":
                command.extend(("--body", file_text(value)))
            elif value.startswith("body=@"):
                command.extend(("-f", "body=" + file_text(value[6:])))
            else:
                command.extend((arg, value))
        elif arg.startswith("--body-file="):
            command.extend(("--body", file_text(arg.split("=", 1)[1])))
        elif arg.startswith(("--input=", "--jq=")):
            flag, value = arg.split("=", 1)
            if flag == "--input":
                need(inputs is None, "duplicate input")
                inputs = decode(file_text(value))
            else:
                need(projection is None, "duplicate projection")
                projection = value
        elif arg in ("--body", "-b", "--title", "-t", "--subject", "-f", "--raw-field",
                     "--json", "--repo", "-R", "--head", "--base", "--match-head-commit",
                     "--method", "-X", "--hostname", "-H", "--header", "--add-label",
                     "--remove-label", "--add-assignee", "--remove-assignee", "--state", "--limit",
                     "--commit-id", "--owner", "--format"):
            command.extend((arg, next(pending, "")))
        else:
            command.append(arg)
    request = {"op": "gh", "argv": command}
    if inputs is not None:
        request["input"] = inputs
    result = rpc(path, request)
    if result["exit"] == 0 and projection is not None:
        return subprocess.run(["/usr/bin/jq", "-c", "-r", "--", projection],
                              input=result["stdout"], text=True, check=False).returncode
    return emit(result)


def local_git(args, *, env=None):
    return subprocess.run([GIT, *args], env=env, check=False).returncode


def git_command(args):
    prefix = []
    while args[:1] in (["-C"], ["--no-pager"]):
        size = 2 if args[0] == "-C" else 1
        need(len(args) >= size, "missing git option argument")
        prefix.extend(args[:size])
        args = args[size:]
    return prefix, args


def public_git(prefix, args):
    env = {key: os.environ[key] for key in ("HOME", "PATH", "LANG", "TMPDIR") if key in os.environ}
    env.update(GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0",
               GIT_ALLOW_PROTOCOL="file:https", GIT_ASKPASS="/bin/false")
    return local_git([*prefix, "-c", "credential.helper=", "-c", "core.hooksPath=/dev/null",
                      "-c", "http.extraHeader=", "-c", "http.followRedirects=false", *args], env=env)


def push(path, prefix, args):
    set_upstream = any(arg in ("-u", "--set-upstream") for arg in args)
    switches = {"-u", "--set-upstream", "--quiet", "-q"}
    need(sum(arg in switches for arg in args) <= 2)
    args = [arg for arg in args if arg not in switches] or ["origin"]
    need(len(args) in (1, 2) and args[0] in ("origin", REMOTE, REMOTE + ".git"))

    def git(*command, **kwargs):
        return subprocess.run([GIT, *prefix, *command], check=True, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=20, **kwargs).stdout

    if args[0] == "origin":
        url = git("remote", "get-url", "--push", "--all", "origin", text=True).splitlines()
        need(url in ([REMOTE], [REMOTE + ".git"]), "candidate push remote differs")
    refspec = args[1] if len(args) == 2 else "HEAD"
    source, separator, dest = refspec.partition(":")
    if source == "HEAD":
        source = git("symbolic-ref", "--short", "HEAD", text=True).strip()
    source = source.removeprefix("refs/heads/")
    branch = dest.removeprefix("refs/heads/") if separator else source
    need(BRANCH.fullmatch(branch) and source == branch, "push requires the exact candidate branch")
    head = git("rev-parse", "--verify", f"refs/heads/{source}^{{commit}}", text=True).strip()
    need(SHA.fullmatch(head), "invalid git head")
    with subprocess.Popen([GIT, *prefix, "--no-replace-objects", "pack-objects", "--stdout", "--revs",
                           "--window=0"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as process:
        try:
            process.stdin.write((head + "\n").encode())
            process.stdin.close()
            pack = process.stdout.read(MAX_PACK + 1)
            need(0 < len(pack) <= MAX_PACK, "git pack exceeds limit")
            need(process.wait(timeout=20) == 0, "could not generate git pack")
        finally:
            if process.poll() is None:
                process.kill()
    result = rpc(path, {"op": "push", "branch": branch, "head": head, "size": len(pack)}, pack)
    if result["exit"] == 0 and args[0] == "origin":
        git("update-ref", f"refs/remotes/origin/{branch}", head)
        if set_upstream:
            git("branch", "--set-upstream-to", f"origin/{branch}", branch)
    return emit(result)


def git_client(path, args):
    prefix, command = git_command(args)
    if command[:1] == ["push"]:
        return push(path, prefix, command[1:])
    if command[:1] and command[0] in {"clone", "fetch", "pull", "ls-remote", "submodule"}:
        return public_git(prefix, command)
    return local_git(args)


def emit(result):
    sys.stdout.write(result["stdout"])
    sys.stderr.write(result["stderr"])
    return result["exit"]


def main(kind, path):
    try:
        action = github if kind == "gh" else git_client
        return action(path, sys.argv[1:])
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print("Role client held: invalid input or broker unavailable", file=sys.stderr)
        return 75
