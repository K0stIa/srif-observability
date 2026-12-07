"""Start the candidate only after the private network and its filter are ready."""

from contextlib import ExitStack, suppress
import fcntl
from ipaddress import IPv4Address, IPv4Network
import json
import os
from pathlib import Path
from selectors import EVENT_READ, PollSelector
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryFile
import time

SLIRP = "/usr/bin/slirp4netns"
UPSTREAM = Path("/run/systemd/resolve/resolv.conf")
SETUP_TIMEOUT = 10
NS_GET_USERNS = 0xB701
SLIRP_SUBNET = IPv4Network("10.0.2.0/24")
NON_PUBLIC = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.2/32", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
)


def network_settings(interfaces):
    local = {IPv4Address(address["local"]) for interface in interfaces for address in interface["addr_info"]}
    resolvers = []
    for line in UPSTREAM.read_text().splitlines():
        fields = line.split()
        if len(fields) != 2 or fields[0] != "nameserver" or ":" in fields[1]:
            continue
        address = IPv4Address(fields[1])
        if address not in local and not (address in SLIRP_SUBNET or address.is_loopback or address.is_link_local
                                         or address.is_unspecified or address.is_multicast
                                         or address in resolvers):
            resolvers.append(address)
    if not local or not resolvers:
        raise ValueError("host addresses or an upstream IPv4 resolver are unavailable")
    blocked = ", ".join([*NON_PUBLIC, *(str(address) for address in sorted(local) if address.is_global)])
    dns = ", ".join(map(str, resolvers))
    rules = f"""table inet srif_lane {{
    chain egress {{
        type filter hook output priority 0; policy drop;
        oifname "lo" accept
        ip daddr {{ {dns} }} udp dport 53 accept
        ip daddr {{ {dns} }} tcp dport 53 accept
        ip daddr {{ {blocked} }} drop
        ip protocol tcp tcp dport 443 accept
    }}
}}
"""
    return "".join(f"nameserver {address}\n" for address in resolvers), rules


def wait_for(caller, fds=(), deadline=None):
    with PollSelector() as selector:
        for fd in (caller, *fds):
            selector.register(fd, EVENT_READ)
        timeout = None if deadline is None else max(0, deadline - time.monotonic())
        ready = {key.fileobj for key, _ in selector.select(timeout)}
    if caller in ready:
        raise ValueError("native lane owner exited")
    return ready


def wait_byte(channel, caller, deadline, failure):
    if not wait_for(caller, [channel], deadline) or channel.recv(1) != b"1":
        raise ValueError(failure)


def namespace_info(fd, caller, deadline):
    data = bytearray()
    while len(data) < 4096 and wait_for(caller, [fd], deadline):
        chunk = os.read(fd, 4096 - len(data))
        if not chunk:
            return json.loads(data)
        data.extend(chunk)
    raise ValueError("bubblewrap namespace information did not arrive")


def stop(process, exit_channel=None):
    if exit_channel is not None:
        exit_channel.close()
    try:
        process.wait(timeout=0.25)
    except subprocess.TimeoutExpired:
        with suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()


def setup_command(argv, caller, deadline, **options):
    wait_for(caller, deadline=time.monotonic())
    with ExitStack() as cleanup:
        process = subprocess.Popen(argv, start_new_session=True, **options)
        cleanup.callback(stop, process)
        pidfd = os.pidfd_open(process.pid)
        cleanup.callback(os.close, pidfd)
        if not wait_for(caller, [pidfd], deadline):
            raise subprocess.TimeoutExpired(argv, SETUP_TIMEOUT)
        if status := process.wait():
            raise subprocess.CalledProcessError(status, argv)


def gate(fd, caller, argv):
    try:
        with socket.socket(fileno=fd) as channel:
            channel.sendall(b"1")
            wait_byte(channel, caller, time.monotonic() + SETUP_TIMEOUT,
                      "network supervisor did not release the candidate")
            wait_for(caller, deadline=time.monotonic())
    finally:
        os.close(caller)
    os.execvp(argv[0], argv)


def run_lane(caller, argv):
    separator = argv.index("--")
    setup, candidate = argv[:separator], argv[separator + 1:]
    deadline = time.monotonic() + SETUP_TIMEOUT
    with TemporaryFile() as interfaces:
        setup_command(["/usr/sbin/ip", "-j", "-4", "address", "show"], caller, deadline, stdout=interfaces)
        interfaces.seek(0)
        resolv, rules = network_settings(json.load(interfaces))
    with ExitStack() as cleanup:
        with ExitStack() as startup:
            resolver = os.memfd_create("srif-resolver")
            startup.callback(os.close, resolver)
            os.write(resolver, resolv.encode())
            os.lseek(resolver, 0, os.SEEK_SET)
            info, report = os.pipe()
            cleanup.callback(os.close, info)
            startup.callback(os.close, report)
            release, wait = socket.socketpair()
            cleanup.enter_context(release)
            startup.enter_context(wait)
            wait_for(caller, deadline=time.monotonic())
            sandbox = subprocess.Popen(
                [*setup, "--info-fd", str(report), "--ro-bind-data", str(resolver), "/etc/resolv.conf",
                 "--", "/usr/bin/python3", "-IB", __file__, "gate", str(wait.fileno()), str(caller), *candidate],
                pass_fds=(report, resolver, wait.fileno(), caller), start_new_session=True)
            cleanup.callback(stop, sandbox)
        details = namespace_info(info, caller, deadline)
        wait_byte(release, caller, deadline, "candidate namespace did not become ready")

        net = os.open(f"/proc/{details['child-pid']}/ns/net", os.O_RDONLY)
        cleanup.callback(os.close, net)
        if os.fstat(net).st_ino != details["net-namespace"] or os.fstat(net).st_ino == os.stat("/proc/self/ns/net").st_ino:
            raise ValueError("bubblewrap did not provide a private network namespace")
        user = fcntl.ioctl(net, NS_GET_USERNS)
        cleanup.callback(os.close, user)
        os.set_inheritable(user, False)
        net_path, user_path = f"/proc/self/fd/{net}", f"/proc/self/fd/{user}"
        with TemporaryFile() as nft_input:
            nft_input.write(rules.encode())
            nft_input.seek(0)
            setup_command(["/usr/bin/nsenter", "--preserve-credentials", f"--user={user_path}", f"--net={net_path}",
                           "--", "/usr/sbin/nft", "-f", "-"], caller, deadline, stdin=nft_input, pass_fds=(user, net))

        with ExitStack() as slirp_setup:
            ready, notify = socket.socketpair()
            slirp_setup.enter_context(ready)
            slirp_setup.enter_context(notify)
            exit_read, exit_write = socket.socketpair()
            slirp_setup.enter_context(exit_read)
            cleanup.enter_context(exit_write)
            wait_for(caller, deadline=time.monotonic())
            helper = subprocess.Popen(
                [SLIRP, "--configure", "--disable-host-loopback", "--disable-dns", "--enable-seccomp",
                 f"--ready-fd={notify.fileno()}", f"--exit-fd={exit_read.fileno()}",
                 "--netns-type=path", f"--userns-path={user_path}", net_path, "tap0"],
                stdin=subprocess.DEVNULL, stdout=sys.stderr,
                pass_fds=(notify.fileno(), exit_read.fileno(), user, net), start_new_session=True)
            cleanup.callback(stop, helper, exit_write)
            notify.close()
            exit_read.close()
            wait_byte(ready, caller, deadline, "network helper did not become ready")
        helper_pidfd = os.pidfd_open(helper.pid)
        cleanup.callback(os.close, helper_pidfd)
        sandbox_pidfd = os.pidfd_open(sandbox.pid)
        cleanup.callback(os.close, sandbox_pidfd)
        children = [sandbox_pidfd, helper_pidfd]
        exited = wait_for(caller, children, time.monotonic())
        if helper_pidfd in exited:
            raise ValueError("network helper exited before candidate release")
        if sandbox_pidfd in exited:
            raise ValueError("candidate namespace exited before release")
        release.sendall(b"1")
        ended = wait_for(caller, children)
        if helper_pidfd in ended:
            raise ValueError("network helper exited while the candidate was running")
        return sandbox.wait()


def interrupted(signum, _frame):
    raise SystemExit(128 + signum)


def verify_caller(caller):
    with open(f"/proc/self/fdinfo/{caller}") as info:
        pids = [int(line.split()[1]) for line in info if line.startswith("Pid:")]
    parent = os.getppid()
    if parent <= 0 or pids != [parent]:
        raise ValueError("native lane owner exited or does not match the supervisor parent")
    wait_for(caller, deadline=time.monotonic())


def main(argv):
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        if argv[0] == "gate":
            gate(int(argv[1]), int(argv[2]), argv[3:])
        caller = int(argv[0])
        if caller <= 2:
            raise ValueError("native lane owner pidfd is required")
        try:
            os.set_inheritable(caller, False)
            verify_caller(caller)
            raise SystemExit(run_lane(caller, argv[1:]))
        finally:
            os.close(caller)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"Super Board network held: {error}", file=sys.stderr)
        raise SystemExit(75) from error


if __name__ == "__main__":
    main(sys.argv[1:])
