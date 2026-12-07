"""Start the candidate only after the private network and its filter are ready."""

from contextlib import ExitStack, suppress
import fcntl
from ipaddress import IPv4Address, IPv4Network
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import time

SLIRP = "/usr/bin/slirp4netns"
UPSTREAM = Path("/run/systemd/resolve/resolv.conf")
SETUP_TIMEOUT = 10
NS_GET_USERNS = 0xB701
SLIRP_SUBNET = IPv4Network("10.0.2.0/24")
NON_PUBLIC = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
)


def network_settings():
    interfaces = json.loads(subprocess.check_output(["/usr/sbin/ip", "-j", "-4", "address", "show"],
                                                     timeout=SETUP_TIMEOUT))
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


def readable(fd, deadline):
    return bool(select.select([fd], [], [], max(0, deadline - time.monotonic()))[0])


def wait_byte(channel, deadline, failure):
    if not readable(channel, deadline) or channel.recv(1) != b"1":
        raise ValueError(failure)


def namespace_info(fd, deadline):
    data = bytearray()
    while len(data) < 4096 and readable(fd, deadline):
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


def gate(fd, argv):
    with socket.socket(fileno=fd) as channel:
        channel.sendall(b"1")
        wait_byte(channel, time.monotonic() + SETUP_TIMEOUT, "network supervisor did not release the candidate")
    os.execvp(argv[0], argv)


def run_lane(argv):
    resolv, rules = network_settings()
    separator = argv.index("--")
    setup, candidate = argv[:separator], argv[separator + 1:]
    deadline = time.monotonic() + SETUP_TIMEOUT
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
            sandbox = subprocess.Popen(
                [*setup, "--info-fd", str(report), "--ro-bind-data", str(resolver), "/etc/resolv.conf",
                 "--", sys.executable, "-IB", __file__, "gate", str(wait.fileno()), *candidate],
                pass_fds=(report, resolver, wait.fileno()), start_new_session=True)
            cleanup.callback(stop, sandbox)
        details = namespace_info(info, deadline)
        wait_byte(release, deadline, "candidate namespace did not become ready")

        net = os.open(f"/proc/{details['child-pid']}/ns/net", os.O_RDONLY)
        cleanup.callback(os.close, net)
        if os.fstat(net).st_ino != details["net-namespace"] or os.fstat(net).st_ino == os.stat("/proc/self/ns/net").st_ino:
            raise ValueError("bubblewrap did not provide a private network namespace")
        user = fcntl.ioctl(net, NS_GET_USERNS)
        cleanup.callback(os.close, user)
        os.set_inheritable(user, False)
        net_path, user_path = f"/proc/self/fd/{net}", f"/proc/self/fd/{user}"
        subprocess.run(["/usr/bin/nsenter", "--preserve-credentials", f"--user={user_path}", f"--net={net_path}",
                        "--", "/usr/sbin/nft", "-f", "-"], input=rules, text=True, pass_fds=(user, net),
                       check=True, timeout=SETUP_TIMEOUT)

        with ExitStack() as slirp_setup:
            ready, notify = socket.socketpair()
            slirp_setup.enter_context(ready)
            slirp_setup.enter_context(notify)
            exit_read, exit_write = socket.socketpair()
            slirp_setup.enter_context(exit_read)
            cleanup.enter_context(exit_write)
            helper = subprocess.Popen(
                [SLIRP, "--configure", "--disable-host-loopback", "--disable-dns", "--enable-seccomp",
                 f"--ready-fd={notify.fileno()}", f"--exit-fd={exit_read.fileno()}",
                 "--netns-type=path", f"--userns-path={user_path}", net_path, "tap0"],
                stdin=subprocess.DEVNULL, stdout=sys.stderr,
                pass_fds=(notify.fileno(), exit_read.fileno(), user, net), start_new_session=True)
            cleanup.callback(stop, helper, exit_write)
            notify.close()
            exit_read.close()
            wait_byte(ready, deadline, "network helper did not become ready")
        helper_pidfd = os.pidfd_open(helper.pid)
        cleanup.callback(os.close, helper_pidfd)
        sandbox_pidfd = os.pidfd_open(sandbox.pid)
        cleanup.callback(os.close, sandbox_pidfd)
        if readable(helper_pidfd, time.monotonic()):
            raise ValueError("network helper exited before candidate release")
        release.sendall(b"1")
        ended = select.select([sandbox_pidfd, helper_pidfd], [], [])[0]
        if helper_pidfd in ended:
            raise ValueError("network helper exited while the candidate was running")
        return sandbox.wait()


def interrupted(signum, _frame):
    raise SystemExit(128 + signum)


def main(argv):
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        if argv[0] == "gate":
            gate(int(argv[1]), argv[2:])
        raise SystemExit(run_lane(argv))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"Super Board network held: {error}", file=sys.stderr)
        raise SystemExit(75) from error


if __name__ == "__main__":
    main(sys.argv[1:])
