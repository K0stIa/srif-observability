import json
import os
from pathlib import Path
import stat
import subprocess

SYSTEM_PATH = "/usr/bin:/bin"
LANE_STATE = "/lane/state"
CODEX_FILES = {"codex", "codex-code-mode-host", "codex-exec-server"}
ROLE_SOCKETS = Path("/home/kos/.local/state/super-board/srif-observability/broker/sockets")
LANE_ROLES = {"build": "builder", "qa": "qa", "review": "reviewer"}


def prepare(folder, controller, profile, runtime, source, scope):
    lane = folder / "lane"
    repo = lane / "repo"
    for entry in ("home", "state"):
        (lane / entry).mkdir(mode=0o700, parents=True)
    config = json.loads(profile.read_text())
    env = {"PATH": SYSTEM_PATH, "HOME": str(lane / "home"), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.hooksPath", "GIT_CONFIG_VALUE_0": "/dev/null"}

    def git(*argv, cwd=lane):
        return subprocess.check_output(["/usr/bin/git", *argv], cwd=cwd, env=env, text=True).strip()

    base = config["base_branch"]
    git("clone", "--quiet", "--no-local", "--single-branch", "--branch", base, "--", str(controller), str(repo))
    if git("rev-parse", "HEAD", "HEAD^{tree}", cwd=repo).splitlines() != [source["base_sha"], source["tree_sha"]]:
        raise ValueError("isolated lane clone differs from the pinned source")
    git("remote", "set-url", "origin", config["repo"]["remote"], cwd=repo)
    login = scope["board_login"]
    git("config", "user.name", login, cwd=repo)
    git("config", "user.email", f"{scope['board_id']}+{login}@users.noreply.github.com", cwd=repo)
    (repo / ".git/info/exclude").write_text("/.claude/\n")
    claude = repo / ".claude"
    claude.mkdir()
    for name in ("bin", "skills"):
        (claude / name).symlink_to(runtime / name)
    (claude / "super-board").symlink_to(LANE_STATE)
    return lane


def sandbox_command(command, *, folder, root, config, runtime, clients, codex, auth, output, env, role_socket=None):
    argv = ["/usr/bin/bwrap", "--die-with-parent", "--new-session", "--unshare-user", "--unshare-net",
            "--unshare-pid", "--unshare-ipc",
            "--unshare-uts", "--clearenv", "--ro-bind", "/usr", "/usr", "--tmpfs", "/usr/local",
            "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
    for filename in ("hosts", "nsswitch.conf", "ld.so.cache", "ssl/certs/ca-certificates.crt"):
        path = Path("/etc") / filename
        argv += ["--ro-bind", str(path.resolve(strict=True)), str(path)]
    for source, target in ((runtime, runtime), (config, config), (clients, "/lane/clients"),
                           (codex, "/lane/codex")):
        argv += ["--ro-bind", str(source), str(target)]
    broker = runtime / "broker"
    if broker.is_dir():
        argv += ["--tmpfs", str(broker)]
    if role_socket is not None:
        info = role_socket.lstat()
        if (role_socket.resolve() != role_socket or not stat.S_ISSOCK(info.st_mode)
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != os.getuid()):
            raise ValueError("expected a private socket owned by the role broker")
        argv += ["--ro-bind", str(role_socket), str(role_socket)]
    for source, target in ((folder / "repo", root), (folder / "home", "/lane/home"),
                           (folder / "state", LANE_STATE), (output, output)):
        argv += ["--bind", str(source), str(target)]
    # The auth file is a submount of the writable home.
    argv += ["--ro-bind", str(auth), "/lane/home/.codex/auth.json"]
    child_env = {key: env[key] for key in ("GH_HOST", "GH_REPO", "GH_PROMPT_DISABLED", "PYTHONDONTWRITEBYTECODE")}
    child_env.update(HOME="/lane/home", CODEX_HOME="/lane/home/.codex", LANG="C.UTF-8",
                     PATH=f"/lane/clients:/lane/codex:{SYSTEM_PATH}", TMPDIR="/tmp",
                     SB_REPO_PATH=str(root), SB_CARD_CACHE_DIR=f"{LANE_STATE}/cache",
                     SB_GITHUB_HALT_FILE=f"{LANE_STATE}/github-halt.json", SUPER_BOARD_HOST="codex",
                     GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", GIT_TERMINAL_PROMPT="0",
                     GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="core.hooksPath", GIT_CONFIG_VALUE_0="/dev/null")
    for key, value in child_env.items():
        argv += ["--setenv", key, value]
    return [*argv, "--chdir", str(root), "--", *command]


def start_supervisor(supervisor, sandbox, **options):
    caller = os.pidfd_open(os.getpid())
    try:
        return subprocess.Popen([*supervisor, str(caller), *sandbox], pass_fds=(caller,), **options)
    finally:
        os.close(caller)


def start_lane(command, root, config, runtime, output, env, *, lane=None, **options):
    role_socket = None if lane is None else ROLE_SOCKETS / (LANE_ROLES[lane] + ".sock")
    sandbox = sandbox_command(
        command, folder=Path(env["SB_INFRA_LANE"]), root=root, config=config, runtime=runtime,
        clients=Path(env["PATH"].split(":")[0]), codex=Path(env["SB_INFRA_CODEX"]),
        auth=Path(env["SB_INFRA_CODEX_AUTH"]), output=output, env=env, role_socket=role_socket)
    return start_supervisor(["/usr/bin/python3", "-IB", str(runtime / "lane_network.py")], sandbox, **options)


def read_result(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("native lane result is not a regular file")
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError("native lane result exceeds 64 KiB")
    return json.loads(data)
