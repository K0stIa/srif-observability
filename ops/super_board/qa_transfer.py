"""Route only the native post-QA transfer to the authenticated board client."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def save(path, data):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
        json.dump(data, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    Path(stream.name).replace(path)
    directory = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def transfer_command(bin_dir, config, issue, result, card):
    bounced = result["status"] == "bounced"
    if result["status"] not in {"bounced", "advanced"} or result["column"] != "QA":
        raise ValueError("expected a native QA result before board transfer")
    key = "qaReturn" if bounced else "qaReceipt"
    receipt = result[key]
    if (receipt["base_sha"] != card["base_sha"]
            or receipt["pr_number"] != card["pr_number"]):
        raise ValueError("QA result belongs to another assignment")
    command = [sys.executable, str(bin_dir / (
        "super-board-qa-return.py" if bounced else "super-board-qa-advance.py")),
        "--config", str(config), "--issue", str(issue), "--pr", str(receipt["pr_number"]),
        "--expect-base", receipt["base_sha"], "--expect-head", receipt["head_sha"]]
    if bounced:
        if receipt["head_sha"] != card["head_sha"]:
            raise ValueError("QA failure must refer to the assigned head")
        command += ["--round", receipt["round"], "--issue-comment", str(receipt["issue_comment"]),
                    "--pr-comment", str(receipt["pr_comment"])]
    else:
        command += ["--expect-handoff", receipt["handoff_id"]]
    return command


def lane_transfer(command, parsed, card, stdout):
    if "SB_INFRA_TRANSFER" not in os.environ:
        return subprocess.run(command, stdout=stdout)
    config = Path(command[command.index("--config") + 1])
    if transfer_command(Path(__file__).parent / "bin", config, card["number"], parsed, card) != command:
        raise ValueError("QA board transfer does not match the native lane request")
    save(Path(os.environ["SB_INFRA_TRANSFER"]), parsed)
    env = dict(os.environ, PATH=os.environ["SB_INFRA_BOARD_PATH"])
    scope = json.loads(Path(__file__).with_name("scope.json").read_text())
    actor = subprocess.run(["gh", "api", "user"], env=env, text=True, check=True,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30)
    identity = json.loads(actor.stdout)
    if (identity["id"], identity["login"].casefold()) != (scope["board_id"], scope["board_login"].casefold()):
        raise ValueError("board transfer client authenticated the wrong actor")
    return subprocess.run(command, env=env, stdout=stdout)
