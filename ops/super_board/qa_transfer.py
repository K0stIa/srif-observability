import json
import os
from pathlib import Path
import sys
import tempfile


def save(path, data):
    atomic_write(path, json.dumps(data, sort_keys=True).encode())


def atomic_write(path, data, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        os.fchmod(stream.fileno(), mode)
        stream.write(data)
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
        if receipt["handoff_id"] == card.get("prior_qa_handoff"):
            raise ValueError("QA rebuild needs a fresh handoff")
        command += ["--expect-handoff", receipt["handoff_id"]]
    return command


def lane_transfer(command, parsed, card):
    config = Path(command[command.index("--config") + 1])
    if transfer_command(Path(__file__).parent / "bin", config, card["number"], parsed, card) != command:
        raise ValueError("QA board transfer does not match the native lane request")
    save(Path(os.environ["SB_INFRA_TRANSFER"]), parsed)
    print(json.dumps({"status": "waiting", "column": "QA", "detail": "QA receipt awaiting board transfer"}))
    raise SystemExit(0)
