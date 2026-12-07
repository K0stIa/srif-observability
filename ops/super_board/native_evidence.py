"""Read native evidence for approval and QA transfer reconciliation."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

BIN = Path(__file__).resolve().parent / "bin"


def approval(handoff, context):
    reader = handoff.github_read
    pr = str(context.pr)
    args = ["pr", "view", pr, "--repo", context.repo]
    metadata = reader.read([*args, "--json", "labels,files,body,additions,deletions,changedFiles"], "metadata")[1]
    with TemporaryDirectory() as temporary:
        meta = Path(temporary) / "meta.json"
        diff = Path(temporary) / "diff"
        meta.write_text(json.dumps(metadata))
        diff.write_text(reader.read(["pr", "diff", pr, "--repo", context.repo], "diff", metadata)[0])
        plan = json.loads(subprocess.check_output([
            sys.executable, str(BIN / "super-board-merge-policy.py"), "--config", str(context.path),
            "--meta", str(meta), "--diff", str(diff)], text=True))
    return handoff.approval.GitHub(context.repo).check(
        context.pr, context.head, handoff.approval.scope_for(plan), issue=context.issue)


def main():
    action, config, issue, *args = sys.argv[1:]
    sys.path.insert(0, str(BIN))
    spec = importlib.util.spec_from_file_location("handoff", BIN / "super-board-review-handoff.py")
    handoff = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(handoff)
    if action == "review":
        column, = args
        if column not in {"Review", "Blocked"}:
            raise ValueError("invalid approval column")
        context = handoff.Context(Path(config), int(issue), None, columns=(column,))
        decision, active = context.check()
        handoff.output(decision, context, active)
        approved = approval(handoff, context) if decision.status == "eligible" else {"approved": False}
        print(json.dumps(approved))
    elif action == "qa-run":
        pr, handoff_id, run_id = args
        context = handoff.Context(Path(config), int(issue), int(pr), columns=("QA", "Review"))
        current = context.receipt()
        if current is None or (current[1].handoff_id, current[1].scope.qa_run_id) != (handoff_id, run_id):
            raise ValueError("current authenticated handoff belongs to another QA run")
    else:
        raise ValueError("invalid native evidence action")


if __name__ == "__main__":
    main()
