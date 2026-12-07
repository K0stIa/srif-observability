# SRIF observability Super Board on minis

The profile targets `K0stIa/srif-observability/main`, private Project 5, and
issue 11. Issue 11 maps to Linear WOR-231 and starts in Backlog. The profile has
one admission and launches one native Codex lane per tick. The profile waits
for required OpenHands review of the current QA handoff and for the native
human merge gate.

- [Project 5](https://github.com/users/K0stIa/projects/5)
- [Execution issue 11](https://github.com/K0stIa/srif-observability/issues/11)
- [Linear WOR-231](https://linear.app/pet-work/issue/WOR-231/viznachiti-spilnu-evidence-manifest-schema-v1)

## Check the installed profile

Run these commands on minis from the reviewed onboarding worktree. The
installer uses the native stateless file hashes and modes in
`native-files.json`. The source is the installed VIO toolkit at commit
`02e6264aa99abbbfb34422c984665b7c67a06737`. The native pstack skill source is
`5573a13cdde25c3aed1801699c0b2c3b94157a38`.

```bash
native=/home/kos/workspace/catkin_ws_slam/worktrees/srif_vio_project_2/.claude
cfg=/home/kos/.config/super-board/srif-observability
state=/home/kos/.local/state/super-board/srif-observability
ctl=/home/kos/workspace/srif-observability-pipeline
python3 -B ops/super_board/install.py --native "$native"
release=$(jq -r .runtime "$cfg/binding.json")
mkdir -m 700 -p "$ctl/.claude" "$state/native/worker"
ln -s "$release/bin" "$ctl/.claude/bin"
ln -s "$release/skills" "$ctl/.claude/skills"
ln -s "$state/native" "$ctl/.claude/super-board"
python3 -B "$release/dispatch.py" check
```

Use the existing links if they already resolve to those targets. To install a
reviewed update to an inactive runtime, pass `--replace-inactive` and point
`bin` and `skills` at the new release before running `check`. The config,
runtime, state, and Git checkout above are dedicated to this profile. The
installer copies the native scripts and skills. It applies a scoped change to
the release's lane launcher for pinned prompt paths, the two QA transfers, and
the lane's filesystem grants.

`check` verifies the current GitHub repository, checkout, base tree, project,
issue, and board actor. Exit 75 with `activation binding absent` means those
checks passed and dispatch is disabled.

## Qualify the actor bindings

The board caller is `K0stIa` (1167576). QA and OpenHands use the publisher
`c0de-b0tik` (358874608) with separate role execution. The onboarded project
is private. In the verified preflight, the board caller could update Project
5. GitHub returned `read` for the publisher's repository permission.

Before activating, verify a trusted QA client with repository write and
Project 5 read access. Verify the OpenHands service's real client has the
repository authority it needs to publish a review, and verify its subscription
to `openhands-review` for this repository. The VIO service and configuration
are out of scope. Verify that the board and QA role clients support the native
GH CLI calls and Git transport of their lanes under the intended actors.

Install reviewed, role-scoped `gh` clients under `$cfg/clients/{board,qa,openhands}/`.
Keep credential storage and retrieval in the client boundary. The lane runs
candidate code, so the clients must enforce repository and operation scope
outside that code and keep credential readback, unrelated GitHub operations,
and direct base writes outside the lane. If required, use a role-scoped Git
transport alongside the matching client. Confirm those properties using the
client's actual service boundary. The dispatcher checks pinned client bytes,
actor IDs and permissions. It cannot establish those isolation or
subscription properties through the GitHub permission probe.

Once independent QA and review of the onboarding commit and the client
qualification are complete, create `$cfg/activation.json` with the shape in
`activation.example.json`. Use the profile, runtime, base commit, and tree
printed by `check`. Set each client digest with `sha256sum`. The binding
contains paths and hashes. Keep credential values in the intended
authenticated clients and never put them in this file.

## Admit and dispatch WOR-231

```bash
python3 -B "$release/dispatch.py" check
python3 -B "$release/dispatch.py" admit
python3 -B "$release/dispatch.py" tick
```

`admit` checks dependencies and moves the selected Backlog card to Ready once.
`tick` plans the selected card, claims it, confirms the assignment event and
launches one native `--single-stage` wave. Invoke later ticks for the next
eligible stage. QA publication and the board transfer use the native scripts.
The dispatcher waits in Review until a native handoff check finds the required
review for the exact PR, base, head, and handoff. The Reviewer uses the
unchanged merge gate. A pending human approval holds the card. An operator
may merge the current reviewed head through the native approval process.

## Recover or disable dispatch

Keep the state directory during recovery. Inspect the selected issue, native
PID and lock markers, the native GitHub halt file under `$state/native/worker`,
and the journals under `$state/issue-11`. Reconcile the current GitHub
assignment, column, PR head, and native transfer record before a retry. A tick
can confirm a completed write from current evidence. It preserves an unknown
launch or inconclusive mutation for operator reconciliation. A pinned source
change also requires operator reconciliation before another dispatch.

To disable admission and future ticks, move `$cfg/activation.json` to an
operator-held path and stop invoking the dispatcher. Let any current wave
finish or follow the native halt protocol. Leave the GitHub issue, board,
branch, and journals available for reconciliation. If the card is still
unassigned in Ready and no launch occurred, return it to Backlog using the
dedicated profile's `super-board-card.sh move-once` operation.

## Run the tests

```bash
export SRIF_SUPER_BOARD_NATIVE="$native"
PYTHONPATH=src:. python3 -m unittest discover -s tests -v
```

The pinned-native tests use the installed toolkit with synthetic GitHub
responses. The live `check` covers read-only project and repository identity.
A staged rollout still needs authenticated runtime qualification on minis.
