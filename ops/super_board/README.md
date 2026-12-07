# SRIF observability Super Board on minis

The profile targets `K0stIa/srif-observability/main`, private Project 5, and
issue 11. Issue 11 maps to Linear WOR-231 and starts in Backlog. Each tick
reconciles one unfinished attempt or considers one native Codex lane.
OpenHands review and human merge approval are required.

- [Project 5](https://github.com/users/K0stIa/projects/5)
- [Execution issue 11](https://github.com/K0stIa/srif-observability/issues/11)
- [Linear WOR-231](https://linear.app/pet-work/issue/WOR-231/viznachiti-spilnu-evidence-manifest-schema-v1)

## Install or check the inactive profile

Run from the reviewed onboarding worktree on minis. The native VIO checkout
is at `02e6264aa99abbbfb34422c984665b7c67a06737`. The installed toolkit files
include untracked files. `native-files.json` pins the bytes and mode of
59 native source files. The installer verifies all of them before it
generates the scoped lane adapter, relocates the stock `gh` with its
original bytes and mode, and adds the profile's runtime files. The pstack
skills came from `5573a13cdde25c3aed1801699c0b2c3b94157a38`.

```bash
native=/home/kos/workspace/catkin_ws_slam/worktrees/srif_vio_project_2/.claude
cfg=$HOME/.config/super-board/srif-observability
state=$HOME/.local/state/super-board/srif-observability
ctl=$HOME/workspace/srif-observability-pipeline
python3 -B ops/super_board/install.py --native "$native"
release=$(jq -r .runtime "$cfg/binding.json")
mkdir -m 700 -p "$ctl/.claude" "$state/native/worker"
ln -s "$release/bin" "$ctl/.claude/bin"
ln -s "$release/skills" "$ctl/.claude/skills"
ln -s "$state/native" "$ctl/.claude/super-board"
"$cfg/launch" check
```

For an inactive update, pass `--replace-inactive` and repoint the dedicated
`bin` and `skills` links to the new release. The installer locks against
dispatch and refuses to rebind while activation or an unfinished journal
is present. Completed journals keep their original release and source
digests and still apply to the same card, repository, project and actors.
Leave earlier releases available for inspection. The launcher
runs outside the release, disables Python bytecode, and verifies each
installed file and the complete file set before loading the dispatcher.

`check` uses the pinned GitHub CLI to read the bootstrap board actor,
repository, project, card, and controller base tree. It reports exit 75
with `activation binding absent` after those checks pass on an inactive
profile. `admit` and `tick` hold at the same guard before board writes.

## Qualify the role clients

The controller uses `K0stIa` (1167576). QA and OpenHands use
`c0de-b0tik` (358874608) through independently verified service contexts.
The Builder and Reviewer also use `K0stIa`. Generate the five client pairs
from the verified release.

```bash
/usr/bin/python3 -IB "$release/broker/client_setup.py" --output "$cfg/clients"
```

Keep the output hashes for the activation binding. Fill `$cfg/broker.json`
from `$release/broker/clients/broker.example.json` with the current release,
profile and live source pins. Keep the broker and socket directories under
`$state/broker` at mode 0700 and the config at 0600. The broker creates the
sockets at mode 0600. The staged unit calls the verified profile launcher.
Keep `writes_enabled: false` for read-only qualification.

The controller uses the board client for claims, QA transfers, and recovery.
Each native lane sees only its own role's `gh`, `git` and pathname socket.
The native prompt and broker config pin `issue-11-define-evidence-manifest-v1`.
The lane mounts its socket at the same absolute path as on the host. It
needs a fresh bind after a broker restart. Broker startup takes an exclusive
lock and reclaims stale sockets at the five role paths. A live listener or
an unexpected entry at those paths holds startup.

The broker persists a candidate push intent before sending Git's update. If
the result is uncertain, retry the same push from the same protected attempt.
If the advertised ref confirms the update, the broker recovers the matching
QA witness without sending another push. If the ref is unchanged, the broker
validates the pack and rechecks the live base, assignment, attempt, and ref.
It sends at most one push with a lease on the original ref value. The intent
stays on disk until the broker confirms the update. A conflicting ref or
changed authority holds the retry for reconciliation. Other uncertain
provider mutations require reconciliation before further writes.

The lane launcher uses bubblewrap to give Codex a fresh copy of the pinned
controller revision, a separate home, and a separate cache and halt file.
It binds the reviewed runtime and profile read-only. The candidate namespace
has its own PID and IPC namespaces. It contains no host home, host session
sockets, board client, controller Git metadata, or board lock and journal.
Provision the standalone Codex binaries listed in `activation.example.json`
under `$cfg/codex/bin` and a dedicated model-only auth file with mode 0600 at
`$cfg/codex/auth.json`. Treat anything visible to the lane as readable by
the candidate, including its client files and model auth file.

The candidate runs in its own network namespace. Minis needs unprivileged
user namespaces, `bwrap`, `slirp4netns`, `nft`, `ip`, `nsenter`, and access
to `/dev/net/tun`. The lane uses the configured upstream IPv4 resolvers from
`/run/systemd/resolve/resolv.conf`. Its outbound filter permits their DNS
ports and public IPv4 HTTPS. It denies the host's IPv4 addresses as observed
at launch, private and reserved ranges, and external IPv6. Slirp disables
the host loopback and DNS aliases. The candidate can use its own loopback.
The launcher holds before candidate execution if isolation setup fails.
The native lane owner opens a Linux pidfd for itself. The supervisor
checks the owner's identity and keeps the network helper and candidate
bound to its lifetime during setup and execution.
Verify the live network boundary and authenticated Codex egress on minis
before activation.

Verify the role clients at their actual service boundary. They must keep
GitHub credentials server-side and enforce the repository, card, and allowed
operations for each role. Test denial of credential readback, unrelated
GitHub operations, direct base writes, and attempts to bypass the native
human approval gate, including posting approval as a worker. Verify the
allowed native GH CLI and Git operations. The broker checks native
handoff, OpenHands and human approval evidence and runs the pinned
verification command in a separate sandbox without network or credentials
before the final exact-head merge request. QA requires repository write
authority and read access to private Project 5. Verify actual OpenHands
review publication authority and a live subscription to `openhands-review`
for this repository. The Canvas publisher has a separate credential context.
Qualification of the local OpenHands socket requires its own publication check.

The existing Canvas publisher context authenticated as `c0de-b0tik` with
OAuth scope `repo`. It reported `push=false` and GitHub rejected the Project 5
query with `INSUFFICIENT_SCOPES` for `read:project`. This context cannot
qualify the native QA role.

The existing native QA CLI also authenticates as `c0de-b0tik` and already
has `read:project`. Its target repository reported `push=false` and private
Project 5 returned `NOT_FOUND`. Native QA qualification requires access
to those resources.

After independent review and service qualification, bind the reviewed
profile, runtime, live source, and executable hashes using
`activation.example.json`. Its qualification fields record the operator's
verified service evidence. The dispatcher checks hashes, actor IDs, and
GitHub reach with read-only requests. Record the scope-denial results and
subscription evidence before setting the qualification fields.

## Admit, dispatch and recover

```bash
"$cfg/launch" check
"$cfg/launch" admit
"$cfg/launch" tick
```

`admit` moves the unassigned runnable Backlog card to Ready. A tick records
the exact claim event, rechecks native eligibility and source, and launches
one native stage. The QA publisher leaves its native receipt for the
controller to verify and transfer. A Reviewer bounce returns QA to a new
run only when the journal and live rebuild round and revision agree.

A pending approval leaves the card held. Native approval evidence can move
Blocked to Review or allow one new Reviewer run on the same candidate.
The Reviewer reruns the native merge gate with the current head, handoff,
and OpenHands review. The gate independently checks the human approval.

Inspect `$state/issue-11/run-*/attempt.json` and the native halt and transfer
records on a failure. The next tick reconciles an unfinished attempt before
fresh source authorization. A preflight attempt that never launched can
settle after a board change if its claim is absent or still exact. A verified
merge of the journaled PR and head
can close the issue, move the card to Done, and release its claim after `main` advances.
An unknown launch, stale assignment, or ambiguous write preserves the
journal and holds for operator reconciliation. After recovery, sync the
controller with remote `main` and verify a new source binding for a fresh
launch.

Once activation qualifies, the two dedicated systemd user unit templates
can run `tick` every five minutes. Install and enable them separately from
the runtime. For a maintenance window, stop scheduling new ticks and let
the current wave finish or follow the native halt procedure.

## Verify a source revision

```bash
SRIF_SUPER_BOARD_NATIVE="$native" PYTHONPATH=src:. python3 -B -m unittest discover -s tests -v
```

The tests exercise native helpers with synthetic service responses and
the minis filesystem namespace. The installed `check` reads live board
metadata. Live qualification also needs the actual scoped service contexts.
