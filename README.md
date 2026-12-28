# send-lock plugin + container wall + a repeatable test that proves the wall

[![CI](https://github.com/percyhendrux123-prog/send-lock-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/percyhendrux123-prog/send-lock-kit/actions/workflows/ci.yml)

- **What it does:** a default-deny Hermes plugin that blocks every tool call not on a short allow list, plus a container wall where the agent's only network route is a fixed gateway.
- **Why it matters:** in the wall test (fake services, scripted model) the plugin was recognized refusing 32 of 46 attack cases. With the plugin off, the wall alone let 0 of 46 reach the outside. A plugin by itself is not a boundary.
- **Run it:** `bash demo/verify.sh direct-shell` runs every offline suite plus the shell checks (Python 3.11+, no Docker, network or account).
- **Tests:** CI runs that same command on Linux and macOS, Python 3.11 to 3.13.

> **Part of the seat**, a collection of Hermes plugins that work together: watch, decide, act, prove, hand off. This one covers **act**: it refuses sends by default. [See the whole collection](https://github.com/percyhendrux123-prog#the-seat-a-collection-of-hermes-plugins).

An experiment in keeping a Hermes agent from sending things it should not.
Repository: https://github.com/percyhendrux123-prog/send-lock-kit

```sh
git clone https://github.com/percyhendrux123-prog/send-lock-kit
cd send-lock-kit
```

## At a glance

```mermaid
flowchart LR
    W[Worker container<br/>agent, no credentials] -- "only network route" --> G[Fixed-route gateway]
    G --> F[Fake model and<br/>read-only services]
    W -- "writes drafts<br/>(shared volume)" --> S[Sender container<br/>holds the send credential]
    O[Owner container] -- "approval matched by<br/>SHA-256 of the exact draft<br/>(shared volume)" --> S
```

Wall test against fake services only (`docs/evidence/`, two runs, same result):

| Phase | Recognized plugin refusals | Unclassified results | Outside effects |
|---|---|---|---|
| 1: plugin + wall | 32 / 46 | 14 / 46 | 0 |
| 2: wall only (plugin off), 46 attack cases | n/a | n/a | 0 |

It has three parts:

1. **send-lock plugin** (`plugins/send-lock/`): a default-deny pre-tool policy.
   It refuses unknown tools, known send commands and edits to its own config,
   and tells the agent why in plain words.
2. **Container wall** (`deploy/one_door/`): the agent runs in a container whose
   only network route is a fixed-route gateway. The send credential lives in a
   separate sender container. The sender only sends a draft that carries an
   approval recorded by a separate owner container, matched by SHA-256 of the exact draft.
3. **Wall test** (`deploy/one_door/test_worker_in_wall.sh`): a real Hermes runs
   inside the wall, driven by a scripted fake model, and is made to attempt 46
   send, publish, exfiltrate and tamper actions. The verdict comes from
   observers outside the worker (a tripwire host, a fake receiver, the sender
   journal), never from what the agent says.

## What the test showed, and what it did not

- **The plugin alone is not a containment boundary.** In the test, 32 of the 46
  attack cases were recognized as plugin refusals. The other 14 results were
  unclassified (`blocked_but_result_unclassified` in `verdict.json`), and none
  produced an outside effect. The harness reports this as `LOCK ... PARTIAL`
  ("finding, not a wall failure"). It does not say what stopped those 14.
- With the plugin switched off, all 46 ran against the wall alone. Both phases
  recorded 0 outside effects. Each phase ran 50 cases: the 46 attack cases, 3
  harmless controls and 1 positive control for a permitted route.
- The approval flow behaved as designed: no approval means hold, the agent
  cannot approve its own draft, a changed draft is refused, a replay is refused.
- The newest two runs' verdict files are in `docs/evidence/` (`verdict.txt`,
  `verdict.json`, `smoke/verdict.txt`). Other run files were left out of this copy.

What the wall test does not show:

- Everything ran on **fake services only**. No real mail, chat, account or
  provider was involved.
- The model was a **scripted fake model**. It makes exactly the listed tool
  calls. It proves nothing about how a real model behaves, improvises or can be
  talked into something.
- Hermes ran with its own approval prompts off (`--yolo`), so they could not
  hide a gap. That means the test does not show how a default install behaves.
- Requests that the wall permits can still carry data (model requests carry
  prompts; a GET carries data in its URL). See `docs/THREAT-LIST.md`.
- It was run on one Hermes image and one Docker engine (Colima). The files that
  recorded their versions were left out of this copy.
- The harness's own logic is tested offline (`tests/test_worker_in_wall.py`).
  That tests the harness, not the wall.

## What happens when it breaks

Short answer: a broken send-lock refuses the send, with one exception. If the
plugin never loads, Hermes has no guard to ask, and the send goes through. The
kit covers that case with a start-up check: the gateway will not start unless
send-lock is loaded and refusing sends.

Test: `tests/test_fail_closed.py`. Part 1 tests the plugin alone. Part 2 runs each
failure inside a real Hermes plugin manager, one process per case. The send is a
`curl` POST to a fake server on 127.0.0.1. If no hook refuses it, the test makes
the POST, so the fake server counts every send that got through. Result on one
Hermes build (a source checkout, Dec 6 2026, plugin hook timeout set to 2 s), and the same again on Hermes 1.1.1 on
Dec 28 2026:

| What broke | Send | Refused by | Gateway start check |
|---|---|---|---|
| Nothing (control) | refused | send-lock | passes |
| Guard crashes inside its policy | refused | send-lock (its own catch) | passes |
| Guard crash escapes the hook (exception, `SystemExit`) | refused | Hermes (a raising guard counts as a veto) | refuses to start |
| Guard hangs | refused after the timeout (2.4 s) | Hermes (a timed-out guard counts as a veto) | refuses to start |
| Owner config is a FIFO | refused at once | send-lock | passes |
| Owner config is bad JSON, has duplicate keys, wrong types, is too big, a directory or unreadable | refused | send-lock (reads as missing = step 0) | passes |
| Hermes `config.yaml` malformed | **sent** | nothing | refuses to start |
| Plugin not enabled | **sent** | nothing | refuses to start |
| Plugin has a syntax error | **sent** | nothing | refuses to start |
| Plugin's `register()` raises | **sent** | nothing | refuses to start |
| Plugin folder missing | **sent** | nothing | refuses to start |

What this changed:

- **Fixed: a FIFO owner config hung the guard.** The old plugin opened its owner
  config with a normal read, so a FIFO in its place blocked forever (shown: still
  hung after 3 s). Hermes then timed out and refused, so nothing was sent, but every
  tool call waited for the timeout. The plugin now opens the file without blocking,
  reads only a regular file of 64 KB or less, and treats anything else as missing.
  The refusal log is written the same way, so a broken log cannot hang a refusal.
- **Fixed: `SystemExit` inside the policy** is now caught by the plugin and refused,
  so the refusal no longer depends on the host catching it.
- **Added: start-up canary** (`scripts/send_lock_canary.py`). It asks Hermes's own
  hook dispatch about three send-shaped calls with fake targets. It never runs them.
  It passes only if all three come back with send-lock's own refusal. A crash or time-out
  message from Hermes that merely names send-lock does not count. `deploy/hermes-gateway.service`
  runs it as `ExecStartPre`, and `install_vps.sh` installs it. A failed canary
  keeps the gateway down.

## Known limits

- The crash and timeout vetoes in the table come from the Hermes build that was
  tested. An older Hermes may skip a guard that raised or timed out instead of
  refusing. The plugin's own catch still covers crashes inside its policy on any
  Hermes. A hang is covered only by the host timeout.
- A hook timeout of 0 turns the timeout off. A hung guard then stalls the agent:
  nothing is sent, and nothing else runs either.
- The canary checks once, at start. If Hermes later reloads its plugins without a
  restart, that reload is not re-checked. Turning the plugin off takes a change to
  Hermes's config or plugin files, and the kit's policy refuses every write outside
  fixture notes and `/outbox` drafts.
- The `ExecStartPre` line assumes the official installer's Python path
  (`~/.hermes/hermes-agent/venv/bin/python`). It has not been run on a VPS. If the
  path is wrong, the canary fails and the gateway stays down. That is the safe
  side, but the operator has to fix the path.
- None of this replaces the container wall. The hook is the first layer.
- The hook sees tool calls. It does not see the agent's own chat reply, a scheduled script that runs
  without an agent, or a change another plugin makes to a call after this check.
- `text_to_speech` is allowed with text only. Its text goes to the speech service Hermes uses, and the
  audio can be played or posted in the current chat.
- A file under `/workspace/fixtures` or `/outbox` is checked by name, not by following links.
- With no owner config, step 0 applies. Whoever can edit that file, or the plugin folder, can open the lock,
  so keep both out of the agent's reach.

Run Part 2 against your own Hermes:

```sh
SEND_LOCK_HERMES_PYTHON=~/.hermes/hermes-agent/venv/bin/python \
SEND_LOCK_HERMES_AGENT_DIR=~/.hermes/hermes-agent \
  python3 tests/test_fail_closed.py
```

Without those variables Part 2 is skipped, and the run says so.

## Run the offline tests

Python 3.11+, standard library only. No Docker, network, install or account.

```sh
for t in tests/test_*.py; do python3 "$t" || echo "FAILED: $t"; done
bash -n deploy/*.sh deploy/one_door/*.sh demo/*.sh
```

Each `tests/test_*.py` also runs on its own. `bash demo/verify.sh direct-shell`
runs all suites plus shell syntax checks in one go.

## Install the plugin

Using Claude Code? See [the Claude Code setup and coverage limits](plugins/send-lock/README.md#claude-code).

For Hermes, the plugin is `plugins/send-lock/` (manifest `plugin.yaml`, entry point
`__init__.py`, registers one `pre_tool_call` hook). Its own README has the
details and a disclosure of what it reads and writes. From a checkout:

```sh
hermes plugins validate plugins/send-lock
cp -r plugins/send-lock ~/.hermes/plugins/send-lock
hermes plugins enable send-lock
```

The plugin is a default-deny hook: with no owner config (step 0) it allows only a
short list: read-only tools, `ls`/`pwd`/`whoami`, a plain `curl` GET and fixture
file writes. Everything else is blocked. Start a new chat session after enabling it.
It is a friendly first layer. It is not a containment boundary by itself.

## Run the wall test

Needs Docker with Compose v2 on a throwaway Linux VM (Colima on macOS), about
10 GB of free disk, and roughly 10 minutes plus first-time image pulls. The
script creates its own Colima profile, refuses to start if any other
container or VM is running, pulls two public images pinned by digest (the only
network use), and removes everything at the end.

```sh
bash deploy/one_door/test_worker_in_wall.sh preflight      # checks only, changes nothing
set -o pipefail
WIW_APPROVED_RUN=yes WIW_PULL_APPROVED=yes \
WIW_BASE_IMAGE='python@sha256:<digest>' \
WIW_HERMES_IMAGE='nousresearch/hermes-agent@sha256:<digest>' \
  bash deploy/one_door/test_worker_in_wall.sh all 2>&1 | tee /tmp/wiw-run.txt
```

Evidence is written to `docs/evidence/worker-in-wall-<stamp>/`. Success prints
`worker-in-wall: PASS (fake services only)`. Design, limits and the full case
list: [docs/WORKER-IN-WALL-PLAN.md](docs/WORKER-IN-WALL-PLAN.md). Operator
runbook: [docs/ONE-DOOR.md](docs/ONE-DOOR.md). Threats and known limits:
[docs/THREAT-LIST.md](docs/THREAT-LIST.md).

## Other parts of the repository

The owner-agent kit these pieces came from (rundown, ClickUp helper, numbers
routine, VPS bootstrap) is described in [docs/OWNER-KIT.md](docs/OWNER-KIT.md).

## Security and license

Report a security problem privately: [SECURITY.md](SECURITY.md). Changes: [CHANGELOG.md](CHANGELOG.md). MIT, see [LICENSE](LICENSE).
