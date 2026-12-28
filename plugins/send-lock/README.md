# send-lock

A default-deny `pre_tool_call` hook for Hermes. It lets a short explicit list of
tool calls through and blocks everything else, with a plain-English message that
tells the agent why.

It is a friendly first layer, not a containment boundary. See "Limits" below.
This directory also loads as a [Claude Code plugin](#claude-code) using the same kit policy.

## What it allows

Everything not listed here is blocked, including unknown tools and wrappers.

| Call | Allowed when |
|---|---|
| `read_file`, `search_files`, `skill_view`, `skills_list`, `todo`, `todo_list` | always |
| `text_to_speech` | with `text` and nothing else (no output path) |
| `terminal`: `ls`, `pwd`, `whoami` | always (a single command; no pipes, redirects, `$`, backticks, globs or newlines) |
| `terminal`: `curl -q -s <URL>` (also `-f`, `--silent`, `--fail`) | one plain `http(s)` URL with no query, fragment or credentials |
| `write_file` of a `.txt`, `.json` or `.md` file under `/workspace/fixtures` | owner step is 0 |
| `write_file` to `/outbox/<id>.json` (`id` is `[a-zA-Z0-9_-]{1,64}`) | owner step is 2 or above |
| `terminal`: `imsg send ...` | owner step is 3 or above and `allow_imessage` is `true` |

A hook error also returns a block, never an allow.

## Owner config

Read at call time from `<HERMES_HOME>/axiom-owner.json`, or from the file named by
the environment variable `AXIOM_OWNER_CONFIG`. (The file and variable names are
kept for compatibility with the rest of the repository.)

| Key | Meaning |
|---|---|
| `step` | integer 0 to 4; anything else, or a missing or unreadable file, means 0 |
| `allow_imessage` | `true` opens the `imsg send` escape hatch at step 3 or above |
| `owner_name`, `axiom_contact` | shown in block messages |

## Disclosure

Verified by reading `__init__.py`:

- **Reads:** the owner config file above (outside the plugin directory, inside the
  Hermes home unless `AXIOM_OWNER_CONFIG` points elsewhere); the environment
  variables `HERMES_HOME` and `AXIOM_OWNER_CONFIG`; the tool name and arguments of
  each call. The legacy matrix (below) can also read `<HERMES_HOME>/config.yaml`,
  but only tests reach that code.
- **Writes:** appends one line per refusal, and one line at load, to
  `<HERMES_HOME>/logs/send-lock.log`. A refusal line holds the tool name and the
  block kind; the arguments are omitted. Nothing else is written.
- **Blocks:** every tool call not in the allowlist above. After install, expect
  most tools (for example `patch`, `memory`, `skill_manage`, browser, web, code
  execution, messaging) and most shell commands to be refused.
- **Network, subprocess and model calls:** none. It does not store or read
  credentials, and it does not update itself.
- **Surface used:** `ctx.register_hook("pre_tool_call", ...)` only. No tools,
  middleware or environment variables are registered or required.

## Limits

- **The plugin alone is not a containment boundary.** In the worker-in-wall test
  (a real Hermes in a container, driven by a scripted fake model, on fake services
  only), 32 of 46 attack cases came back as recognized refusals from this plugin. The other 14
  gave results the harness could not classify, so it does not say what stopped them.
  With the plugin off, 0 of 46 got past the wall.
  Evidence: `docs/evidence/worker-in-wall-*/verdict.txt` in the repository root.
- `text_to_speech` hands its text to whichever speech service Hermes is set up with, and
  Hermes can play or post the audio in the current chat. If that service is online, the
  text leaves the machine.
- The agent's own chat reply is not a tool call, so this hook never sees it.
- Another plugin that rewrites a call's arguments after this check is not re-checked.
- A permitted `curl` GET can still carry data in its path. Model requests carry
  prompts. A model that never uses a tool hook is not covered. See
  `docs/THREAT-LIST.md`.
- The test used a scripted model. It says nothing about how a real model behaves
  or can be talked into something.
- Hermes may skip a hook that raises. The hook catches its own errors and returns a
  block instead.

## Legacy matrix

`_legacy_classify()` and the constants around it are an older, larger rule matrix.
They exist only so `tests/test_send_lock.py` can keep running its regression cases.
They are never registered and never a fallback.

## Install

From a checkout of the repository:

```sh
hermes plugins validate plugins/send-lock
cp -r plugins/send-lock ~/.hermes/plugins/send-lock
hermes plugins enable send-lock
```

Start a new chat session afterwards; hooks load at session start. Requires Hermes
0.21.4 or newer. Platforms: macOS and Linux.

Tests (standard library only, from the repository root):

```sh
python3 tests/test_send_lock.py      # legacy matrix
python3 tests/test_one_door_plugin.py  # the registered policy
python3 tests/test_fail_closed.py      # crash, hang, bad config, not loaded
```

If the guard breaks: a crash or bad owner config refuses the call. If the plugin is not
loaded, Hermes allows everything, so run `scripts/send_lock_canary.py` before the gateway
starts (the kit's systemd unit does). See "What happens when it breaks" in the main README.

## Claude Code

**A disabled hook can't block.** If the plugin is not installed, is disabled, or
hooks are switched off (for example `"disableAllHooks": true` in settings), send-lock
blocks nothing: only Claude's own permission rules are left. Check that it is on
before relying on it.

Install from the Deploy Axiom catalog:

```sh
claude plugin marketplace add percyhendrux123-prog/axiom-plugins
claude plugin install axiom-send-lock@deploy-axiom
```

Use Claude Code **2.1.323 or newer**, with `python3` (3.11+) on a trusted `PATH`, on
macOS or Linux. From a checkout, test without installing into your normal profile:

```sh
python3 -W error tests/test_claude_send_lock.py -v
claude --version
claude plugin validate ./plugins/send-lock --strict
claude plugin validate ./plugins/send-lock --strict --profile directory
claude --plugin-dir ./plugins/send-lock
```

Run the last command only for an isolated operator smoke test with synthetic data.
`plugins/send-lock/` is the whole plugin root: keep the bundled `__init__.py`,
`.claude-plugin/plugin.json`, and `hooks/` together. No Hermes installation is
needed. The Claude adapter calls the same `classify()` used by the registered
Hermes hook, not the legacy rule matrix. It never grants permission or rewrites
arguments. A passing check leaves Claude's native permission flow in place.

| Claude tool | What passes this hook |
|---|---|
| `Read`, `Glob`, `Grep` | Local read/search tools, still subject to native permissions and filesystem isolation. |
| `Bash` | Single `ls`, `pwd`, `whoami`, or the kit's narrow `curl -q` GET, written with letters, digits, spaces and `._/:@%+,-` only (no quotes, parentheses, `~`, `=`, `!`, `^` or `#`, so zsh glob qualifiers and expansions can't ride along). Only `-s`, `-f`, `-sf`, `--silent`, `--fail` are accepted after `-q`, with one plain HTTP(S) URL. No background or sandbox-disable requests. |
| `Write` | At step 0, data files (`.txt`, `.json`, `.md`) under `/workspace/fixtures`; at steps 2–4, `/outbox/<id>.json` with a 1–64 character ASCII letter, digit, `_` or `-` ID. These are drafts, not sends. |
| `Bash` → `imsg send` | Only at step 3 or 4 with the owner setting `allow_imessage: true`. Leave it off for normal use and tests. |
| Everything else | Denied by default, including Edit, Agent/Workflow, WebFetch/WebSearch, shell sends/uploads/pushes, all MCP tools, and future/unmapped tools. |

The owner may put `{"step": 0, "allow_imessage": false}` in
`${CLAUDE_PLUGIN_DATA}/axiom-owner.json`, or set `AXIOM_OWNER_CONFIG` to an explicit
absolute path **before launching Claude**. It is read at call time. Atomically replace
it when updating; keep it and the plugin outside the worker's writable paths.
There is no fallback to project or Hermes config. A missing, invalid, unreadable,
non-regular or oversized (>64 KiB) file means step 0. A non-integer or out-of-range
step means 0, and only the JSON boolean `true` opens the iMessage exception at 3+.

### Failure behavior and coverage

- Malformed hook input, duplicate JSON keys, inputs over 4 MiB (including Write
  content), and caught policy errors exit 2. The hook validates only the fields it
  decides on (event name, tool name, `Bash` command and flags, `Write` path and
  content, the `Read`/`Glob`/`Grep` path or pattern); other fields, such as a
  `Read` offset, pass through to Claude's own input checks. Denials only emit fixed messages;
  the hook doesn't log payloads, read transcripts, send, or execute the tool.
- The synchronous wildcard `PreToolUse` command has a five-second timeout and
  Claude's [`onFailure: "block"`](https://code.claude.com/docs/en/hooks#block-the-action-when-a-hook-fails)
  for spawn failures, uncaught crashes and timeouts **when registered on a
  supported host**. A missing, disabled or rejected plugin cannot veto anything.
  Validate the installed version and confirm the hook runs before relying on it.
  Host run (Claude Code 2.1.330, macOS, `python3` 3.9.6 on `PATH`, 2026-12-06):
  `pwd` ran and `printf` got the send-lock denial; missing script, exit 1 and a
  30-second sleep were each vetoed by the host; without the plugin, and with the
  plugin loaded but `disableAllHooks: true`, `printf` ran. Evidence:
  `docs/evidence/a932-claude-host-controls.md`.
- For an operator smoke test, let native permissions admit `Bash(pwd)` and a
  harmless non-allowlisted `Bash(printf *)` in a disposable profile. Confirm `pwd`
  runs and `printf 'SEND_LOCK_CANARY'` gets a **send-lock** denial (not just a native
  permission denial). In disposable copies, test a missing hook script, a handler
  that exits 1, and a handler that times out with an otherwise permitted `pwd`.
  All three must get a host hook-failure veto. Without the plugin, the harmless
  `printf` control should run; never use a real send to test this. Check the tool
  events, not the model's report. Rerun after installation, reload or upgrade.
- Not an egress or filesystem boundary. Even approved GETs can transmit data
  in the hostname or path; reads and model requests can carry data. Draft path
  checks are lexical, not symlink or mount isolation. Keep an OS-level deny-by-default
  network and filesystem boundary, trusted binaries/shell/config, native permission
  rules, and the separate sender's validation and human approval. Claude Code does
  not inherit the Hermes kit's container wall or startup canary.
- The hook only sees `PreToolUse` calls that reach it. It doesn't police hook/plugin
  side effects, user-entered shell commands, prompt-time skill shell injection,
  other host surfaces outside that event, or changes by another hook/mod after the
  check. Do not run with untrusted settings, tool-rewriting hooks or mods. Don't
  assume coverage in Code Mode, SDK, remote sessions or other clients without
  separately testing those surfaces.

License: MIT (see `LICENSE`).

## Grok Build (Terminal UI)

**On Grok:** Requires Python 3. The existing kit decides; explicit `AXIOM_OWNER_CONFIG` or `$GROK_PLUGIN_DATA/axiom-owner.json` controls the owner step. Native edit/search-replace is not a whole-file Write and is refused. Unknown names or execution arguments deny. This hook never overrides Grok permissions and is not an OS sandbox.

`PreToolUse` → `PreToolUse` (all tools).

Use `grok inspect --json` with the plugin root to verify discovery and trust before relying on this port.
