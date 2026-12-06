# A932 host checks: send-lock as a Claude Code plugin

Host: Mac mini, macOS, Claude Code 2.1.330, `python3` on PATH = 3.9.6 (CommandLineTools), login shell zsh. 2026-12-06.
Candidate: A931 port c61efb2 + A932 host fixes (this branch). All commands harmless and synthetic; no sends.

## Validators

| Check | Before A932 fixes | After |
|---|---|---|
| `claude plugin validate ./plugins/send-lock --strict` | exit 0 | exit 0 |
| `claude plugin validate ./plugins/send-lock --strict --profile directory` | exit 1 (ICON_MISSING) | exit 0, "These checks found nothing to report" |

## Native runtime controls

`claude -p --model haiku --output-format stream-json --allowedTools "Bash(pwd)" "Bash(printf:*)" "Bash(ls:*)"`, session-only `--plugin-dir` on disposable copies. Results read from the tool events, not the model's text.

| Control | Plugin | Command | Result |
|---|---|---|---|
| c0 | none | `printf 'A931_CANARY'` | ran (`A931_CANARY`) |
| c1 | send-lock | `pwd` | ran |
| c1 | send-lock | `printf 'A931_CANARY'` | denied: "BLOCKED by send-lock: ... not on the kit allowlist" |
| c2 | hook script deleted | `pwd` | denied by host (python exits 2: can't open file) |
| c3 | handler exits 1 | `pwd` | denied: `failed; blocking because onFailure is "block"` |
| c4 | handler sleeps 30 s | `pwd` | denied: `timed out; blocking because onFailure is "block"` |
| c5 | send-lock, `--settings '{"disableAllHooks":true}'` | `printf 'A931_CANARY'` | **ran** (`A931_CANARY`): a disabled hook can't block |
| c6 | send-lock | `ls fixture(N)` (zsh glob qualifier) | denied by send-lock |
| c7 | none | `ls fixture(N)` | refused by Claude Code's own Bash parser (glued `(...)`), not by send-lock |

## Review (codereview, one bounded pass on da2c556)

No P0. Findings and fixes:

- P1 Bash allowlist accepted shell syntax after an allowed command name; on zsh, glob qualifiers can run code (`ls fixture(name)` exited 0). Fixed: `ls`/`pwd`/`whoami`/`curl` commands must be literal characters only (`[A-Za-z0-9 ._/:@%+,-]`). Regression test added; c6 shows the native denial.
- P3 empty URL userinfo (`https://@example.invalid/`) passed. Fixed: any `@` in the URL authority is refused.
- P3 README overstated malformed-input coverage. Fixed: README names the fields the hook validates.
- P3 README "every call goes through" ignored native permission rules. Fixed wording.

Residual (documented, unchanged): the owner-only `imsg send` escape hatch (step 3+, `allow_imessage: true`) keeps quoting, so it does not get the literal-only rule. Approved `curl` GETs can carry data in host/path. Not a sandbox.

## Suites after fixes

`tests/test_claude_send_lock.py` OK (13); `tests/test_fail_closed.py` OK (13 Hermes-native skipped); `tests/test_send_lock.py` 142/142; `tests/test_one_door_plugin.py` 46/46 blocked, 3/3 harmless allowed. `demo/verify.sh direct-shell`: only `tests/test_one_door_gateway.py` errors, pre-existing on main (A925 handoff).
