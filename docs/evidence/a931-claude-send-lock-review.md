# A931 send-lock / Claude Code — adversarial review brief

Scope: first port only, branch `a931-claude-send-lock`, base `7f9159b`. Review the exact exported candidate, not a marketplace install. Find concrete defects against the following acceptance checks; include file/line and a synthetic reproduction. Do not send, publish, install into live settings, or use client data or credentials in fixtures.

## Acceptance

- The copied plugin directory loads on its own, without Hermes or files outside the bundle. `PreToolUse` uses a synchronous exec-form wildcard hook with a bounded timeout and `onFailure: "block"`.
- The registered Hermes classifier owns decisions on both hosts. Verify native `Read`/`Glob`/`Grep`, constrained `Bash`, step-gated `Write`, and owner opt-in `imsg send`. Verify unsafe/unknown calls, MCP, agent/workflow and write aliases deny. Exit 0 yields no permission override.
- Malformed input, malformed owner policy and policy exceptions never open a privileged door. `AXIOM_OWNER_CONFIG` is only an absolute explicit override; otherwise use Claude's plugin data. One owner snapshot per decision. Nothing leaks payloads in denial messages.
- Validate and exercise the native host's block on deny, exit 1, missing handler and timeout, with a harmless tool that demonstrably runs in the no-plugin control. No check is an all-surface containment claim or a not-loaded veto. Review documented limits on rewrites, skill shell interpolation, GETs and filesystem isolation.

## Changed files

- `plugins/send-lock/.claude-plugin/plugin.json`, `plugins/send-lock/hooks/hooks.json`, `plugins/send-lock/hooks/pre_tool_use.py`: manifest and adapter.
- `plugins/send-lock/__init__.py`: same engine, explicit owner config path, strict JSON plus a single config snapshot for step-gated rules.
- `README.md`, `plugins/send-lock/README.md`, `plugins/send-lock/LICENSE`: operator commands, policy and limits, bundled license.
- `tests/test_claude_send_lock.py`: separate-process tests from a copied plugin in a temporary path with spaces. The subprocess checks decisions only; no test executes the proposed Bash, Write, or MCP calls.

## Run from repo root

```sh
python3 -W error tests/test_claude_send_lock.py -v
bash demo/verify.sh direct-shell
claude --version
claude plugin validate ./plugins/send-lock --strict
claude plugin validate ./plugins/send-lock --strict --profile directory
```

Use the README's isolated positive, negative and failure controls for host runtime evidence. If a validator mode is unavailable, record the exact CLI version/error rather than treating the other mode as equivalent.

Space evidence (Python 3.12.3): 12 Claude/shared-policy tests passed; the new single-snapshot case fails on base `7f9159b` and passes on the candidate. The offline kit verifier passed (27 Python suite invocations and seven Bash syntax checks; 13 native Hermes tests skipped; shellcheck unavailable). Both `claude` and `hermes` returned `command not found` in the Space. Native validation, smoke and adversarial review are not yet verified. AXIOM owns those checks and runs `hermes -p codereview chat --query-file <brief> -Q` on the host. Do not open the second port until AXIOM confirms the first port's native checks and review.