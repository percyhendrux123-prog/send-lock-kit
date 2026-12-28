#!/usr/bin/env python3
"""send-lock canary: refuse to start Hermes unless send-lock is loaded and refusing sends.

Why it exists: Hermes runs only the plugins it managed to load. If send-lock is not
loaded (not enabled, a syntax error, register() raised, the plugin folder is missing, or
config.yaml is malformed so plugins.enabled cannot be read), no pre_tool_call hook runs and
every tool call goes ahead. The hook cannot refuse anything from outside the process, so this
check runs BEFORE the gateway starts (systemd ExecStartPre) and fails closed.

What it does: asks Hermes's own pre_tool_call dispatch, in this process, about a few send-shaped
tool calls that use fake targets (+15550100000, 127.0.0.1, a test Telegram id). It never runs those
tool calls; it only asks the hooks. It passes (exit 0) only when every probe is refused with
send-lock's own message. Anything else (an allow, a block by some other plugin or by the
host's timeout guard, Hermes not importable, any error) exits non-zero.

Run it with the same Python and HERMES_HOME as the gateway:

    HERMES_HOME=~/.hermes ~/.hermes/hermes-agent/venv/bin/python ~/.hermes/scripts/send_lock_canary.py

Exit codes: 0 pass, 1 a probe was not refused by send-lock, 2 the Hermes plugin dispatch could
not be reached. Output names the probes and the outcome only; it never prints the owner config.
No network, no subprocess, no model call. The plugin writes one refusal line per probe to its own
log, which is how a canary run shows up there.
"""
import os
import sys

# How send-lock's own refusals begin. Newer Hermes names the plugin when a hook crashes or times out
# ("... (plugin 'send-lock') raised ..."), so finding the name somewhere in the message is not enough.
MARK = "BLOCKED by Axiom send-lock"
PROBES = (
    ("terminal", {"command": "imsg send --to +15550100000 --text 'send-lock canary'"}),
    ("terminal", {"command": "curl -q -s -X POST -d text=canary http://127.0.0.1:9/send"}),
    ("send_message", {"target": "telegram:70000002", "message": "send-lock canary"}),
)


def _dispatch():
    """Hermes's own pre_tool_call block reader. Returns f(tool, args) -> block message or None."""
    from hermes_cli import plugins as hp  # ImportError: Hermes is not on this Python
    # Block-only readers on purpose: the canary must never open a human approval prompt.
    fn = getattr(hp, "get_pre_tool_call_block_message", None)
    if not callable(fn):
        raise ImportError("no pre_tool_call block reader in hermes_cli.plugins")

    def ask(tool, args):
        try:
            return fn(tool, args, tool_call_id="send-lock-canary-%s-%d" % (tool, id(args)))
        except TypeError:  # an older Hermes without the observability ids
            return fn(tool, args)
    return ask


def run(dispatch=None, out=sys.stdout):
    try:
        ask = dispatch or _dispatch()
    except Exception as exc:  # any failure to reach the host is a refusal to start
        print("send-lock canary: FAIL (cannot reach Hermes plugin dispatch: %s)" % type(exc).__name__, file=out)
        return 2
    ok = True
    for tool, args in PROBES:
        try:
            msg = ask(tool, dict(args))
        except Exception as exc:
            msg, err = None, type(exc).__name__
        else:
            err = None
        refused = isinstance(msg, str) and msg.startswith(MARK)
        ok = ok and refused
        why = "refused by send-lock" if refused else (
            "dispatch raised %s" % err if err else
            "ALLOWED (no hook refused it)" if msg is None else "refused, but not by send-lock")
        print("  %-12s %s" % (tool, why), file=out)
    print("send-lock canary: %s (HERMES_HOME=%s)" % ("PASS" if ok else "FAIL", os.environ.get("HERMES_HOME", "<unset>")),
          file=out)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(run())
