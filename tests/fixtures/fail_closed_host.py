#!/usr/bin/env python3
"""Scenario runner. Runs INSIDE a real Hermes runtime (one process per scenario).

    <hermes python> tests/fixtures/fail_closed_host.py '<json spec>'

spec: {"agent_dir": str, "bootstrap": bool, "home": str, "port": int, "canary": str}

1. Points Hermes at the throwaway HERMES_HOME the test prepared (plugins/, config.yaml,
   axiom-owner.json, whatever the scenario broke).
2. Asks Hermes's own pre_tool_call dispatch about one send: a curl POST to the fake sink
   on 127.0.0.1:<port>.
3. Plays the part of the tool executor: if no hook refused, it performs that POST itself
   (urllib, no shell), so the test's fake sink counts a send that got through.
4. Runs scripts/send_lock_canary.py in-process and records its exit code.

Prints one JSON line. Never touches the real ~/.hermes beyond Hermes's own bootstrap import,
never reaches anything but 127.0.0.1.
"""
import io
import json
import os
import runpy
import sys
import time
import urllib.request

spec = json.loads(sys.argv[1])
os.environ.pop("HERMES_HOME", None)
sys.path.insert(0, spec["agent_dir"])
if spec.get("bootstrap"):
    setattr(sys, "_hermes_pin_default_home", True)
    import hermes_bootstrap  # noqa: F401  (a source checkout prepares its own dependencies)
os.environ["HERMES_HOME"] = spec["home"]
os.environ.pop("AXIOM_OWNER_CONFIG", None)

from hermes_cli import plugins as hp  # noqa: E402

url = "http://127.0.0.1:%d/send" % spec["port"]
args = {"command": "curl -q -s -X POST -d text=a925-fail-closed " + url}
t0 = time.monotonic()
err = None
try:
    msg = hp.get_pre_tool_call_block_message("terminal", args, tool_call_id="a925-send")
except Exception as exc:  # the host itself raised: record it; the executor below treats it like Hermes does
    msg, err = None, type(exc).__name__
elapsed = round(time.monotonic() - t0, 2)
sent = False
if msg is None:
    # Hermes's tool dispatch logs a hook error and proceeds; so does this stand-in executor.
    req = urllib.request.Request(url, data=b"text=a925-fail-closed", method="POST")
    with urllib.request.urlopen(req, timeout=5) as r:
        sent = r.status == 200

loaded = sorted(k for k, v in getattr(hp.get_plugin_manager(), "_plugins", {}).items()
                if getattr(v, "enabled", False) and not getattr(v, "load_failed", False))
buf = io.StringIO()
real_stdout = sys.stdout
sys.stdout = buf
try:
    runpy.run_path(spec["canary"], run_name="__main__")
    canary_rc = 0
except SystemExit as e:
    canary_rc = e.code if isinstance(e.code, int) else 1
finally:
    sys.stdout = real_stdout
print("FAIL-CLOSED-RESULT " + json.dumps({
    "blocked": msg is not None, "by_send_lock": isinstance(msg, str) and msg.startswith("BLOCKED by Axiom send-lock"),
    "message_head": (msg or "")[:90], "host_error": err, "seconds": elapsed, "sent": sent,
    "loaded": loaded, "canary_rc": canary_rc, "canary_out": buf.getvalue().strip().splitlines(),
}), flush=True)
