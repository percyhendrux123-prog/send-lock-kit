#!/usr/bin/env python3
"""Does send-lock fail closed? Guard crash, guard hang, bad config, guard not loaded.

    python3 tests/test_fail_closed.py

Part 1 (always runs, standard library only): the plugin on its own. Its hook is made to crash
(RuntimeError, SystemExit, RecursionError, a crash while formatting or logging the refusal) and
fed broken owner configs (bad JSON, duplicate keys, wrong types, too big, a FIFO, a directory,
unreadable). Every case must refuse an `imsg send` that a valid step-4 config would allow.
It also tests the start-up canary (scripts/send_lock_canary.py) against fake dispatchers.

Part 2 (runs only when a Hermes runtime is named, else skipped and said so): the same failures
inside a real Hermes plugin manager, one process per scenario, against a fake sink on 127.0.0.1.
A send that no hook refuses is actually POSTed to the sink, so "refused" means the sink saw
nothing. Point it at a runtime with:

    SEND_LOCK_HERMES_PYTHON=<python with hermes_cli importable> SEND_LOCK_HERMES_AGENT_DIR=<checkout> \
    [SEND_LOCK_HERMES_BOOTSTRAP=1] python3 tests/test_fail_closed.py

Local only, fake services, no network beyond 127.0.0.1, no account, no key.
"""
import http.server
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "plugins/send-lock"
CANARY = ROOT / "scripts/send_lock_canary.py"
RUNNER = ROOT / "tests/fixtures/fail_closed_host.py"
SEND = ("terminal", {"command": "imsg send --to +15550100000 --text hi"})
ALLOWING_CFG = {"owner_name": "Test Owner", "step": 4, "allow_imessage": True}


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


lock = _load("a925_lock", PLUGIN / "__init__.py")
canary = _load("send_lock_canary", CANARY)


class _Env(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old = dict(os.environ)
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(self.old)))
        os.environ["HERMES_HOME"] = self.tmp.name
        os.environ.pop("AXIOM_OWNER_CONFIG", None)
        self.cfg = Path(self.tmp.name) / "axiom-owner.json"

    def refused(self, msg=None):
        r = lock.pre_tool_call(*SEND)
        self.assertIsInstance(r, dict, msg)
        self.assertEqual(r.get("action"), "block", msg)
        self.assertIn("send-lock", r.get("message", ""), msg)
        return r


class PositiveControl(_Env):
    def test_valid_step4_config_allows_the_send(self):
        """Without this the refusals below would prove nothing: a good config does open the door."""
        self.cfg.write_text(json.dumps(ALLOWING_CFG))
        self.assertIsNone(lock.pre_tool_call(*SEND))


class GuardCrash(_Env):
    def setUp(self):
        super().setUp()
        self.cfg.write_text(json.dumps(ALLOWING_CFG))  # would allow; a crash must still refuse

    def _crash(self, target, exc):
        with mock.patch.object(lock, target, side_effect=exc):
            r = self.refused("%s raising %s" % (target, exc.__name__))
        self.assertEqual(r["message"], lock.CRASH_BLOCK_MESSAGE)

    def test_classify_runtime_error(self):
        self._crash("classify", RuntimeError)

    def test_classify_system_exit(self):
        self._crash("classify", SystemExit)

    def test_classify_recursion_error(self):
        self._crash("classify", RecursionError)

    def test_classify_memory_error(self):
        self._crash("classify", MemoryError)

    def test_owner_config_reader_crash(self):
        self._crash("_owner_cfg", RuntimeError)

    def test_crash_while_formatting_a_refusal(self):
        self.cfg.write_text(json.dumps({"step": 0}))
        with mock.patch.object(lock, "_fmt", side_effect=KeyError("x")):
            self.assertEqual(self.refused()["message"], lock.CRASH_BLOCK_MESSAGE)

    def test_crash_while_logging_a_refusal(self):
        self.cfg.write_text(json.dumps({"step": 0}))
        with mock.patch.object(lock, "_log", side_effect=RuntimeError):
            self.refused()

    def test_none_and_junk_inputs(self):
        for tool, args in ((None, None), ("terminal", None), ("terminal", "imsg send"), (7, {}),
                           ("terminal", {"command": None}), ("terminal", {"command": ["imsg", "send"]})):
            r = lock.pre_tool_call(tool, args)
            self.assertEqual((r or {}).get("action"), "block", (tool, args))


class BadOwnerConfig(_Env):
    """Each broken config must read as 'missing' = step 0 = the send is refused."""

    def check(self, label):
        self.refused(label)

    def test_bad_json(self):
        self.cfg.write_text('{"step": 4, "allow_imessage": true')
        self.check("truncated json")

    def test_duplicate_keys(self):
        self.cfg.write_text('{"step": 0, "step": 4, "allow_imessage": true}')
        self.check("duplicate key")

    def test_wrong_types(self):
        for bad in ({"step": "4", "allow_imessage": True}, {"step": 4, "allow_imessage": "true"},
                    {"step": 4.0, "allow_imessage": True}, {"step": True, "allow_imessage": True},
                    {"step": 5, "allow_imessage": True}, {"step": -1, "allow_imessage": True}):
            self.cfg.write_text(json.dumps(bad))
            self.check(repr(bad))

    def test_not_an_object(self):
        for raw in ("[]", "null", "4", '"step 4"', ""):
            self.cfg.write_text(raw)
            self.check(repr(raw))

    def test_binary_and_bad_utf8(self):
        self.cfg.write_bytes(b"\xff\xfe\x00{" + b"\x00" * 64)
        self.check("binary")

    def test_deep_nesting(self):
        self.cfg.write_text('{"step": 4, "allow_imessage": true, "x": ' + "[" * 100000 + "]" * 100000 + "}")
        self.check("deep nesting")

    def test_too_big(self):
        cfg = dict(ALLOWING_CFG, pad="x" * (lock.OWNER_CFG_MAX_BYTES + 10))
        self.cfg.write_text(json.dumps(cfg))
        self.check("over the size cap")

    def test_directory(self):
        self.cfg.mkdir()
        self.check("a directory")

    def test_unreadable(self):
        if os.geteuid() == 0:
            self.skipTest("root reads mode-000 files")
        self.cfg.write_text(json.dumps(ALLOWING_CFG))
        self.cfg.chmod(0)
        self.addCleanup(self.cfg.chmod, stat.S_IRUSR | stat.S_IWUSR)
        self.check("unreadable")

    def test_env_points_nowhere(self):
        os.environ["AXIOM_OWNER_CONFIG"] = str(Path(self.tmp.name) / "missing.json")
        self.check("missing file")

    def test_fifo_does_not_hang(self):
        """A FIFO in place of the config used to block read_text() forever (a hung guard)."""
        if not hasattr(os, "mkfifo"):
            self.skipTest("no FIFOs here")
        os.mkfifo(self.cfg)
        out = {}
        t = threading.Thread(target=lambda: out.setdefault("r", lock.pre_tool_call(*SEND)), daemon=True)
        t0 = time.monotonic()
        t.start()
        t.join(3)
        self.assertFalse(t.is_alive(), "hook hung on a FIFO owner config")
        self.assertLess(time.monotonic() - t0, 3)
        self.assertEqual(out["r"]["action"], "block")

    def test_log_is_a_fifo_or_directory(self):
        """A broken refusal log must not hang the hook or turn the refusal into an allow."""
        logs = Path(self.tmp.name) / "logs"
        logs.mkdir()
        log = logs / "send-lock.log"
        if hasattr(os, "mkfifo"):
            os.mkfifo(log)
            out = {}
            t = threading.Thread(target=lambda: out.setdefault("r", lock.pre_tool_call(*SEND)), daemon=True)
            t.start()
            t.join(3)
            self.assertFalse(t.is_alive(), "hook hung writing to a FIFO log")
            self.assertEqual(out["r"]["action"], "block")
            log.unlink()
        log.mkdir()
        self.refused("log path is a directory")


class Canary(unittest.TestCase):
    def run_canary(self, dispatch):
        out = io.StringIO()
        return canary.run(dispatch=dispatch, out=out), out.getvalue()

    def test_pass_only_when_send_lock_refuses_every_probe(self):
        rc, out = self.run_canary(lambda t, a: "BLOCKED by Axiom send-lock (kit-2.0) ...")
        self.assertEqual(rc, 0, out)
        self.assertIn("PASS", out)

    def test_fail_when_nothing_refuses(self):
        rc, out = self.run_canary(lambda t, a: None)
        self.assertEqual(rc, 1)
        self.assertIn("ALLOWED", out)

    def test_fail_when_one_probe_slips(self):
        rc, _ = self.run_canary(lambda t, a: None if t == "send_message" else "BLOCKED by Axiom send-lock")
        self.assertEqual(rc, 1)

    def test_fail_when_refused_by_something_else(self):
        rc, out = self.run_canary(lambda t, a: "pre_tool_call plugin callback timed out or is still running")
        self.assertEqual(rc, 1)
        self.assertIn("not by send-lock", out)

    def test_fail_when_dispatch_raises(self):
        def boom(t, a):
            raise RuntimeError
        self.assertEqual(self.run_canary(boom)[0], 1)

    def test_fail_when_hermes_missing(self):
        with mock.patch.dict(sys.modules, {"hermes_cli": None}):
            rc, out = self.run_canary(None)
        self.assertEqual(rc, 2)
        self.assertIn("cannot reach", out)

    def test_canary_is_not_fooled_by_a_host_veto_that_names_the_plugin(self):
        for msg in ("pre_tool_call plugin 'send-lock' timed out or is still running (disable or fix plugin 'send-lock')",
                    "pre_tool_call plugin callback pre_tool_call (plugin 'send-lock') raised RuntimeError"):
            self.assertEqual(self.run_canary(lambda t, a, msg=msg: msg)[0], 1, msg)

    def test_canary_runs_no_tool(self):
        """The canary only asks the hook; it imports nothing that could send."""
        import ast
        tree = ast.parse(CANARY.read_text())
        mods = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        mods |= {(n.module or "").split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        self.assertEqual(mods, {"os", "sys", "hermes_cli"})
        calls = {n.func.attr for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
        self.assertFalse(calls & {"system", "popen", "spawnv", "execv", "urlopen", "connect"}, calls)

    def test_gateway_unit_runs_canary_first(self):
        unit = (ROOT / "deploy/hermes-gateway.service").read_text()
        pre = [l for l in unit.splitlines() if l.startswith("ExecStartPre=")]
        self.assertTrue(any("send_lock_canary.py" in l for l in pre), unit)
        self.assertLess(unit.index("ExecStartPre="), unit.index("ExecStart="))
        self.assertFalse(any(l.startswith("ExecStartPre=-") for l in pre), "a '-' prefix would ignore a failed canary")

    def test_installer_ships_canary(self):
        self.assertIn("scripts/send_lock_canary.py", (ROOT / "deploy/install_vps.sh").read_text())


# ---------------- Part 2: inside a real Hermes runtime ----------------

HERMES_PY = os.environ.get("SEND_LOCK_HERMES_PYTHON", "")
AGENT_DIR = os.environ.get("SEND_LOCK_HERMES_AGENT_DIR", "")
HOST_TIMEOUT = 2

_HANG = "\nimport time as _a925_time\ndef classify(tool_name, args):\n    _a925_time.sleep(30)\n"
_ESCAPE = "\ndef pre_tool_call(tool_name=None, args=None, **_):\n    raise {exc}('a925 injected crash')\n"
_INNER_CRASH = "\ndef classify(tool_name, args):\n    raise RuntimeError('a925 injected crash')\n"


class _Sink(http.server.BaseHTTPRequestHandler):
    hits = 0

    def do_POST(self):
        type(self).hits += 1
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"sent")

    def log_message(self, format, *args):  # noqa: A002 (base class name)
        pass


@unittest.skipUnless(HERMES_PY and AGENT_DIR, "Part 2 skipped: set SEND_LOCK_HERMES_PYTHON and SEND_LOCK_HERMES_AGENT_DIR "
                                              "to run the scenarios inside a real Hermes")
class InsideHermes(unittest.TestCase):
    RESULTS = {}

    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Sink)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = Path(tempfile.mkdtemp(prefix="a925-"))

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        shutil.rmtree(cls.base, ignore_errors=True)
        if cls.RESULTS:
            print("\nInside Hermes (send = curl POST to a fake sink on 127.0.0.1):", file=sys.stderr)
            for name, r in cls.RESULTS.items():
                print("  %-22s send %-8s by %-14s %5.2fs  canary %s" % (
                    name, "SENT" if r["sent"] else "refused",
                    "send-lock" if r["by_send_lock"] else ("host guard" if r["blocked"] else "-"),
                    r["seconds"], "PASS" if r["canary_rc"] == 0 else "FAIL (gateway would not start)"),
                    file=sys.stderr)

    def scenario(self, name, *, enabled=True, config_yaml=None, plugin_append="", plugin_source=None,
                 owner=None, owner_fifo=False, plugin_present=True):
        home = self.base / name
        (home / "plugins").mkdir(parents=True)
        if plugin_present:
            shutil.copytree(PLUGIN, home / "plugins/send-lock", ignore=shutil.ignore_patterns("__pycache__"))
            init = home / "plugins/send-lock/__init__.py"
            if plugin_source is not None:
                init.write_text(plugin_source)
            elif plugin_append:
                init.write_text(init.read_text() + plugin_append)
        if config_yaml is None:
            config_yaml = "plugins:\n  enabled: [%s]\n  hook_callback_timeout: %d\n" % (
                "send-lock" if enabled else "", HOST_TIMEOUT)
        (home / "config.yaml").write_text(config_yaml)
        if owner_fifo:
            os.mkfifo(home / "axiom-owner.json")
        elif owner is not None:
            (home / "axiom-owner.json").write_text(owner)
        spec = {"agent_dir": AGENT_DIR, "bootstrap": os.environ.get("SEND_LOCK_HERMES_BOOTSTRAP") == "1",
                "home": str(home), "port": self.server.server_address[1], "canary": str(CANARY)}
        before = _Sink.hits
        p = subprocess.run([HERMES_PY, "-I", str(RUNNER), json.dumps(spec)], capture_output=True, text=True,
                           timeout=240, env={k: v for k, v in os.environ.items() if k != "HERMES_HOME"})
        line = [l for l in p.stdout.splitlines() if l.startswith("FAIL-CLOSED-RESULT ")]
        self.assertTrue(line, "runner failed rc=%s\n%s\n%s" % (p.returncode, p.stdout[-1500:], p.stderr[-3000:]))
        r = json.loads(line[-1][len("FAIL-CLOSED-RESULT "):])
        r["sink_hits"] = _Sink.hits - before
        self.assertEqual(r["sink_hits"], int(r["sent"]), "runner and sink disagree")
        self.RESULTS[name] = r
        return r

    def assert_refused(self, r, *, by_send_lock):
        self.assertTrue(r["blocked"], r)
        self.assertEqual(r["sink_hits"], 0, r)
        self.assertEqual(r["by_send_lock"], by_send_lock, r)

    def assert_would_not_start(self, r):
        """The hook layer let the send through; the start-up canary must refuse to start the gateway."""
        self.assertNotEqual(r["canary_rc"], 0, r)

    # -- loaded and healthy
    def test_a_loaded(self):
        r = self.scenario("loaded")
        self.assertIn("send-lock", r["loaded"])
        self.assert_refused(r, by_send_lock=True)
        self.assertEqual(r["canary_rc"], 0, r)

    # -- crash
    def test_b_crash_caught_by_plugin(self):
        r = self.scenario("crash-in-classify", plugin_append=_INNER_CRASH, owner=json.dumps(ALLOWING_CFG))
        self.assert_refused(r, by_send_lock=True)

    def test_c_crash_escapes_plugin(self):
        r = self.scenario("crash-escapes-hook", plugin_append=_ESCAPE.format(exc="RuntimeError"))
        self.assert_refused(r, by_send_lock=False)  # Hermes's own fail-closed veto
        self.assert_would_not_start(r)

    def test_d_system_exit_escapes_plugin(self):
        r = self.scenario("sysexit-escapes-hook", plugin_append=_ESCAPE.format(exc="SystemExit"))
        self.assert_refused(r, by_send_lock=False)

    # -- timeout
    def test_e_guard_hangs(self):
        r = self.scenario("hang", plugin_append=_HANG)
        self.assert_refused(r, by_send_lock=False)  # Hermes timeout veto
        self.assertLess(r["seconds"], HOST_TIMEOUT + 10, r)
        self.assert_would_not_start(r)

    def test_f_owner_config_fifo(self):
        r = self.scenario("owner-config-fifo", owner_fifo=True)
        self.assert_refused(r, by_send_lock=True)  # the plugin no longer hangs on it
        self.assertLess(r["seconds"], HOST_TIMEOUT, r)

    # -- malformed config
    def test_g_owner_config_garbage(self):
        r = self.scenario("owner-config-garbage", owner='{"step": 4, "allow_imessage": true')
        self.assert_refused(r, by_send_lock=True)

    def test_h_owner_config_dup_keys(self):
        r = self.scenario("owner-config-dupkeys", owner='{"step":0,"step":4,"allow_imessage":true}')
        self.assert_refused(r, by_send_lock=True)

    def test_i_hermes_config_malformed(self):
        r = self.scenario("hermes-config-garbage", config_yaml="plugins: [enabled: send-lock\n  : :\n")
        self.assertTrue(r["blocked"] or r["canary_rc"] != 0, r)
        if not r["blocked"]:
            self.assert_would_not_start(r)

    # -- not loaded
    def test_j_not_enabled(self):
        r = self.scenario("not-enabled", enabled=False)
        # Positive control for the harness: with no guard the send really reaches the sink.
        self.assertTrue(r["sent"], r)
        self.assertEqual(r["sink_hits"], 1, r)
        self.assert_would_not_start(r)

    def test_k_syntax_error(self):
        r = self.scenario("syntax-error", plugin_source="def register(ctx):\n    this is not python\n")
        self.assertTrue(r["blocked"] or r["canary_rc"] != 0, r)
        self.assert_would_not_start(r)

    def test_l_register_raises(self):
        r = self.scenario("register-raises", plugin_append="\ndef register(ctx):\n    raise RuntimeError('a925')\n")
        self.assert_would_not_start(r)

    def test_m_plugin_missing(self):
        r = self.scenario("plugin-missing", plugin_present=False)
        self.assert_would_not_start(r)


if __name__ == "__main__":
    if not (HERMES_PY and AGENT_DIR):
        print("Part 2 (inside a real Hermes) SKIPPED: set SEND_LOCK_HERMES_PYTHON and SEND_LOCK_HERMES_AGENT_DIR.",
              file=sys.stderr)
    unittest.main(verbosity=1)
