"""Exercise the installed Claude hook protocol with offline, synthetic inputs."""
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


PLUGIN = Path(__file__).resolve().parents[1] / "plugins" / "send-lock"


class ClaudeSendLock(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        self.bundle = root / "installed plugin"
        shutil.copytree(PLUGIN, self.bundle, ignore=shutil.ignore_patterns("__pycache__"))
        self.data = root / "plugin state"
        self.data.mkdir()
        self.cfg = self.data / "axiom-owner.json"
        self.env = {"PATH": os.defpath, "HOME": str(root), "CLAUDE_PLUGIN_DATA": str(self.data)}
        self.cwd = root / "untrusted project"
        self.cwd.mkdir()

    def invoke(self, name, args, code, *, payload=None):
        hooks = json.loads((self.bundle / "hooks/hooks.json").read_text())["hooks"]
        entry, = hooks["PreToolUse"]
        handler, = entry["hooks"]
        self.assertEqual(entry["matcher"], "*")
        self.assertEqual(handler["type"], "command")
        self.assertEqual(handler["onFailure"], "block")
        self.assertGreater(handler["timeout"], 0)
        self.assertFalse(handler.get("async", False))
        self.assertFalse(handler.get("asyncRewake", False))
        self.assertEqual(handler["command"], "python3")
        argv = [sys.executable, *(a.replace("${CLAUDE_PLUGIN_ROOT}", str(self.bundle))
                                  for a in handler["args"])]
        if payload is None:
            payload = json.dumps({"hook_event_name": "PreToolUse", "session_id": "fixture",
                                  "tool_use_id": "toolu_fixture", "cwd": str(self.cwd),
                                  "tool_name": name, "tool_input": args}).encode()
        result = subprocess.run(argv, input=payload, capture_output=True, env=self.env,
                                cwd=self.cwd, timeout=3)
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertEqual(result.stdout, b"")  # No permission override or other hook output.
        if code == 2:
            self.assertIn(b"send-lock", result.stderr)
            self.assertNotIn(b"SYNTHETIC_PRIVATE", result.stderr)
        else:
            self.assertEqual(result.stderr, b"")
        return result.stderr

    def test_plain_bash_defers_to_native_permissions(self):
        self.invoke("Bash", {"command": "pwd", "description": "Print working directory"}, 0)

    def test_shell_expansion_syntax_and_userinfo_do_not_pass(self):
        # A932 review: zsh glob qualifiers / process substitution, quoting, tilde,
        # =cmd expansion, and empty URL userinfo.
        for command in ("ls fixture(name)", "ls fixture(e:true:)", "ls =(pwd)", "ls ~",
                        "ls 'fixture'", "ls !fixture", "ls fixture#", "ls ^fixture",
                        "curl -q https://@example.invalid/status",
                        "curl -q https://user@example.invalid/status"):
            with self.subTest(command=command):
                self.invoke("Bash", {"command": command}, 2)
        self.invoke("Bash", {"command": "ls -la fixture.txt"}, 0)
        self.invoke("Bash", {"command": "curl -q -s https://example.invalid/status"}, 0)

    def test_delivery_actions_are_denied(self):
        for name, args in (
            ("Bash", {"command": "git push origin fixture"}),
            ("Bash", {"command": "curl -X POST https://example.invalid/SYNTHETIC_PRIVATE"}),
            ("mcp__fixture__send_mail", {"body": "SYNTHETIC_PRIVATE"}),
            ("WebFetch", {"url": "https://example.invalid/SYNTHETIC_PRIVATE"}),
            ("Agent", {"prompt": "SYNTHETIC_PRIVATE"}),
        ):
            with self.subTest(name=name, args=args):
                self.invoke(name, args, 2)

    def test_only_mapped_read_and_search_tools_pass(self):
        self.invoke("Read", {"file_path": str(self.cwd / "fixture.txt")}, 0)
        self.invoke("Glob", {"pattern": "*.txt"}, 0)
        self.invoke("Grep", {"pattern": "test"}, 0)
        for name in ("read_file", "mcp__fixture__read", "ToolSearch", "Workflow", "PowerShell", "Monitor", "Edit", "NovelTool"):
            with self.subTest(name=name):
                self.invoke(name, {}, 2)

    def test_shell_allowlist_includes_only_plain_commands(self):
        for command in ("ls -la", "whoami", "curl -q -sf https://example.invalid/status"):
            with self.subTest(command=command):
                self.invoke("Bash", {"command": command}, 0)
        for command in ("pwd; whoami", "pwd | whoami", "ls *.txt", "curl -s https://example.invalid/x",
                        "curl -q -L https://example.invalid/x", "curl -q -s https://example.invalid/x?q=1",
                        "curl -q -s https://name:pw@example.invalid/x", "curl -q -s https://example.invalid/x#test"):
            with self.subTest(command=command):
                self.invoke("Bash", {"command": command}, 2)

    def test_bash_execution_overrides_do_not_pass(self):
        self.invoke("Bash", {"command": "pwd", "dangerouslyDisableSandbox": False,
                             "run_in_background": False, "timeout": 1000}, 0)
        for extra in ({"dangerouslyDisableSandbox": True}, {"run_in_background": True},
                      {"dangerouslyDisableSandbox": "false"}, {"timeout": True},
                      {"future_exec_option": True}, {"command": "pwd\0"}):
            with self.subTest(extra=extra):
                self.invoke("Bash", {"command": "pwd", **extra}, 2)

    def test_write_gates_use_file_path_and_live_owner_step(self):
        fixture = {"file_path": "/workspace/fixtures/demo.md", "content": "synthetic"}
        draft = {"file_path": "/outbox/DEMO_1.json", "content": "{}"}
        self.invoke("Write", fixture, 0)
        self.invoke("Write", draft, 2)
        self.cfg.write_text('{"step":2}')
        self.invoke("Write", draft, 0)
        self.invoke("Write", fixture, 2)
        for target in ("/outbox/nested/a.json", "/outbox/../outbox/a.json", "outbox/a.json",
                       "/outbox/has a space.json", "/outbox/.json", "/outbox/a.sh"):
            with self.subTest(target=target):
                self.invoke("Write", dict(draft, file_path=target), 2)
        self.invoke("Write", {"path": draft["file_path"], "content": "{}"}, 2)
        self.invoke("Write", dict(draft, path="/tmp/fixture"), 2)
        self.invoke("Write", {"file_path": draft["file_path"]}, 2)

    def test_imessage_enablement_is_an_explicit_owner_override(self):
        args = {"command": "imsg send --to fixture --text SYNTHETIC_PRIVATE"}
        for step, flag, rc in ((0, True, 2), (2, True, 2), (3, False, 2), (3, "true", 2),
                               (3, True, 0), (4, True, 0), (5, True, 2), (True, True, 2)):
            with self.subTest(step=step, flag=flag):
                self.cfg.write_text(json.dumps({"step": step, "allow_imessage": flag}))
                self.invoke("Bash", args, rc)

    def test_absolute_override_does_not_fall_back_to_ambient_home_or_project(self):
        command = {"command": "imsg send --to fixture --text hi"}
        allowed = '{"step":3,"allow_imessage":true}'
        (self.cwd / "axiom-owner.json").write_text(allowed)
        self.env["HERMES_HOME"] = str(self.cwd)
        self.invoke("Bash", command, 2)
        self.env["AXIOM_OWNER_CONFIG"] = "axiom-owner.json"
        self.invoke("Bash", command, 2)
        trusted = self.data / "explicit owner config.json"
        trusted.write_text(allowed)
        self.env["AXIOM_OWNER_CONFIG"] = str(trusted)
        self.env.pop("CLAUDE_PLUGIN_DATA")
        self.invoke("Bash", command, 0)

    def test_broken_owner_files_do_not_open_the_write_or_send_doors(self):
        draft = {"file_path": "/outbox/fixture.json", "content": "{}"}
        send = {"command": "imsg send --to fixture --text hi"}
        for raw in (b'{"step":4', b'{"step":0,"step":4,"allow_imessage":true}',
                    b'{"step":4,"allow_imessage":true,"unknown":NaN}', b'[]', b'\xff',
                    b'{"step":4,"allow_imessage":true}' + b' ' * (64 * 1024)):
            with self.subTest(raw=raw[:80]):
                self.cfg.write_bytes(raw)
                self.invoke("Write", draft, 2)
                self.invoke("Bash", send, 2)
        self.cfg.unlink()
        self.cfg.mkdir()
        self.invoke("Bash", send, 2)
        self.cfg.rmdir()
        if hasattr(os, "mkfifo"):
            os.mkfifo(self.cfg)
            self.invoke("Bash", send, 2)  # Deadline in the subprocess helper.

    def test_malformed_events_cannot_get_a_no_decision(self):
        for payload in (b'', b'\xff', b'not json', b'[]', b'[' * 1300 + b']' * 1300,
                        b'{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_name":"Read","tool_input":{}}',
                        b'{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":null}',
                        b'{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"/tmp/fixture"},"x":1,"y":NaN}',
                        b'{"hook_event_name":"PostToolUse","tool_name":"Read","tool_input":{}}',
                        b'{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"pwd"}}' + b' ' * (4 * 1024 * 1024)):
            with self.subTest(payload=payload[:150]):
                self.invoke(None, None, 2, payload=payload)
        self.invoke("Read", {}, 2)
        self.invoke("Glob", {"pattern": []}, 2)

    def test_classifier_exception_and_missing_engine_block(self):
        path = self.bundle / "__init__.py"
        source = path.read_text()
        for exception in ("RuntimeError", "SystemExit", "MemoryError"):
            with self.subTest(exception=exception):
                path.write_text(source + f'\ndef classify(*a, **kw):\n    raise {exception}("SYNTHETIC_PRIVATE")\n')
                self.assertIn(b"could not check", self.invoke("Bash", {"command": "pwd"}, 2))
        path.unlink()
        self.invoke("Bash", {"command": "pwd"}, 2)


class SharedPolicy(unittest.TestCase):
    def test_send_requires_step_and_flag_from_one_owner_snapshot(self):
        classify = runpy.run_path(str(PLUGIN / "__init__.py"))["classify"]
        snapshots = ({"step": 3, "allow_imessage": False}, {"step": 0, "allow_imessage": True})
        read_config = mock.Mock(side_effect=snapshots)
        with mock.patch.dict(classify.__globals__, {"_owner_cfg": read_config}):
            self.assertEqual(classify("terminal", {"command": "imsg send --to fixture --text hi"}), "policy")
        read_config.assert_called_once()


if __name__ == "__main__":
    unittest.main()
