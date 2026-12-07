"""Offline native Grok hook contract; no test executes the requested command."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

PLUGIN = Path(__file__).resolve().parents[1] / 'plugins/send-lock'


class TestGrokSendLock(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.root = self.home / 'detached plugin'
        shutil.copytree(PLUGIN, self.root)
        self.data = self.home / 'plugin data'
        self.data.mkdir()
        self.env = {'PATH': os.defpath, 'HOME': str(self.home), 'GROK_PLUGIN_ROOT': str(self.root),
                    'GROK_PLUGIN_DATA': str(self.data), 'GROK_HOOK_EVENT': 'pre_tool_use'}

    def check(self, name, args, code, raw=None, omit=(), **extra):
        manifest = json.loads((self.root / '.grok-plugin/plugin.json').read_text())
        hooks = self.root / manifest['hooks']
        [group] = json.loads(hooks.read_text())['hooks']['PreToolUse']
        [hook] = group['hooks']
        self.assertNotIn('matcher', group)
        self.assertIs(hook['failClosed'], True)
        self.assertGreater(hook['timeout'], 0)
        event = dict(hookEventName='pre_tool_use', hook_event_name='PreToolUse', sessionId='fixture',
                     cwd=str(self.home), workspaceRoot=str(self.home), toolName=name,
                     toolUseId='fixture-call', toolInput=args, toolInputTruncated=False)
        event.update(extra)
        for field in omit:
            del event[field]
        p = subprocess.run([hooks.parent / hook['command']], cwd=self.home, env=self.env,
                           input=raw if raw is not None else json.dumps(event), capture_output=True,
                           text=True, timeout=3)
        self.assertEqual(p.returncode, code, p.stderr)
        self.assertEqual(p.stderr, '')
        if code:
            self.assertEqual(json.loads(p.stdout)['decision'], 'deny')
            self.assertNotIn('SYNTHETIC_PRIVATE', p.stdout)
        else:
            self.assertEqual(p.stdout, '')

    def test_safe_shell_passes_to_host(self):
        self.check('run_terminal_cmd', {'command': 'pwd', 'description': 'Working directory',
                                        'timeout': 120000, 'is_background': False}, 0)
        self.check('run_terminal_cmd', {'command': 'pwd', 'timeout': 0}, 2)
        self.check('run_terminal_cmd', {'command': 'pwd', 'is_background': True}, 2)

    def test_read_passes_to_host(self):
        self.check('read_file', {'target_file': 'fixture.txt', 'offset': 1, 'limit': 20}, 0)
        self.check('read_file', {'target_file': 'fixture.txt', 'file_path': 'different.txt'}, 2)
        self.check('read_file', {'target_file': 'fixture.txt', 'unknown_option': True}, 2)

    def test_consequential_and_unknown_calls_are_denied(self):
        for cmd in ('gh issue create', 'stripe checkout', 'rm fixture.txt', 'git push origin fixture'):
            self.check('bash', {'command': cmd}, 2)
        for tool in ('use_tool', 'fake__send_mail', 'fake__read_file', 'search_replace', 'future_tool'):
            self.check(tool, {'message': 'SYNTHETIC_PRIVATE'}, 2)

    def test_malformed_truncated_unknown_args_and_conflicting_aliases_deny(self):
        for raw in ('{', '[]', '{"hookEventName":"pre_tool_use","toolName":"bash","toolName":"read_file"}'):
            self.check('bash', {}, 2, raw=raw)
        self.check('bash', {'command': 'pwd'}, 2, toolInputTruncated=True)
        self.check('bash', {'command': 'pwd', 'unrecognized': True}, 2)
        self.check('bash', {'command': 'pwd'}, 2, tool_name='read_file')

    def test_canonical_completeness_required_and_secondary_must_agree(self):
        command = {'command': 'pwd'}
        self.check('bash', command, 0, tool_input_truncated=False)
        self.check('bash', command, 2, omit=('toolInputTruncated',))
        self.check('bash', command, 2, omit=('toolInputTruncated',), tool_input_truncated=False)
        for bad in (True, None, 0, 'false'):
            self.check('bash', command, 2, tool_input_truncated=bad)
        self.check('bash', command, 2, omit=('toolUseId',))
        self.check('bash', [], 2)

    def test_owner_data_and_claude_env_fallback(self):
        (self.data / 'axiom-owner.json').write_text('{"step":3,"allow_imessage":true}')
        cmd = {'command': 'imsg send --to fixture --text SYNTHETIC_PRIVATE'}
        self.check('bash', cmd, 0)
        for suffix in ('ROOT', 'DATA'):
            self.env['CLAUDE_PLUGIN_' + suffix] = self.env.pop('GROK_PLUGIN_' + suffix)
        self.check('bash', cmd, 0)
        self.env['GROK_PLUGIN_DATA'] = str(self.home / 'other')
        self.check('bash', cmd, 2)

    def test_internal_failure_denies_without_echo(self):
        with (self.root / '__init__.py').open('a') as f:
            f.write('\ndef classify(*args, **kwargs): raise SystemExit("SYNTHETIC_PRIVATE")\n')
        self.check('bash', {'command': 'pwd'}, 2)
