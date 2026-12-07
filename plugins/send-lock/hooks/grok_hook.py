#!/usr/bin/env python3
"""Grok PreToolUse adapter for the installed Send-Lock kit. Never approves a call."""
import json
import os
from pathlib import Path
import runpy
import sys

MAX_INPUT = 4 * 1024 * 1024
SHELL = {'bash', 'run_terminal_command', 'run_terminal_cmd', 'Bash'}
READ_PATH = {'target_file', 'file_path', 'path'}
GREP_KEYS = {'pattern', 'path', 'glob', 'output_mode', '-A', '-B', '-C', '-i', 'type', 'head_limit', 'offset'}


def translate(name, args, claude):
    if name in SHELL:
        # Reuse the legacy allowlist of execution options; admit no new overrides.
        name = 'Bash'
        if args.get('is_background', False) is not False or ('timeout' in args and
                (type(args['timeout']) is not int or args['timeout'] <= 0)):
            raise ValueError('background or unrecognized timeout')
        args = {k: v for k, v in args.items() if k != 'is_background'}
    elif name == 'read_file':
        paths = READ_PATH & args.keys()
        if len(paths) != 1 or args.keys() - (READ_PATH | {'offset', 'limit', 'pages', 'format'}):
            raise ValueError('unknown read shape')
        name, args = 'Read', {'file_path': args[next(iter(paths))]}
    elif name in {'grep', 'grep_search'}:
        if args.keys() - GREP_KEYS:
            raise ValueError('unknown search shape')
        name = 'Grep'
    elif name == 'list_dir':
        if set(args) == {'target_directory'} and claude['nonempty_text'](args['target_directory']):
            return 'search_files', {}
    # The native search_replace schema is not the kit's whole-file Write contract.
    return claude['translate']({'hook_event_name': 'PreToolUse', 'tool_name': name, 'tool_input': args})


def main():
    try:
        root = Path(os.environ.get('GROK_PLUGIN_ROOT') or os.environ['CLAUDE_PLUGIN_ROOT']).resolve(strict=True)
        if root != Path(__file__).resolve().parents[1]:
            raise ValueError('different plugin root')
        kit = runpy.run_path(str(root / '__init__.py'))
        claude = runpy.run_path(str(root / 'hooks/pre_tool_use.py'))
        raw = sys.stdin.buffer.read(MAX_INPUT + 1)
        if len(raw) > MAX_INPUT:
            raise ValueError('oversized hook input')
        event = kit['_load_json'](raw)
        if event['hookEventName'] not in ('pre_tool_use', 'PreToolUse') or event.get('hook_event_name', 'PreToolUse') not in ('pre_tool_use', 'PreToolUse'):
            raise ValueError('not PreToolUse')
        if event.get('toolInputTruncated') is not False or event.get('tool_input_truncated', False) is not False:
            raise ValueError('input completeness not established')
        name, args = event['toolName'], event['toolInput']
        if not isinstance(args, dict) or not all(claude['nonempty_text'](event[key]) and event[key].strip() and len(event[key]) <= 256
                                                 for key in ('toolName', 'sessionId', 'toolUseId')):
            raise ValueError('invalid tool envelope')
        for camel, snake in [('toolName', 'tool_name'), ('toolInput', 'tool_input'),
                             ('sessionId', 'session_id'), ('toolUseId', 'tool_use_id'),
                             ('workspaceRoot', 'workspace_root')]:
            if snake in event and json.dumps(event[camel], sort_keys=True) != json.dumps(event[snake], sort_keys=True):
                raise ValueError('conflicting aliases')
        tool, args = translate(name, args, claude)
        if os.environ.get('GROK_PLUGIN_DATA'):
            os.environ['CLAUDE_PLUGIN_DATA'] = os.environ['GROK_PLUGIN_DATA']
        if kit['classify'](tool, args, owner_config_path=claude['owner_path']()) is None:
            return 0  # no veto; do not override native permissions
        reason = 'Send-Lock: tool or command is not on the kit allowlist.'
    except (Exception, SystemExit):
        reason = 'Send-Lock: could not evaluate the tool call. Blocked.'
    print(json.dumps({'decision': 'deny', 'reason': reason}))
    return 2


if __name__ == '__main__':
    sys.exit(main())
