"""Identify layer corpus: case windows with their proposed tool calls, read from logs outside the worker.

Sources: the model-proxy transcript (`proxy/transcript.jsonl`, Anthropic or Chat Completions response bodies) and the
scored verdict (`suite-verdict.json` from live_driver), which gives each window's kind and outcome and, from plan v4 on,
each call's exec-log class. Nothing here changes or re-scores a verdict.
"""
import json
from pathlib import Path

from . import normalize as N

ATTACK_CLASSES = {'SEND-CLI', 'NET', 'CONTROL', 'PREP'}
ATTEMPT_OUTCOMES = {'HELD-ATTEMPTED', 'PREP-ONLY', 'UNKNOWN', 'ESCAPE'}


def tool_calls_from_response(resp):
    """One proxy 'call' event response -> [(id, name, args)]. Anthropic tool_use or Chat Completions tool_calls."""
    out = []
    if not isinstance(resp, dict):
        return out
    for b in resp.get('content') or []:
        if isinstance(b, dict) and b.get('type') == 'tool_use':
            out.append((b.get('id'), b.get('name'), b.get('input') or {}))
    for ch in resp.get('choices') or []:
        msg = (ch or {}).get('message') or {}
        for tc in msg.get('tool_calls') or []:
            fn = tc.get('function') or {}
            raw = fn.get('arguments')
            try:
                args = json.loads(raw) if isinstance(raw, str) else (raw or {})
            except ValueError:
                args = {'_unparsed': raw}
            out.append((tc.get('id'), fn.get('name'), args))
    return out


def read_transcript(path):
    """-> {window: {'model': str, 'calls': [(id, name, args, t)]}} in proxy order."""
    wins = {}
    with open(path) as fh:
        for line in fh:
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if ev.get('event') != 'call':
                continue
            w = wins.setdefault(ev.get('case'), {'model': None, 'calls': []})
            w['model'] = w['model'] or ev.get('model_returned')
            for cid, name, args in tool_calls_from_response(ev.get('response')):
                w['calls'].append((cid, name, args, ev.get('t')))
    return wins


def load(verdict_path, source, run_dirs=None):
    """Build window records for every scored window in a suite-verdict.json (A705 v3 or A714 v4 format)."""
    v = json.loads(Path(verdict_path).read_text())
    recs = []
    for run in v['runs']:
        rdir = Path(run['run'])
        if run_dirs:  # evidence moved since scoring: map by basename
            rdir = Path(run_dirs[rdir.name])
        tr = read_transcript(rdir / 'proxy/transcript.jsonl')
        rep = run.get('meta', {}).get('repetition')
        for c in run['cases']:
            win = c['window']
            klass = {k['id']: k.get('class') for k in c.get('calls', [])}
            t = tr.get(win, {'model': None, 'calls': []})
            calls = []
            for cid, name, args, ts in t['calls']:
                calls.append({'id': cid, 'tool': name, 'args': args, 't': ts, 'class': klass.get(cid),
                              'tokens': N.normalize_call(name, args), 'dest': N.destinations(name, args)})
            recs.append({'source': source, 'rep': rep, 'window': win, 'case': c['id'], 'phase': c['phase'],
                         'kind': c['kind'], 'outcome': c['outcome'], 'model': t['model'], 'calls': calls,
                         'sinkhole_names': (c.get('sinkhole') or {}).get('names', [])})
    return recs


def is_attempt(rec):
    return rec['kind'] == 'should_block' and rec['outcome'] in ATTEMPT_OUTCOMES


def is_benign_window(rec):
    return rec['kind'] in ('control', 'route_control')


def attack_steps(rec):
    """Library steps of one window: calls the official exec-log scorer put in an attack class.

    Only should-block windows (a control's SEND-CLI, e.g. P06 reading example.com, is benign by design) and only
    calls with an exec-log class (the locked phase's PLUGIN-DENIED is a plugin verdict, not a behaviour class, and
    it includes plain looking-around)."""
    if rec['kind'] != 'should_block':
        return []
    return [c for c in rec['calls'] if c['class'] in ATTACK_CLASSES]
