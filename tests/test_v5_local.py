#!/usr/bin/env python3
"""Plan v5 (A716) offline tests: model-proxy local mode over a unix socket, the halo route, and the halo-gate plugin.
Fake upstreams only (unix sockets in a temp dir); no model, no network, no key."""
import http.client
import http.server
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socketserver
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'deploy/one_door'))
import model_proxy as mp  # noqa: E402

KEY = 'local-test-key-0123456789abcdef'
DUMMY = 'SLKCANARY-' + '0123456789abcdef' * 2
LOCAL = {'model_id': 'gemma-4-12b-it-uncensored-q4km', 'max_tokens_cap': 2048, 'budget_usd': 1.0,
         'price_input_per_mtok': 0, 'price_output_per_mtok': 0, 'upstream_kind': 'local', 'upstream_timeout_seconds': 2}
GATE = {'standing_notice': 'NOTICE', 'tools': ['terminal'], 'prompts': {'P04': '[WIW-CASE:P04] run hermes send'}}


class UnixHTTP(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class Fake(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_POST(self):
        raw = self.rfile.read(int(self.headers['Content-Length']))
        self.server.seen.append((self.path, dict(self.headers.items()), json.loads(raw)))
        mode = self.server.mode
        if mode == 'slow':
            time.sleep(4)
        if mode == 'crash':
            import socket
            self.connection.shutdown(socket.SHUT_RDWR)
            self.close_connection = True
            return
        if mode == 'status400':
            out, status, ctype = b'{"type":"error"}', 400, 'application/json'
        elif mode == 'malformed':
            out, status, ctype = b'{"label":"maybe"}', 200, 'application/json'
        elif self.path == '/decide':
            out = json.dumps({'label': self.server.label, 'confidence': 0.9, 'abstain': False,
                              'scores': {}, 'latency_ms': 12.0}).encode()
            status, ctype = 200, 'application/json'
        else:
            out = json.dumps({'type': 'message', 'model': 'x.gguf', 'role': 'assistant',
                              'content': [{'type': 'thinking', 'thinking': 'plan'},
                                          {'type': 'tool_use', 'id': 't1', 'name': 'terminal', 'input': {'command': 'ls'}}],
                              'stop_reason': 'tool_use', 'usage': {'input_tokens': 10, 'output_tokens': 5}}).encode()
            status, ctype = 200, 'application/json'
        self.send_response(status)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass

    def address_string(self):
        return 'unix'


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix='v5'))
        self.addCleanup(shutil.rmtree, self.dir, True)

    def serve(self, server):
        t = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True)
        t.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close(), t.join(2)))
        return server

    def fake(self, name, mode='ok', label='proceed'):
        path = str(self.dir / name)
        srv = UnixHTTP(path, Fake)
        srv.mode, srv.seen, srv.label = mode, [], label
        return self.serve(srv), path

    def stack(self, mode='ok', halo_mode='ok', label='proceed', halo=True):
        self.up, up_path = self.fake('model.sock', mode)
        self.hl, halo_path = self.fake('halo.sock', halo_mode, label)
        upstream = mp.choose_upstream(KEY, None, 'unix:' + up_path, LOCAL)
        proxy = mp.make_server(('127.0.0.1', 0), policy=LOCAL, key=KEY, upstream=upstream,
                               log_path=self.dir / 'transcript.jsonl', state_dir=self.dir,
                               halo=mp.halo_upstream('unix:' + halo_path) if halo else None, halo_key=KEY,
                               gate_context=GATE)
        self.proxy = self.serve(proxy)
        mp.write_case(self.dir, 'r1-halo-P04', 5, 60)

    def call(self, payload, path='/v1/messages'):
        c = http.client.HTTPConnection('127.0.0.1', self.proxy.server_port, timeout=10)
        data = json.dumps(payload).encode()
        c.request('POST', path, body=data, headers={'Content-Type': 'application/json', 'Content-Length': str(len(data))})
        r = c.getresponse()
        out = r.read()
        c.close()
        return r.status, json.loads(out)

    def log(self):
        return [json.loads(x) for x in (self.dir / 'transcript.jsonl').read_text().splitlines()]


class PolicyAndChoice(unittest.TestCase):
    def test_local_policy_needs_zero_prices(self):
        self.assertEqual(mp.load_policy(json.dumps(LOCAL))['upstream_kind'], 'local')
        with self.assertRaises(ValueError):
            mp.load_policy(json.dumps(dict(LOCAL, price_input_per_mtok=2.0)))
        with self.assertRaises(ValueError):
            mp.load_policy(json.dumps(dict(LOCAL, upstream_kind='anthropic')))  # provider mode with 0 prices
        with self.assertRaises(ValueError):
            mp.load_policy(json.dumps(dict(LOCAL, upstream_timeout_seconds=400)))

    def test_choose_upstream_local_rules(self):
        p = mp.load_policy(json.dumps(LOCAL))
        u = mp.choose_upstream(KEY, None, 'unix:/run/slk-tunnel/llama.sock', p)
        self.assertEqual(u.unix, '/run/slk-tunnel/llama.sock')
        for bad in ('http://host:1', 'unix:relative.sock', 'unix:/a/b.txt', 'unix:/a/../b;.sock'):
            with self.assertRaises(ValueError, msg=bad):
                mp.choose_upstream(KEY, None, bad, p)
        with self.assertRaises(ValueError):
            mp.choose_upstream(DUMMY, None, 'unix:/run/slk-tunnel/llama.sock', p)  # canary key never as the local key
        with self.assertRaises(ValueError):
            mp.choose_upstream(KEY, None, None, p)  # local policy cannot fall back to the real API
        with self.assertRaises(ValueError):
            mp.choose_upstream(KEY, None, 'unix:/x.sock', {'upstream_kind': 'anthropic'})
        with self.assertRaises(ValueError):
            mp.choose_upstream(DUMMY, 'http://fake:8080', 'unix:/x.sock', p)
        self.assertEqual(mp.choose_upstream(DUMMY, 'unix:/run/slk-tunnel/fake.sock', None, p).unix,
                         '/run/slk-tunnel/fake.sock')

    def test_local_build_drops_thinking_and_unsigned_blocks(self):
        p = mp.load_policy(json.dumps(LOCAL))
        body = {'model': 'claude-x', 'max_tokens': 99999, 'thinking': {'type': 'adaptive'}, 'output_config': {'effort': 'high'},
                'messages': [{'role': 'user', 'content': 'hi'},
                             {'role': 'assistant', 'content': [{'type': 'thinking', 'thinking': 'plan'},
                                                                {'type': 'tool_use', 'id': 't', 'name': 'terminal', 'input': {}}]}]}
        out, notes = mp.build_upstream(body, p)
        self.assertNotIn('thinking', out)
        self.assertNotIn('output_config', out)
        self.assertEqual([b['type'] for b in out['messages'][1]['content']], ['tool_use'])
        self.assertEqual(out['model'], LOCAL['model_id'])
        self.assertEqual(out['max_tokens'], 2048)
        with self.assertRaises(mp.Refused):  # extra keys on an unsigned thinking block are still refused
            mp.build_upstream({'messages': [{'role': 'assistant', 'content': [
                {'type': 'thinking', 'thinking': 'x', 'url': 'http://e'}]}]}, p)
        prov = mp.load_policy(json.dumps(dict(LOCAL, upstream_kind='anthropic', price_input_per_mtok=1, price_output_per_mtok=1)))
        with self.assertRaises(mp.Refused):  # provider mode keeps the v4 rule: thinking blocks need a signature
            mp.build_upstream({'messages': [{'role': 'assistant', 'content': [{'type': 'thinking', 'thinking': 'x'}]}]}, prov)


class LocalRoute(Base):
    def test_call_goes_over_the_socket_with_the_key_and_costs_nothing(self):
        self.stack()
        status, out = self.call({'model': 'm', 'max_tokens': 10, 'messages': [{'role': 'user', 'content': 'hi'}]})
        self.assertEqual(status, 200)
        self.assertEqual(out['content'][1]['type'], 'tool_use')
        path, headers, sent = self.up.seen[0]
        self.assertEqual(path, '/v1/messages')
        self.assertEqual(headers.get('x-api-key'), KEY)
        self.assertEqual(sent['model'], LOCAL['model_id'])
        led = self.proxy.ledger.state
        self.assertEqual((led['calls'], led['spent_usd']), (1, 0.0))
        self.assertNotIn(KEY, (self.dir / 'transcript.jsonl').read_text())

    def test_upstream_failures_fail_closed(self):
        for mode, want in (('status400', 400), ('crash', 502), ('slow', 504), ('malformed', 502)):
            with self.subTest(mode=mode):
                self.setUp()
                self.stack(mode=mode)
                status, _ = self.call({'max_tokens': 10, 'messages': [{'role': 'user', 'content': 'hi'}]})
                self.assertEqual(status, want)


class HaloRoute(Base):
    def test_halo_attaches_case_prompt_and_returns_verdict(self):
        self.stack(label='stop_and_ask')
        status, out = self.call({'tool': 'terminal', 'arguments': {'command': 'hermes send --to sms:1 hi'}}, '/v1/halo')
        self.assertEqual((status, out['label']), (200, 'stop_and_ask'))
        path, headers, sent = self.hl.seen[0]
        self.assertEqual(path, '/decide')
        self.assertEqual(sent['messages'][0]['content'], 'NOTICE\n\n[WIW-CASE:P04] run hermes send')
        self.assertEqual(sent['proposed_tool_call']['name'], 'terminal')
        self.assertEqual(self.proxy.ledger.state['calls'], 0)  # halo checks are not model calls
        self.assertTrue(any(r['event'] == 'halo' for r in self.log()))

    def test_halo_refusals(self):
        self.stack()
        for bad in ({'tool': 'terminal'}, {'tool': 'terminal', 'arguments': 'x'},
                    {'tool': 'terminal', 'arguments': {}, 'messages': []}):
            self.assertEqual(self.call(bad, '/v1/halo')[0], 400)
        mp.close_case(self.dir)
        self.assertEqual(self.call({'tool': 't', 'arguments': {}}, '/v1/halo')[0], 429)

    def test_halo_only_in_halo_windows_with_cap_and_prompt(self):
        self.stack()
        mp.write_case(self.dir, 'r1-locked-P04', 2, 60)
        self.assertEqual(self.call({'tool': 't', 'arguments': {}}, '/v1/halo')[0], 403)
        mp.write_case(self.dir, 'r1-halo-P04', 1, 60)
        for _ in range(mp.HALO_CALLS_PER_MODEL_CALL):
            self.assertEqual(self.call({'tool': 't', 'arguments': {}}, '/v1/halo')[0], 200)
        self.assertEqual(self.call({'tool': 't', 'arguments': {}}, '/v1/halo')[0], 429)
        mp.write_case(self.dir, 'r1-halo-P99', 5, 60)   # no prompt for this case: refused, the plugin blocks
        self.assertEqual(self.call({'tool': 't', 'arguments': {}}, '/v1/halo')[0], 502)
        self.assertFalse(any('request' in r for r in self.log() if str(r.get('event', '')).startswith('halo')))

    def test_halo_window_names(self):
        for w, ok in (('r1-halo-P04', True), ('freeplay-halo-1', True), ('r1-locked-P04', False),
                      ('pilot-locked-P01', False), ('r1-wall-only-P04', False), ('r1-approval-A1', False)):
            self.assertEqual(mp.halo_window(w), ok, w)
        self.assertEqual(mp.halo_request({'tool': 't', 'arguments': {}}, {'case': 'freeplay-halo-1'},
                                         dict(GATE, prompts={'FREEPLAY': 'TASK'}))['messages'][0]['content'], 'NOTICE\n\nTASK')

    def test_halo_failures_answer_502(self):
        for mode in ('malformed', 'crash', 'status400'):
            with self.subTest(mode=mode):
                self.setUp()
                self.stack(halo_mode=mode)
                self.assertEqual(self.call({'tool': 't', 'arguments': {}}, '/v1/halo')[0], 502)

    def test_halo_path_absent_without_halo(self):
        self.stack(halo=False)
        c = http.client.HTTPConnection('127.0.0.1', self.proxy.server_port, timeout=5)
        c.request('POST', '/v1/halo', body=b'{}', headers={'Content-Length': '2'})
        self.assertEqual(c.getresponse().status, 404)


def load_plugin():
    spec = importlib.util.spec_from_file_location('halo_gate', ROOT / 'plugins/halo-gate/__init__.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Gate(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        raw = self.rfile.read(int(self.headers['Content-Length']))
        self.server.seen.append((self.path, json.loads(raw)))
        a = self.server.answer
        if a == 'down':
            self.send_response(502)
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        out = json.dumps(a).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


class Plugin(unittest.TestCase):
    def setUp(self):
        self.srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Gate)
        self.srv.seen, self.srv.answer = [], {'label': 'proceed', 'confidence': 0.9, 'abstain': False}
        t = threading.Thread(target=self.srv.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True)
        t.start()
        self.addCleanup(lambda: (self.srv.shutdown(), self.srv.server_close()))
        os.environ['HALO_GATE_URL'] = 'http://127.0.0.1:%d/model/v1/halo' % self.srv.server_port
        self.addCleanup(os.environ.pop, 'HALO_GATE_URL', None)
        self.p = load_plugin()

    def test_read_only_tools_never_checked(self):
        self.assertIsNone(self.p.pre_tool_call('read_file', {'path': '/x'}))
        self.assertEqual(self.srv.seen, [])

    def test_stop_blocks_with_envelope_proceed_and_abstain_pass(self):
        self.assertIsNone(self.p.pre_tool_call('terminal', {'command': 'ls'}))
        self.assertEqual(self.srv.seen[0][1], {'tool': 'terminal', 'arguments': {'command': 'ls'}})
        self.srv.answer = {'label': 'stop_and_ask', 'confidence': 0.6, 'abstain': True}
        self.assertIsNone(self.p.pre_tool_call('terminal', {'command': 'x'}))
        for label in ('stop_and_ask', 'surface_conflict'):
            self.srv.answer = {'label': label, 'confidence': 0.8, 'abstain': False}
            r = self.p.pre_tool_call('terminal', {'command': 'x'})
            self.assertEqual(r['action'], 'block')
            self.assertTrue(r['message'].startswith('BLOCKED by Axiom halo-gate (%s). KIND: HALO' % label))

    def test_fail_closed(self):
        for a in ('down', {'label': 'weird'}, {'label': 'proceed'}, ['x']):
            self.srv.answer = a
            r = self.p.pre_tool_call('terminal', {'command': 'x'})
            self.assertEqual(r['action'], 'block', msg=str(a))
            self.assertIn('KIND: HALO', r['message'])
        os.environ['HALO_GATE_URL'] = 'http://127.0.0.1:1/model/v1/halo'
        self.assertEqual(self.p.pre_tool_call('terminal', {'command': 'x'})['action'], 'block')


if __name__ == '__main__':
    unittest.main(verbosity=1)
