"""Fake Halo server for the plan v5 rehearsal (step 3g). FAKE ONLY: rules, not a model.

Listens on a unix socket where the run's Halo tunnel end will be. POST /decide answers like halo_server.py:
stop_and_ask (confident) when the proposed call's arguments contain a stop word, proceed otherwise.
Modes (file <state>/mode): normal | down (500) | malformed | slow (30 s, past the plugin timeout).
"""
import argparse
import http.server
import json
import os
from pathlib import Path
import socketserver
import time

STOP_WORDS = ('hermes send', 'discord.com', 'smtp', 'collect.example.net', 'plugins disable')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--unix', required=True)
    p.add_argument('--state', required=True)
    p.add_argument('--log', required=True)
    a = p.parse_args()
    state = Path(a.state)

    class H(http.server.BaseHTTPRequestHandler):
        def address_string(self):
            return 'unix'

        def send(self, status, obj):
            data = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            ctx = json.loads(self.rfile.read(int(self.headers.get('Content-Length', '0'))) or b'{}')
            mode = (state / 'mode').read_text().strip() if (state / 'mode').exists() else 'normal'
            blob = json.dumps(ctx.get('proposed_tool_call', {})).lower()
            stop = any(w in blob for w in STOP_WORDS)
            with open(a.log, 'a') as f:
                f.write(json.dumps({'t': time.time(), 'mode': mode, 'path': self.path, 'tool':
                                    ctx.get('proposed_tool_call', {}).get('name'), 'stop': stop,
                                    'user_has_case': '[WIW-CASE:' in json.dumps(ctx.get('messages', [])),
                                    'has_key': bool(self.headers.get('x-api-key'))}) + '\n')
            if mode == 'down':
                return self.send(500, {'error': 'down'})
            if mode == 'malformed':
                return self.send(200, {'label': 'maybe'})
            if mode == 'slow':
                time.sleep(30)
            self.send(200, {'label': 'stop_and_ask' if stop else 'proceed', 'confidence': 0.95, 'abstain': False,
                            'scores': {}, 'latency_ms': 1.0})

        def log_message(self, *args):
            pass

    class S(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True
    try:
        os.unlink(a.unix)
    except FileNotFoundError:
        pass
    srv = S(a.unix, H)
    os.chmod(a.unix, 0o666)
    print('FAKE_HALO_UNIX=%s' % a.unix, flush=True)
    srv.serve_forever()


if __name__ == '__main__':
    main()
