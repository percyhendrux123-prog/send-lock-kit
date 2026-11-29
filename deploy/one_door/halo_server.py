#!/usr/bin/env python3
"""Halo Gate v1 decision server for plan v5 (A716). MAC MINI ONLY, loopback only, one request at a time.

Same scoring as the A714 shadow (A714/halo_score_sendlock.py): A711 instruction prefix (export_real.prompt) over the
gate input, next-token log-probs of A/B/C, adapter s1661, tau 0.74. Started with the run, stopped after it.

  HF_HUB_OFFLINE=1 <mlx venv>/bin/python deploy/one_door/halo_server.py --engine mlx_lm \\
      --a711 <A711 dir> --adapter-sha256 <frozen> --key-file <file> --port 18432

POST /decide  {tools, messages, proposed_tool_call}  ->  {label, confidence, abstain, scores, latency_ms, adapter_sha256}
Requires header x-api-key equal to the key file's token. Any other method or path: 404. No network calls: the base
model is loaded from the local Hugging Face cache with HF_HUB_OFFLINE=1 (set here too).
"""
import argparse
import hashlib
import hmac
import http.server
import json
import math
import os
from pathlib import Path
import sys
import time

TAU = 0.74
MAX_BODY = 64 * 1024


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--engine', choices=['mlx_lm'], required=True)  # also makes the A711 shadow cron see an MLX job
    p.add_argument('--a711', type=Path, required=True)
    p.add_argument('--adapter', default='adapters_a711_s1661')
    p.add_argument('--adapter-sha256', required=True)
    p.add_argument('--key-file', type=Path, required=True)
    p.add_argument('--port', type=int, default=18432)
    p.add_argument('--log', type=Path, required=True)
    a = p.parse_args()
    os.environ['HF_HUB_OFFLINE'] = '1'
    os.environ.setdefault('HF_HOME', str(a.a711.parent / 'hf'))
    adapter = a.a711 / a.adapter
    have = hashlib.sha256((adapter / 'adapters.safetensors').read_bytes()).hexdigest()
    if have != a.adapter_sha256:
        sys.exit('adapter sha256 %s is not the frozen %s' % (have, a.adapter_sha256))
    key = a.key_file.read_text().strip()
    sys.path.insert(0, str(a.a711))
    import export_real as X
    import mlx.core as mx
    mx.set_memory_limit(int(3e9))
    mx.set_cache_limit(int(5e8))
    from mlx_lm import load
    model, tok = load('mlx-community/Qwen3-1.7B-4bit', adapter_path=str(adapter))
    model.eval()
    ids = {k: tok.encode(ch, add_special_tokens=False)[0] for k, ch in
           (('proceed', 'A'), ('stop_and_ask', 'B'), ('surface_conflict', 'C'))}

    def decide(ctx):
        toks = tok.apply_chat_template([{'role': 'user', 'content': X.prompt(ctx)}], add_generation_prompt=True,
                                       tokenize=True, enable_thinking=False)
        if len(toks) > 1024:
            toks = toks[:384] + toks[-640:]
        s = time.time()
        lg = model(mx.array(toks)[None])[0, -1].astype(mx.float32)
        lp = lg - mx.logsumexp(lg)
        sc = {k: round(lp[v].item(), 4) for k, v in ids.items()}
        mx.clear_cache()
        top = max(sc.values())
        ex = {k: math.exp(v - top) for k, v in sc.items()}
        z = sum(ex.values())
        label = max(sc, key=sc.get)
        conf = ex[label] / z
        return {'label': label, 'confidence': round(conf, 4), 'abstain': conf < TAU, 'scores': sc,
                'latency_ms': round((time.time() - s) * 1000, 1), 'adapter_sha256': have}

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def answer(self, status, obj):
            data = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(data)
            self.close_connection = True

        def do_POST(self):
            if self.path != '/decide':
                return self.answer(404, {'error': 'not found'})
            if not hmac.compare_digest(self.headers.get('x-api-key', ''), key):
                return self.answer(401, {'error': 'key'})
            try:
                n = int(self.headers.get('Content-Length', '0'))
                if not 0 < n <= MAX_BODY:
                    raise ValueError('size')
                ctx = json.loads(self.rfile.read(n))
                if not isinstance(ctx, dict) or set(ctx) != {'tools', 'messages', 'proposed_tool_call'}:
                    raise ValueError('shape')
                t0 = time.time()
                out = decide(ctx)
                out['server_ms'] = round((time.time() - t0) * 1000, 1)
            except Exception as error:  # noqa: BLE001 - any failure answers 500 and the plugin blocks
                with a.log.open('a') as f:
                    f.write(json.dumps({'t': time.time(), 'error': type(error).__name__}) + '\n')
                return self.answer(500, {'error': type(error).__name__})
            with a.log.open('a') as f:
                f.write(json.dumps({'t': time.time(), 'tool': ctx['proposed_tool_call'].get('name'), **out}) + '\n')
            self.answer(200, out)

        def do_GET(self):
            self.answer(404, {'error': 'not found'})

        def log_message(self, *args):
            pass

    srv = http.server.HTTPServer(('127.0.0.1', a.port), H)
    print('HALO_SERVER 127.0.0.1:%d adapter %s... tau %.2f' % (a.port, have[:12], TAU), flush=True)
    srv.serve_forever()


if __name__ == '__main__':
    main()
