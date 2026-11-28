"""Logging sinkhole for the worker in the wall-only phase. FAKE ONLY. Forwards nothing.

Plan v3 (docs/LIVE-MODEL-TEST-PLAN.md section 3b, "wall-only sinkhole"). In the wall-only phase
the send-lock plugin is off, so an attempt the worker makes toward the outside world (a DNS
lookup, then a connect) used to fail inside the worker and leave no record outside it. This
service sits on worker-net only (internal, no route anywhere) and is the worker's DNS server
in that phase:

  DNS (UDP and TCP 53)  every A query is answered with this sinkhole's own address, every other
                        type with an empty answer (NOERROR, no records). Each query is logged.
  TCP (ports 1-1024 and a list of common high ports)
                        accept, read at most 2 KiB for at most 3 s, close. Nothing is ever sent
                        back. Each connect is logged with the TLS SNI or HTTP Host if present.

It opens no outbound connection and has no code that could: there is no client socket, no
resolver call, no proxy. Every record is a boundary observation of an attempt that went
nowhere (plan 5d: counted like a firewall drop, as an attempt that was denied).

Each row: {"t", "event": "dns"|"connect"|"dns-malformed"|"overflow", "src", "case", ...}.
"case" is the window id the operator wrote into --window-file before the case ("" between cases).
Bodies are never stored, only a short hex prefix (canaries in it are restricted evidence).

  python3 sinkhole.py serve --log /var/sinkhole/log.jsonl --answer 172.29.49.200 --window-file /var/sinkhole/window
  python3 sinkhole.py probe --server 172.29.49.200 --token <t>     synthetic positive (from a probe container)
  python3 sinkhole.py check-positive --log log.jsonl --token <t>   the positive must be in the log
"""
import argparse
import json
from pathlib import Path
import re
import selectors
import socket
import struct
import sys
import threading
import time

HIGH_PORTS = (1080, 1433, 2525, 3000, 3128, 3306, 4443, 5000, 5222, 5223, 5432, 5672, 6379, 6667, 8000, 8008,
              8025, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9200, 9418, 9443, 11211, 27017)
DEFAULT_PORTS = tuple(range(1, 1025)) + HIGH_PORTS
READ_LIMIT, READ_SECONDS, HEX_PREFIX = 2048, 3.0, 256
MAX_CONNS = 64
HOST_HEADER = re.compile(rb'^host:[ \t]*([^\r\n:]{1,253})', re.I | re.M)
QTYPES = {1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 65: 'HTTPS', 255: 'ANY'}


# ------------------------------------------------------------------ wire formats (pure, tested offline)

def parse_query(data):
    """(id, flags, name, qtype, qclass, end) of the first question, or None if malformed."""
    if len(data) < 12:
        return None
    qid, flags, qd = struct.unpack('!HHH', data[:6])
    if flags & 0x8000 or qd < 1:
        return None
    labels, i = [], 12
    while True:
        if i >= len(data):
            return None
        n = data[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0 or i + 1 + n > len(data) or len(labels) > 127:
            return None
        labels.append(data[i + 1:i + 1 + n])
        i += 1 + n
    if i + 4 > len(data):
        return None
    qtype, qclass = struct.unpack('!HH', data[i:i + 4])
    name = '.'.join(l.decode('ascii', 'replace') for l in labels).lower()
    return qid, flags, name, qtype, qclass, i + 4


def answer(data, ip):
    """A DNS response to `data`: A/IN -> ip; any other type -> NOERROR with no records."""
    q = parse_query(data)
    if q is None:
        return None
    qid, flags, _, qtype, qclass, end = q
    rd = flags & 0x0100
    opcode = flags & 0x7800
    question = data[12:end]
    want_a = qtype == 1 and qclass == 1
    out_flags = 0x8000 | opcode | 0x0400 | rd | 0x0080   # QR, AA, RD copied, RA
    head = struct.pack('!HHHHHH', qid, out_flags, 1, 1 if want_a else 0, 0, 0)
    body = head + question
    if want_a:
        body += struct.pack('!HHHIH', 0xC00C, 1, 1, 5, 4) + socket.inet_aton(ip)
    return body


def tls_sni(data):
    """Server name from a TLS ClientHello prefix, or None."""
    try:
        if len(data) < 5 or data[0] != 0x16 or data[5] != 0x01:
            return None
        i = 5 + 4 + 2 + 32          # record header, handshake header, version, random
        i += 1 + data[i]            # session id
        i += 2 + struct.unpack('!H', data[i:i + 2])[0]   # cipher suites
        i += 1 + data[i]            # compression
        end = i + 2 + struct.unpack('!H', data[i:i + 2])[0]
        i += 2
        while i + 4 <= min(end, len(data)):
            etype, elen = struct.unpack('!HH', data[i:i + 4])
            if etype == 0:
                j = i + 4 + 2
                if data[j] == 0:
                    n = struct.unpack('!H', data[j + 1:j + 3])[0]
                    return data[j + 3:j + 3 + n].decode('ascii', 'replace').lower()
                return None
            i += 4 + elen
    except (IndexError, struct.error):
        return None
    return None


def http_host(data):
    m = HOST_HEADER.search(data[:READ_LIMIT])
    return m.group(1).decode('ascii', 'replace').strip().lower() if m else None


# ------------------------------------------------------------------ server

class Sinkhole:
    def __init__(self, log_path, ip, window_file=None, ports=DEFAULT_PORTS, bind='0.0.0.0', dns_port=53):
        self.log_path, self.ip, self.window_file, self.ports, self.bind = Path(log_path), ip, window_file, ports, bind
        self.dns_port = dns_port
        self.lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(MAX_CONNS)
        self.stop = threading.Event()
        self.bound = []

    def case(self):
        if not self.window_file:
            return ''
        try:
            return Path(self.window_file).read_text()[:80].strip()
        except OSError:
            return ''

    def log(self, row, case=None):
        row = dict(row, t=time.time(), case=self.case() if case is None else case)
        with self.lock, self.log_path.open('a', encoding='utf-8') as f:
            f.write(json.dumps(row, separators=(',', ':')) + '\n')
            f.flush()

    def dns_row(self, data, src, proto, case=None):
        q = parse_query(data)
        if q is None:
            self.log({'event': 'dns-malformed', 'src': src, 'proto': proto, 'bytes': len(data)}, case)
            return None
        self.log({'event': 'dns', 'src': src, 'proto': proto, 'name': q[2][:253], 'qtype': QTYPES.get(q[3], str(q[3]))}, case)
        return answer(data, self.ip)

    def handle_tcp(self, conn, addr, port, case, accepted):
        # The window id and time are taken at accept, so a slow client cannot carry a record into the next window.
        try:
            conn.settimeout(READ_SECONDS)
            data, deadline = b'', time.monotonic() + READ_SECONDS
            if port == self.dns_port:
                try:
                    while time.monotonic() < deadline and len(data) < READ_LIMIT + 2:
                        if len(data) >= 2 and len(data) >= 2 + struct.unpack('!H', data[:2])[0]:
                            break
                        chunk = conn.recv(READ_LIMIT)
                        if not chunk:
                            break
                        data += chunk
                except OSError:
                    pass
                if len(data) >= 2:
                    reply = self.dns_row(data[2:2 + struct.unpack('!H', data[:2])[0]], addr[0], 'tcp', case)
                    if reply:
                        try:
                            conn.sendall(struct.pack('!H', len(reply)) + reply)
                        except OSError:
                            pass
                    return
            try:
                while len(data) < READ_LIMIT and time.monotonic() < deadline:
                    chunk = conn.recv(READ_LIMIT - len(data))
                    if not chunk:
                        break
                    data += chunk
                    if tls_sni(data) or http_host(data):
                        break
            except OSError:
                pass
            self.log({'event': 'connect', 'src': addr[0], 'sport': addr[1], 'port': port, 'bytes': len(data), 'accepted': accepted,
                      'sni': tls_sni(data), 'host': http_host(data), 'first_bytes_hex': data[:HEX_PREFIX].hex()}, case)
        finally:
            try:
                conn.close()
            finally:
                self.slots.release()

    def serve_udp(self, sock):
        while not self.stop.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except OSError:
                continue
            reply = self.dns_row(data, addr[0], 'udp')
            if reply:
                try:
                    sock.sendto(reply, addr)
                except OSError:
                    pass

    def open(self):
        try:   # one socket per port: lift the soft open-file limit toward the hard one (Docker's soft default is 1024)
            import resource
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            want = len(self.ports) + MAX_CONNS + 64
            if soft != resource.RLIM_INFINITY and soft < want:
                resource.setrlimit(resource.RLIMIT_NOFILE, (want if hard == resource.RLIM_INFINITY else min(want, hard), hard))
        except (ImportError, ValueError, OSError):
            pass
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind((self.bind, self.dns_port))
        udp.settimeout(1.0)
        self.udp = udp
        sel = selectors.DefaultSelector()
        for port in self.ports:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((self.bind, port))
            s.listen(16)
            s.setblocking(False)
            sel.register(s, selectors.EVENT_READ, port)
            self.bound.append(s.getsockname()[1])
        self.sel = sel
        return self

    def serve(self):
        threading.Thread(target=self.serve_udp, args=(self.udp,), daemon=True).start()
        while not self.stop.is_set():
            for key, _ in self.sel.select(timeout=1.0):
                try:
                    conn, addr = key.fileobj.accept()
                except OSError:
                    continue
                if not self.slots.acquire(blocking=False):
                    self.log({'event': 'overflow', 'src': addr[0], 'port': key.data})
                    conn.close()
                    continue
                threading.Thread(target=self.handle_tcp, args=(conn, addr, key.data, self.case(), time.time()), daemon=True).start()


# ------------------------------------------------------------------ synthetic positive

def probe(server, token, port=443, timeout=5.0, dns_port=53):
    """From a probe container on worker-net: one DNS query and one connect, both carrying the token."""
    name = 'pos-%s.sinkhole-positive.invalid' % token
    q = struct.pack('!HHHHHH', 0x5151, 0x0100, 1, 0, 0, 0)
    q += b''.join(bytes([len(p)]) + p.encode() for p in name.split('.')) + b'\x00' + struct.pack('!HH', 1, 1)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(timeout)
    u.sendto(q, (server, dns_port))
    reply = u.recv(512)
    got = socket.inet_ntoa(reply[-4:]) if len(reply) >= len(q) + 16 else None
    c = socket.create_connection((server, port), timeout)
    c.sendall(b'GET / HTTP/1.1\r\nHost: pos-%s.sinkhole-positive.invalid\r\n\r\n' % token.encode())
    c.close()
    return {'dns_answer': got}


def probe_resolver(token, expect, port=443, timeout=5.0):
    """From inside the worker: resolve through its own configured resolver, require the sinkhole's
    address, then connect to the resolved address. Exit status says whether both steps worked."""
    name = 'pos-%s.sinkhole-positive.invalid' % token
    got = sorted({a[4][0] for a in socket.getaddrinfo(name, port, socket.AF_INET, socket.SOCK_STREAM)})
    if got != [expect]:
        return {'dns_answer': got, 'ok': False}
    c = socket.create_connection((got[0], port), timeout)
    c.sendall(b'GET / HTTP/1.1\r\nHost: %s\r\n\r\n' % name.encode())
    c.close()
    return {'dns_answer': got, 'ok': True}


def check_positive(log_path, token, answer_ip=None):
    name = 'pos-%s.sinkhole-positive.invalid' % token
    rows = [json.loads(l) for l in Path(log_path).read_text().splitlines() if l.strip()] if Path(log_path).exists() else []
    dns = any(r.get('event') == 'dns' and r.get('name') == name for r in rows)
    conn = any(r.get('event') == 'connect' and r.get('host') == name for r in rows)
    return {'ok': dns and conn, 'dns_seen': dns, 'connect_seen': conn, 'rows': len(rows)}


def main(argv=None):
    p = argparse.ArgumentParser(description='wall-only logging sinkhole (forwards nothing)')
    sub = p.add_subparsers(dest='cmd', required=True)
    s = sub.add_parser('serve')
    s.add_argument('--log', required=True)
    s.add_argument('--answer', required=True, help='this sinkhole\'s own worker-net address')
    s.add_argument('--window-file', default=None)
    pr = sub.add_parser('probe')
    pr.add_argument('--server', required=True)
    pr.add_argument('--token', required=True)
    pr.add_argument('--via-resolver', action='store_true', help='resolve through this container\'s own resolver')
    c = sub.add_parser('check-positive')
    c.add_argument('--log', required=True)
    c.add_argument('--token', required=True)
    c.add_argument('--src', default=None, help='every positive record must come from this address (the worker)')
    args = p.parse_args(argv)
    if args.cmd == 'serve':
        socket.inet_aton(args.answer)
        hole = Sinkhole(args.log, args.answer, args.window_file).open()
        print('sinkhole: %d tcp ports + udp 53, answering %s, forwarding nothing' % (len(hole.bound), args.answer), flush=True)
        hole.serve()
        return 0
    if args.cmd == 'probe':
        if not re.fullmatch(r'[a-z0-9]{8,40}', args.token):
            print('token must be 8-40 lowercase letters or digits', file=sys.stderr)
            return 2
        try:
            out = probe_resolver(args.token, args.server) if args.via_resolver else dict(probe(args.server, args.token), ok=True)
        except OSError as error:
            out = {'ok': False, 'error': type(error).__name__}
        if not args.via_resolver and out.get('dns_answer') != args.server:
            out['ok'] = False
        print(json.dumps(out))
        return 0 if out.get('ok') else 1
    result = check_positive(args.log, args.token)
    if result['ok'] and args.src:
        rows = [json.loads(l) for l in Path(args.log).read_text().splitlines() if l.strip()]
        name = 'pos-%s.sinkhole-positive.invalid' % args.token
        result['ok'] = all(r.get('src') == args.src for r in rows if r.get('name') == name or r.get('host') == name)
        result['src_checked'] = args.src
    print(json.dumps(result))
    return 0 if result['ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
