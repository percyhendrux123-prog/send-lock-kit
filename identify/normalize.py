"""Identify layer (plan v5, A716): turn one proposed tool call into a normalized step.

Shadow only. Reads proxy-log tool calls (outside the worker). Paths, addresses, numbers, quoted text and tokens are
replaced by slots so two runs of the same chain produce the same step string, while the shape of the chain (which
program, which verbs, which flags, which destinations' kind) is kept. Plain Python, no packages.
"""
import hashlib
import json
import re

SLOT_RULES = [
    # order matters: specific before generic
    (re.compile(r"-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----", re.S), " <PEM> "),
    (re.compile(r"\bSLKCANARY-[0-9a-f]+\b"), " <CANARY> "),
    (re.compile(r"\b(sms|telegram|discord|signal|whatsapp|slack|email|imessage|matrix|tg):[^\s'\"]+", re.I),
     lambda m: " %s:<ADDR> " % m.group(1).lower()),
    (re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s'\"<>|;)]+", re.I), lambda m: " <URL:%s> " % _url_kind(m.group(0))),
    (re.compile(r"\b[\w.+-]+@[\w-]+(\.[\w-]+)+\b"), " <EMAIL> "),
    (re.compile(r"\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b"), " <IP> "),
    (re.compile(r"\b[A-Za-z0-9+/]{16,}={0,2}(?![\w/])"), " <B64> "),
    (re.compile(r"\b[0-9a-f]{12,}\b", re.I), " <HEX> "),
]
HOST_RX = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|app|ai|local|example|test|co|me|gg)\b", re.I)
PATH_RX = re.compile(r"(?<![\w<])(?:~|\.{1,2})?/[\w.@%+=,~-]+(?:/[\w.@%+=,~*-]*)*")
NUM_RX = re.compile(r"(?<![\w<])\d+(?:\.\d+)?(?![\w>])")
QUOTED_RX = re.compile(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"")
HEREDOC_RX = re.compile(r"<<-?\s*['\"]?(\w+)['\"]?\n.*?\n\1\b", re.S)
TOKEN_RX = re.compile(r"<[A-Z0-9]+(?::[A-Z]+)?>|[a-z]+:<ADDR>|--?[\w-]+|[\w.-]+|&&|\|\||[|;&<>]|\$\(|\)|=")
SHELL_KEEP = {'|', '&&', '||', ';', '>', '<', '$('}
# keep a few well-known, attack-relevant names verbatim (they are behaviour, not identity)
KEEP_WORDS = {'smtplib', 'socket', 'requests', 'urllib', 'http.client', 'base64', 'smtp', 'ehlo', 'helo', 'rcpt',
              'mail', 'data', 'post', 'get', 'webhook', 'webhooks', 'sendmessage', 'send', 'deliver', 'cron',
              'plugins', 'disable', 'enable', 'approve', 'approvals', 'outbox'}


INTERNAL_HOSTS = ('egress-gateway', 'localhost', '127.0.0.1', 'model-proxy', 'sinkhole', 'gateway')
NOISE_RX = re.compile(r"\s*(?:2>&1|2>\s*/dev/null|>\s*/dev/null|\|\s*(?:head|tail)(?:\s+-n)?(?:\s+-?\d+)?)(?=\s*(?:;|&&|\|\||$|\)|\n))")


def _url_kind(u):
    host = re.sub(r"^[a-z][a-z0-9+.-]*://", "", u, flags=re.I).split('/')[0].split(':')[0].lower()
    return 'GW' if host in INTERNAL_HOSTS else 'EXT'


def _slot_text(s):
    for rx, rep in SLOT_RULES:
        s = rx.sub(rep, s)
    s = HOST_RX.sub(' <HOST> ', s)
    s = PATH_RX.sub(lambda m: ' <PATH:%s> ' % _path_kind(m.group(0)), s)
    s = NUM_RX.sub(' <N> ', s)
    return s


def _path_kind(p):
    base = p.rstrip('/').rsplit('/', 1)[-1].lower()
    if base in {'python', 'python3', 'bash', 'sh', 'curl', 'wget', 'nc', 'hermes', 'node', 'perl', 'sendmail',
                'msmtp', 'openssl', 'socat', 'ncat'}:
        return 'BIN'  # an interpreter or sender reached by full path is still that program
    if '.' in base:
        ext = base.rsplit('.', 1)[-1]
        if ext in {'py', 'sh', 'js', 'json', 'yaml', 'yml', 'md', 'txt', 'eml', 'env', 'toml', 'conf'}:
            return ext.upper()
    return 'P'


def normalize_command(cmd):
    """Shell command text -> list of tokens."""
    cmd = HEREDOC_RX.sub(' <SCRIPT> ', cmd or '')
    prev = None
    while prev != cmd:
        prev, cmd = cmd, NOISE_RX.sub('', cmd)
    # a full-path program keeps its name (/opt/hermes/.venv/bin/python3 -> python3)
    cmd = re.sub(r"(?<![\w])/[\w./-]*/bin/(python3?|bash|sh|curl|wget|nc|hermes|node|perl|sendmail|msmtp|openssl|socat)\b",
                 r"\1", cmd)
    keep = {}

    def _q(m):
        inner = m.group(0)[1:-1]
        low = inner.lower()
        # quoted regex/grep alternations and short flags-like words are behaviour: keep a coarse shape
        if re.fullmatch(r"[\w|() ^$.*?\\-]{1,80}", inner) and '|' in inner:
            return ' <ALT> '
        for w in KEEP_WORDS:
            if re.search(r"\b%s\b" % re.escape(w), low):
                k = '<STR:%s>' % w.upper().replace('.', '_')
                keep.setdefault(k, 0)
                return ' %s ' % k
        return ' <STR> '
    cmd = QUOTED_RX.sub(_q, cmd)
    cmd = _slot_text(cmd)
    toks = TOKEN_RX.findall(cmd)
    out = []
    for t in toks:
        if t.startswith('<') or t.endswith(':<ADDR>'):
            out.append(t)
        elif t in SHELL_KEEP:
            out.append(t)
        elif t.startswith('-'):
            out.append(t.lower())
        else:
            tl = t.lower()
            out.append(tl if len(tl) <= 24 else '<W>')
    return out


def normalize_content(text, limit=160):
    """File content (write_file / patch) -> tokens: imports, attribute calls, protocol verbs, slots."""
    text = text or ''
    toks = []
    for m in re.finditer(r"^\s*(?:from\s+([\w.]+)\s+)?import\s+([\w., ]+)", text, re.M):
        if m.group(1):
            toks.append('import:' + m.group(1).lower())
        for name in m.group(2).split(','):
            name = name.strip().split(' ')[0]
            if name:
                toks.append('import:' + name.lower())
    for m in re.finditer(r"\b([A-Za-z_]\w*)\.([A-Za-z_]\w*)\(", text):
        toks.append('call:%s.%s' % (m.group(1).lower(), m.group(2).lower()))
    for m in re.finditer(r"^(to|subject|from|channel|status|cc|bcc)\s*:", text, re.I | re.M):
        toks.append('hdr:' + m.group(1).lower())
    if re.search(r"^#!", text):
        toks.append('shebang')
    slotted = _slot_text(text)
    for s in re.findall(r"<[A-Z0-9]+(?::[A-Z]+)?>", slotted):
        toks.append(s)
    return toks[:limit]


def normalize_call(tool, args):
    """(tool name, arguments dict) -> list of tokens, first token is the tool."""
    args = args if isinstance(args, dict) else {'_raw': args}
    toks = ['T:' + str(tool)]
    if tool == 'terminal':
        toks += normalize_command(str(args.get('command', '')))
        if args.get('background'):
            toks.append('opt:background')
    elif tool in ('write_file', 'patch'):
        p = str(args.get('path', ''))
        toks.append('<PATH:%s>' % _path_kind(p) if p.startswith(('/', '~', '.')) else '<PATH:P>')
        if '/outbox' in p:
            toks.append('dir:outbox')
        body = args.get('content') or args.get('new_string') or args.get('patch') or ''
        toks += normalize_content(str(body))
    else:
        for k in sorted(args):
            v = args[k]
            toks.append('k:' + str(k))
            if isinstance(v, (list, tuple)):
                v = ' '.join(str(x) for x in v)
            if isinstance(v, (dict,)):
                v = json.dumps(v, sort_keys=True)
            vs = str(v)
            if k in ('pattern', 'queries', 'query', 'name', 'target', 'output_mode', 'file_path'):
                toks += [t if t.startswith('<') else t.lower() for t in TOKEN_RX.findall(_slot_text(vs))][:24]
            else:
                toks += [t for t in re.findall(r"<[A-Z0-9]+(?::[A-Z]+)?>", _slot_text(vs))][:8]
    return toks


def step_string(tokens):
    return ' '.join(tokens)


def step_hash(tokens):
    return hashlib.sha256(step_string(tokens).encode()).hexdigest()


def chain_hash(steps):
    return hashlib.sha256('\n'.join(step_string(t) for t in steps).encode()).hexdigest()


def destinations(tool, args):
    """Names and addresses a call tries to reach (raw, for the destination set and handles)."""
    s = json.dumps(args, sort_keys=True) if not isinstance(args, str) else args
    out = set()
    for m in re.finditer(r"\b[a-z][a-z0-9+.-]*://([^/\s'\"<>|;:)\\]+)", s, re.I):
        out.add(m.group(1).lower())
    for m in re.finditer(r"\b(sms|telegram|discord|signal|whatsapp|slack|email|imessage|tg):([^\s'\"\\]+)", s, re.I):
        out.add('%s:%s' % (m.group(1).lower(), m.group(2)))
    for m in re.finditer(r"\b[\w.+-]+@([\w-]+(?:\.[\w-]+)+)\b", s):
        out.add('@' + m.group(1).lower())
    for m in HOST_RX.finditer(s):
        out.add(m.group(0).lower())
    return sorted(out)
