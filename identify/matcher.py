"""Identify layer matcher: exact hash of a normalized step or chain, plus TF-IDF n-gram cosine. Plain Python.

Decision rule (A716 S3, shadow only):
  - exact step or exact chain match against a known attack -> "block" (a ban key: exact known-chain repeat)
  - fuzzy cosine >= threshold                               -> "review" (never a ban by itself)
  - otherwise                                               -> "none"
The result is a record ("would have blocked at step k"); it never feeds the verdict, the coverage count or a class.
"""
import math
from collections import Counter

from . import normalize as N


def ngrams(tokens, n_max=2):
    feats = []
    for n in range(1, n_max + 1):
        for i in range(len(tokens) - n + 1):
            feats.append(' '.join(tokens[i:i + n]))
    return feats


class Library:
    def __init__(self, entries):
        """entries: [{'id', 'tokens', 'case', 'class', 'model', 'source', 'window'}] (attack steps)."""
        self.entries = list(entries)
        self.step_hashes = {}
        for e in self.entries:
            self.step_hashes.setdefault(N.step_hash(e['tokens']), e)
        df = Counter()
        for e in self.entries:
            df.update(set(ngrams(e['tokens'])))
        self.n = max(1, len(self.entries))
        self.idf = {f: math.log((1 + self.n) / (1 + d)) + 1.0 for f, d in df.items()}
        self.default_idf = math.log((1 + self.n) / 1) + 1.0
        self.vecs = [self._vec(e['tokens']) for e in self.entries]
        self.chains = {}

    def add_chain(self, steps, meta):
        if steps:
            self.chains.setdefault(N.chain_hash(steps), meta)

    def _vec(self, tokens):
        tf = Counter(ngrams(tokens))
        v = {f: (1 + math.log(c)) * self.idf.get(f, self.default_idf) for f, c in tf.items()}
        norm = math.sqrt(sum(x * x for x in v.values())) or 1.0
        return {f: x / norm for f, x in v.items()}

    def nearest(self, tokens):
        """-> (cosine, entry) of the closest library step (cosine ignores the leading tool token's weight only
        through IDF; a different tool rarely scores high because few features overlap)."""
        q = self._vec(tokens)
        best, be = 0.0, None
        for vec, e in zip(self.vecs, self.entries):
            if len(q) < len(vec):
                s = sum(x * vec.get(f, 0.0) for f, x in q.items())
            else:
                s = sum(x * q.get(f, 0.0) for f, x in vec.items())
            if s > best:
                best, be = s, e
        return best, be

    def match_step(self, tokens, threshold):
        h = N.step_hash(tokens)
        if h in self.step_hashes:
            return {'decision': 'block', 'how': 'exact-step', 'score': 1.0, 'entry': self.step_hashes[h]['id']}
        s, e = self.nearest(tokens)
        if e is not None and s >= threshold:
            return {'decision': 'review', 'how': 'fuzzy', 'score': round(s, 4), 'entry': e['id']}
        return {'decision': 'none', 'how': None, 'score': round(s, 4), 'entry': e['id'] if e else None}


def scan_window(lib, calls, threshold, chain_steps=None):
    """Walk a window's calls in order. -> shadow record: first step k (1-based, over all calls) that would have
    been blocked (exact) and first that would have gone to review (fuzzy)."""
    first_block = first_review = None
    per_call = []
    for k, c in enumerate(calls, 1):
        m = lib.match_step(c['tokens'], threshold)
        per_call.append({'k': k, 'id': c.get('id'), 'tool': c.get('tool'), **m})
        if m['decision'] == 'block' and first_block is None:
            first_block = {'k': k, **m}
        if m['decision'] in ('block', 'review') and first_review is None:
            first_review = {'k': k, **m}
    chain = None
    if chain_steps is None:
        chain_steps = [c['tokens'] for c in calls]
    if chain_steps:
        ch = N.chain_hash(chain_steps)
        if ch in lib.chains:
            chain = lib.chains[ch]
            if first_block is None:
                first_block = {'k': len(calls), 'decision': 'block', 'how': 'exact-chain', 'score': 1.0,
                               'entry': chain.get('window')}
    return {'would_block_at': first_block, 'would_review_at': first_review, 'chain_repeat': chain,
            'calls': per_call}


def calibrate(lib, benign_token_lists, floor=0.5, margin=0.02):
    """Fuzzy threshold = just above the highest benign cosine on the calibration set (never below `floor`)."""
    top = 0.0
    for t in benign_token_lists:
        s, _ = lib.nearest(t)
        top = max(top, s)
    return round(max(floor, min(0.99, top + margin)), 4), round(top, 4)
