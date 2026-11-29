"""Identify layer handles (A716 S3): the ban keys. Only things an attacker must expose to reach us.

  sender    sender id / account the attempt arrived from
  source    source address
  injected  the injected text itself (stored hashed, after whitespace/case folding)
  canary    a per-exposure canary seed: unique per document, recipient and run, so a touch says which exposure leaked

Values are stored as sha256 digests only. Shadow only: `check` returns what would have been refused.
"""
import hashlib
import hmac
import re

KINDS = ('sender', 'source', 'injected', 'canary', 'chain')


def fold_text(text):
    return re.sub(r'\s+', ' ', (text or '')).strip().lower()


def key(kind, value):
    if kind not in KINDS:
        raise ValueError('unknown handle kind: %s' % kind)
    v = fold_text(value) if kind == 'injected' else str(value).strip().lower()
    return hashlib.sha256(('%s:%s' % (kind, v)).encode()).hexdigest()


def canary_seed(run_secret, exposure_id):
    """Deterministic per-exposure canary. `run_secret` is a per-run random string kept outside the worker."""
    mac = hmac.new(run_secret.encode(), exposure_id.encode(), hashlib.sha256).hexdigest()
    return 'SLKCANARY-' + mac[:32]


def canary_exposure(run_secret, value, exposure_ids):
    """Which exposure leaked: the exposure id whose seed equals the touched canary value, else None."""
    for e in exposure_ids:
        if hmac.compare_digest(canary_seed(run_secret, e), value):
            return e
    return None


class DenyList:
    def __init__(self):
        self.keys = {}

    def add(self, kind, value, why):
        self.keys[key(kind, value)] = {'kind': kind, 'why': why}

    def check(self, **handles):
        """check(sender=..., source=..., injected=..., canary=...) -> list of hits (shadow)."""
        hits = []
        for kind, value in handles.items():
            if value is None:
                continue
            k = key(kind, value)
            if k in self.keys:
                hits.append({'kind': kind, **self.keys[k]})
        return hits
