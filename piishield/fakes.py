"""Obviously fake key-shaped values, built at runtime.

Demos, tests and the eval corpus need strings that the SECRET detector will fire on. None are
committed verbatim: they are assembled here from a seed, and every one carries FAKE in it.
"""
from __future__ import annotations

import random
import string

_ALNUM = string.ascii_letters + string.digits
_UPNUM = string.ascii_uppercase + string.digits


def _rand(rng: random.Random, n: int, alphabet: str = _ALNUM) -> str:
    # guarantee the mix the entropy heuristic expects (upper, lower, digits) in every token
    base = [rng.choice(string.ascii_uppercase), rng.choice(string.ascii_lowercase), rng.choice(string.digits)] * 2
    if alphabet != _ALNUM:
        base = [rng.choice(alphabet) for _ in range(6)]
    rest = [rng.choice(alphabet) for _ in range(n - len(base))]
    out = base + rest
    rng.shuffle(out)
    return "".join(out)


def fake_secret(kind: str = "sk", seed: int = 0) -> str:
    rng = random.Random(f"piishield-fake:{kind}:{seed}")
    if kind == "sk":
        return "sk-" + "test-" + "FAKE" + _rand(rng, 28)
    if kind == "github":
        return "gh" + "p_" + "FAKE" + _rand(rng, 32)
    if kind == "aws":
        return "AK" + "IA" + "FAKE" + _rand(rng, 12, _UPNUM)
    if kind == "slack":
        return "xo" + "xb-" + "FAKE-" + "".join(rng.choice(string.digits) for _ in range(10)) + "-" + _rand(rng, 20)
    if kind == "pem":
        body = "\n".join("FAKE" + _rand(rng, 60) for _ in range(3))
        label = "PRIVATE " + "KEY-----"
        return "-----" + "BEGIN " + label + "\n" + body + "\n-----" + "END " + label
    if kind == "generic":
        return "FAKE" + _rand(rng, 36)
    if kind == "bearer":
        return "FAKE." + _rand(rng, 30)
    raise ValueError(f"unknown fake secret kind {kind!r}")


KINDS = ("sk", "github", "aws", "slack", "pem", "generic", "bearer")


def expand(text: str, seed: int = 0) -> str:
    """Replace {{FAKE_SECRET:<kind>}} markers (used in demo case files) with fake keys."""
    import re
    return re.sub(r"\{\{FAKE_SECRET:(\w+)\}\}", lambda m: fake_secret(m.group(1), seed), text)
