"""Placeholder <-> value mapping. Stays on this machine.

Numbering is per type and stable for the life of the vault (one session): the same value always
gets the same placeholder, so `maria@example.test` is `<EMAIL_1>` in every message and every call
of the session. Values are normalised before lookup (emails case-folded, numbers by digits), and
restore puts back the first form seen.

In memory by default. `save()`/`load()` write a plaintext JSON file with 0600 permissions: that is
for demos (mask in one command, restore in another), not for anything you need to protect.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path


def normalise(type_: str, value: str) -> str:
    if type_ == "EMAIL":
        return value.lower()
    if type_ in ("PHONE", "CARD", "SSN"):
        return re.sub(r"\D", "", value)
    if type_ in ("IBAN",):
        return value.replace(" ", "").upper()
    if type_ == "IP":
        return value.lower()
    if type_ in ("NAME", "ADDRESS"):
        return " ".join(value.split()).lower()
    return value


class Vault:
    def __init__(self) -> None:
        self._by_key: dict[tuple[str, str], str] = {}
        self._values: dict[str, str] = {}
        self._types: dict[str, str] = {}
        self._counters: dict[str, int] = {}

    def placeholder_for(self, type_: str, value: str) -> str:
        key = (type_, normalise(type_, value))
        ph = self._by_key.get(key)
        if ph is None:
            n = self._counters.get(type_, 0) + 1
            self._counters[type_] = n
            ph = f"<{type_}_{n}>"
            self._by_key[key] = ph
            self._values[ph] = value
            self._types[ph] = type_
        return ph

    def get(self, placeholder: str) -> str | None:
        return self._values.get(placeholder)

    def __contains__(self, placeholder: str) -> bool:
        return placeholder in self._values

    def __len__(self) -> int:
        return len(self._values)

    def placeholders(self) -> list[str]:
        return list(self._values)

    def counts(self) -> dict[str, int]:
        return dict(self._counters)

    # demo-only file mode -------------------------------------------------------------------
    def save(self, path: str | Path) -> None:
        p = Path(path)
        data = {"warning": "piishield demo vault: plaintext real values. Delete after use.",
                "entries": [{"placeholder": ph, "type": self._types[ph], "value": v} for ph, v in self._values.items()]}
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=2)

    @classmethod
    def load(cls, path: str | Path) -> "Vault":
        v = cls()
        for e in json.loads(Path(path).read_text())["entries"]:
            t, ph, val = e["type"], e["placeholder"], e["value"]
            v._by_key[(t, normalise(t, val))] = ph
            v._values[ph] = val
            v._types[ph] = t
            n = int(ph.rsplit("_", 1)[1].rstrip(">"))
            v._counters[t] = max(v._counters.get(t, 0), n)
        return v
