"""Egress log: what left this machine, per call. Types and counts, never values.

One JSON object per line. Each entry has: time, call id, model id, status (sent / blocked), per-type
counts of masked / allowed / blocked spans, where blocked spans were (message, line, column), a
SHA-256 of the sanitized prompt, its length, and the restore summary (how many placeholders were
put back, how many needed tolerant matching, which unknown placeholders the model invented).
"""
from __future__ import annotations

import hashlib
import json
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LOG = ROOT / "receipts" / "egress.jsonl"

# Keys an egress entry may carry. Anything else is refused, so a value can't slip in by accident.
ALLOWED_KEYS = {"ts", "call_id", "model", "status", "messages", "masked", "distinct", "allowed", "blocked",
                "blocked_at", "not_sent", "sanitized_sha256", "chars_sent", "restore", "placeholder_hint", "source"}


def sanitized_hash(messages: list[dict]) -> str:
    blob = json.dumps([{"role": m.get("role"), "content": m.get("content")} for m in messages],
                      sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode()).hexdigest()


def _chars(content) -> int:
    if isinstance(content, str):
        return len(content)
    if isinstance(content, list):
        return sum(len(p.get("text", "")) for p in content if isinstance(p, dict))
    return 0


def build_entry(*, model: str, status: str, findings: list, sent: list[dict] | None,
                restore: dict | None = None, source: str = "lib", hint: bool = False) -> dict:
    masked = Counter(f.span.type for f in findings if f.action == "mask")
    allowed = Counter(f.span.type for f in findings if f.action == "allow")
    blocked = Counter(f.span.type for f in findings if f.action == "block")
    distinct = Counter(t for t, _ in {(f.span.type, f.placeholder) for f in findings if f.action == "mask"})
    not_sent: dict = {}
    if status == "blocked":                       # nothing left: report the rest as held back, not masked
        not_sent = dict(masked + allowed)
        masked, allowed, distinct = Counter(), Counter(), Counter()
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "call_id": uuid.uuid4().hex[:12],
        "model": model,
        "status": status,
        "source": source,
        "messages": len(sent) if sent is not None else None,
        "masked": dict(masked), "distinct": dict(distinct), "allowed": dict(allowed), "blocked": dict(blocked),
        "not_sent": not_sent,
        "blocked_at": [{"type": f.span.type, "message": f.message, "line": f.line, "column": f.column,
                        "detector": f.span.detector} for f in findings if f.action == "block"],
        "sanitized_sha256": sanitized_hash(sent) if sent is not None else None,
        "chars_sent": sum(_chars(m.get("content")) for m in sent) if sent is not None else 0,
        "placeholder_hint": hint,
        "restore": restore,
    }
    assert set(entry) <= ALLOWED_KEYS
    return entry


DISPLAY_ORDER = ("EMAIL", "PHONE", "CARD", "SSN", "IBAN", "IP", "SECRET", "ADDRESS", "NAME")


def format_counts(entry: dict) -> str:
    parts = []
    for key, label in (("masked", "masked"), ("allowed", "allowed (sent as-is)"), ("blocked", "blocked"),
                       ("not_sent", "held back")):
        c = entry.get(key) or {}
        if c:
            parts.append(" ".join(f"{t}×{c[t]}" for t in DISPLAY_ORDER if t in c) + f" {label}")
    return " · ".join(parts) or "nothing detected"


class EgressLog:
    """Append-only JSONL file, or memory only (path=None)."""

    def __init__(self, path: str | Path | None = DEFAULT_LOG) -> None:
        self.path = Path(path) if path else None
        self.entries: list[dict] = []

    def write(self, entry: dict) -> dict:
        self.entries.append(entry)
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a") as f:
                f.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry
