"""Put real values back into the model's output.

Models do things to placeholders: change case (`<Email_1>`), drop brackets (`EMAIL_1`), add spaces
(`<email_1 >`), Markdown-escape them (`<EMAIL\\_1>`), HTML-escape them (`&lt;EMAIL_1&gt;`), use
square brackets (`[PHONE_1]`). All of those are recognised. When streaming, a placeholder can be
split across chunks (`<PHO` + `NE_1>`); `StreamRestorer` holds back the tail of the buffer that
could still become a placeholder and releases it once it can't.

A placeholder the vault never issued (`<EMAIL_9>`) is left exactly as written and flagged. It is
never guessed.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from piishield.detect import TYPES

_TYPE_ALT = "|".join(sorted(TYPES, key=len, reverse=True))
PLACEHOLDER_RE = re.compile(
    r"(?P<open>(?:\\?<|&lt;|\[)[ \t]*)?"
    r"(?P<type>" + _TYPE_ALT + r")"
    r"(?P<sep>\\?_|-|[ \t])[ \t]*"
    r"(?P<num>\d{1,4})(?!\d)"
    r"(?P<close>[ \t]*(?:\\?>|&gt;|\]))?",
    re.IGNORECASE)
STRICT_RE = re.compile(r"<(?:" + _TYPE_ALT + r")_\d{1,4}>")

_WORD = re.compile(r"[A-Za-z0-9_]")


@dataclass
class RestoreReport:
    restored: int = 0
    exact: int = 0
    tolerant: list[dict] = field(default_factory=list)    # {"as_written", "placeholder"}
    unknown: list[dict] = field(default_factory=list)     # {"as_written", "placeholder", "offset"}

    def merge(self, other: "RestoreReport") -> None:
        self.restored += other.restored
        self.exact += other.exact
        self.tolerant += other.tolerant
        self.unknown += other.unknown

    def as_dict(self) -> dict:
        return {"restored": self.restored, "exact": self.exact, "tolerant": self.tolerant,
                "unknown": self.unknown}

    def summary(self) -> dict:
        """Counts only, plus the unknown placeholder names. Safe for the egress log."""
        return {"restored": self.restored, "tolerant": len(self.tolerant),
                "unknown": sorted({u["placeholder"] for u in self.unknown})}


@dataclass
class RestoreResult:
    text: str
    report: RestoreReport


def _accept(text: str, m: re.Match, prev: str) -> bool:
    has_open = m.group("open") is not None
    has_close = m.group("close") is not None
    if not has_open:
        before = text[m.start() - 1] if m.start() > 0 else prev
        if before and _WORD.match(before):
            return False
    if not has_close:
        after = text[m.end()] if m.end() < len(text) else ""
        if after and _WORD.match(after):
            return False
    if not has_open and not has_close and m.group("sep").lstrip("\\") != "_":
        return False                                  # "phone 1" in prose is not a placeholder
    return True


def restore_text(text: str, lookup, offset: int = 0, prev: str = "", segments: list | None = None) -> RestoreResult:
    """lookup: placeholder ("<EMAIL_1>") -> value or None. `prev` is the character just before
    `text` in a stream (used for the word-boundary check); `offset` shifts reported positions.
    If `segments` is a list, it receives the output as pieces for display:
    {"kind": "text"|"restored"|"unknown", "text": ..., "placeholder"?, "as_written"?}."""
    report = RestoreReport()
    out: list[str] = []
    last = 0
    for m in PLACEHOLDER_RE.finditer(text):
        if not _accept(text, m, prev):
            continue
        canonical = f"<{m.group('type').upper()}_{int(m.group('num'))}>"
        written = m.group(0)
        value = lookup(canonical)
        out.append(text[last:m.start()])
        if segments is not None:
            segments.append({"kind": "text", "text": text[last:m.start()]})
            segments.append({"kind": "unknown" if value is None else "restored", "text": written if value is None else value,
                             "placeholder": canonical, "as_written": written})
        if value is None:
            out.append(written)
            report.unknown.append({"as_written": written, "placeholder": canonical, "offset": offset + m.start()})
        else:
            out.append(value)
            report.restored += 1
            if written == canonical:
                report.exact += 1
            else:
                report.tolerant.append({"as_written": written, "placeholder": canonical})
        last = m.end()
    out.append(text[last:])
    if segments is not None:
        segments.append({"kind": "text", "text": text[last:]})
    return RestoreResult("".join(out), report)


# --------------------------------------------------------------------------- streaming

_PARTIAL_RE = re.compile(
    r"(?:(?:\\?<|&lt;|\[)[ \t]*)?"
    r"(?:"
    r"(?P<tp>[A-Za-z]{1,7})"
    r"|(?:" + _TYPE_ALT + r")(?:(?:\\_?|_|-|[ \t])[ \t]*\d{0,4}[ \t]*(?:\\|&|&g|&gt)?)?"
    r")?",
    re.IGNORECASE)
_OPEN_PARTIAL = re.compile(r"\\|&|&l|&lt", re.IGNORECASE)
MAX_HOLD = 40


def _could_continue(buf: str, i: int, prev: str) -> bool:
    s = buf[i:]
    if not s:
        return False
    if _OPEN_PARTIAL.fullmatch(s):
        return True
    m = _PARTIAL_RE.fullmatch(s)
    if not m:
        return False
    tp = m.group("tp")
    if tp is not None and not any(t.startswith(tp.upper()) for t in TYPES):
        return False
    if s[0].isalpha():                                  # bare form: must start at a word boundary
        before = buf[i - 1] if i > 0 else prev
        if before and _WORD.match(before):
            return False
    return True


class StreamRestorer:
    """Feed model chunks, get restored text back. Output concatenated equals restore_text() on
    the whole reply; the only cost is a few characters of latency around a possible placeholder."""

    def __init__(self, lookup) -> None:
        self.lookup = lookup
        self.pending = ""
        self.prev = ""            # last character already processed (word-boundary context)
        self.consumed = 0         # model-output characters already processed
        self.report = RestoreReport()
        self.held: list[str] = []  # tails held back at chunk boundaries (for the demo view)

    def _emit(self, segment: str) -> str:
        r = restore_text(segment, self.lookup, offset=self.consumed, prev=self.prev)
        self.report.merge(r.report)
        if segment:
            self.prev = segment[-1]
        self.consumed += len(segment)
        return r.text

    def feed(self, chunk: str) -> str:
        buf = self.pending + chunk
        hold = len(buf)
        for i in range(max(0, len(buf) - MAX_HOLD), len(buf)):
            if _could_continue(buf, i, self.prev):
                hold = i
                break
        self.pending = buf[hold:]
        if self.pending:
            self.held.append(self.pending)
        return self._emit(buf[:hold])

    def flush(self) -> str:
        seg, self.pending = self.pending, ""
        return self._emit(seg)
