"""Deterministic mock model. No key, no network, same output every time.

It reads the placeholders in the last user message and writes a reply that uses them, the way a
model answering a support ticket would ("we've emailed <EMAIL_1>").

mode="mangle" writes the same kind of reply but does to the placeholders what real models do:
changes case (`<Name_1>`), drops brackets (`Email_1`), adds spaces (`<email_1 >`), switches to square
brackets, HTML- and Markdown-escapes them, and invents one placeholder it was never given
(`<EMAIL_9>`). Its stream splits a placeholder across chunks (`<PHO` + `NE_1>`).
"""
from __future__ import annotations

import re
from typing import Iterator

STRICT = re.compile(r"<([A-Z]+)_(\d+)>")

NORMAL = {
    "EMAIL": "We'll send a confirmation to {all}.",
    "PHONE": "If we need anything else, we'll call {all}.",
    "CARD": "Any refund goes back to the card you used ({all}); allow 5 to 10 business days.",
    "IBAN": "Transfers will go to {all}.",
    "ADDRESS": "Paperwork will be posted to {all}.",
    "IP": "I've noted the requests came from {all}.",
    "SSN": "The identifier you sent ({all}) is on file.",
    "SECRET": "Please rotate {all} now that it has been shared.",
}
MANGLE = {
    "EMAIL": "We've sent the confirmation to {Tt}_{n} and copied <{tl}_{n} > on the thread.",
    "PHONE": "We'll call {strict} today; if nobody picks up we'll try [{T}_{n}] tomorrow.",
    "CARD": "The refund goes back to the card you used (&lt;{T}_{n}&gt;).",
    "IBAN": "Transfers will go to < {T}_{n} >.",
    "ADDRESS": "Paperwork will be posted to <{T}\\_{n}>.",
    "IP": "I've noted the requests came from <{tl}-{n}>.",
    "SSN": "The identifier you sent (<{Tt}_{n}>) is on file.",
    "SECRET": "Please rotate <{Tt}_{n}> now that it has been shared.",
}
ORDER = ("EMAIL", "PHONE", "CARD", "IBAN", "ADDRESS", "IP", "SSN", "SECRET")


def _last_user(messages: list[dict]) -> str:
    for m in reversed(messages):
        if m.get("role") == "user":
            c = m.get("content")
            if isinstance(c, list):
                return " ".join(p.get("text", "") for p in c if isinstance(p, dict))
            return c or ""
    return ""


def _placeholders(text: str) -> dict[str, list[int]]:
    seen: dict[str, list[int]] = {}
    for t, n in STRICT.findall(text):
        if int(n) not in seen.setdefault(t, []):
            seen[t].append(int(n))
    return seen


def _join(items: list[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


class MockModel:
    def __init__(self, mode: str = "normal"):
        if mode not in ("normal", "mangle"):
            raise ValueError("mode must be 'normal' or 'mangle'")
        self.mode = mode
        self.model_id = "mock-deterministic-1" if mode == "normal" else "mock-mangling-1"

    def reply(self, messages: list[dict]) -> str:
        ph = _placeholders(_last_user(messages))
        if self.mode == "mangle":
            return self._mangled(ph)
        lines = [f"Hi <NAME_{ph['NAME'][0]}>," if "NAME" in ph else "Hello,", ""]
        body = [NORMAL[t].format(all=_join([f"<{t}_{n}>" for n in ph[t]])) for t in ORDER if t in ph]
        if body:
            lines.append("Thanks for the details. Here is what happens next:")
            lines += [f"- {b}" for b in body]
        else:
            lines.append("Thanks for the details. I have everything I need and will follow up in this thread.")
        lines += ["", "If anything above looks wrong, reply to this message."]
        return "\n".join(lines)

    def _mangled(self, ph: dict[str, list[int]]) -> str:
        lines = [f"Hi <Name_{ph['NAME'][0]}>," if "NAME" in ph else "Hello,", ""]
        for t in ORDER:
            if t in ph:
                n = ph[t][0]
                lines.append(MANGLE[t].format(T=t, Tt=t.title(), tl=t.lower(), n=n, strict=f"<{t}_{n}>"))
        if ph:
            inv_t = "EMAIL" if "EMAIL" in ph else next(iter(ph))
            inv_n = max(9, max(ph[inv_t]) + 8)
            lines.append(f"A specialist at <{inv_t}_{inv_n}> will follow up.")
        else:
            lines.append("Thanks for the details.")
        return "\n".join(lines)

    def complete(self, messages: list[dict]) -> str:
        return self.reply(messages)

    def stream(self, messages: list[dict]) -> Iterator[str]:
        """Word-sized chunks. In mangle mode every strict placeholder is split after 4 characters."""
        text = self.reply(messages)
        for tok in re.findall(r"\S+\s*|\s+", text):
            m = STRICT.search(tok) if self.mode == "mangle" else None
            if m:
                cut = m.start() + 4
                yield tok[:cut]
                yield tok[cut:]
            else:
                yield tok
