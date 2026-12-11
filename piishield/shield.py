"""The Shield: detect -> policy -> pseudonymise -> call -> restore -> egress log."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Iterable

from piishield.audit import EgressLog, build_entry
from piishield.detect import Span, detect, line_col
from piishield.policy import Policy
from piishield.restore import RestoreReport, RestoreResult, StreamRestorer, restore_text
from piishield.vault import Vault

HINT = ("Some values in this conversation were replaced with placeholders such as <EMAIL_1>. "
        "When you refer to them, copy the placeholder exactly as written. Do not invent new placeholders.")


@dataclass
class Finding:
    span: Span
    action: str
    placeholder: str | None
    message: int          # 1-based index into the caller's messages
    role: str
    line: int
    column: int

    def public(self) -> dict:
        """No value. Safe for receipts, logs and the browser."""
        return {**self.span.public(), "action": self.action, "placeholder": self.placeholder,
                "message": self.message, "role": self.role, "line": self.line, "column": self.column}

    def where(self) -> str:
        return f"message {self.message} ({self.role}), line {self.line}, column {self.column}"


class Blocked(Exception):
    def __init__(self, findings: list[Finding], entry: dict | None = None):
        self.findings = [f for f in findings if f.action == "block"]
        self.entry = entry
        parts = [f"{f.span.type} at {f.where()} [{f.span.detector}]" for f in self.findings]
        super().__init__("Blocked by policy, prompt not sent: " + "; ".join(parts))


@dataclass
class Protected:
    messages: list[dict]
    findings: list[Finding]
    hint: bool = False

    @property
    def blocked(self) -> list[Finding]:
        return [f for f in self.findings if f.action == "block"]


@dataclass
class ShieldedReply:
    text: str                      # restored: what the user sees
    model_text: str                # what the model wrote (placeholders)
    sent: list[dict]               # what the model saw
    findings: list[Finding]
    restore: RestoreReport
    entry: dict
    chunks: list[str] | None = None
    held: list[str] = field(default_factory=list)


def _text_of(content) -> str | None:
    if isinstance(content, str):
        return content
    return None


class Shield:
    def __init__(self, policy: Policy | None = None, vault: Vault | None = None, egress: EgressLog | None = None,
                 model_id: str = "unknown", source: str = "lib"):
        self.policy = policy if policy is not None else Policy.load()
        self.vault = vault if vault is not None else Vault()   # an empty Vault is falsy
        self.egress = egress if egress is not None else EgressLog(None)
        self.model_id = model_id
        self.source = source

    # ---- detection / pseudonymisation -------------------------------------------------------
    def scan(self, text: str) -> list[Span]:
        return detect(text, names=self.policy.names)

    def sanitize_text(self, text: str, message: int = 1, role: str = "user") -> tuple[str, list[Finding]]:
        findings: list[Finding] = []
        out: list[str] = []
        last = 0
        for s in self.scan(text):
            action = self.policy.action(s.type)
            line, col = line_col(text, s.start)
            ph = self.vault.placeholder_for(s.type, s.value) if action == "mask" else None
            findings.append(Finding(s, action, ph, message, role, line, col))
            out.append(text[last:s.start])
            out.append(ph if ph else s.value)
            last = s.end
        out.append(text[last:])
        return "".join(out), findings

    def protect(self, messages: list[dict]) -> Protected:
        sent: list[dict] = []
        findings: list[Finding] = []
        for i, m in enumerate(messages, 1):
            content = m.get("content")
            if isinstance(content, list):          # [{"type": "text", "text": ...}, ...]
                parts = []
                for part in content:
                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                        t, f = self.sanitize_text(part["text"], i, m.get("role", "user"))
                        findings += f
                        parts.append({**part, "text": t})
                    else:
                        parts.append(part)
                sent.append({**m, "content": parts})
                continue
            text = _text_of(content)
            if text is None:
                sent.append(dict(m))
                continue
            t, f = self.sanitize_text(text, i, m.get("role", "user"))
            findings += f
            sent.append({**m, "content": t})
        hint = self.policy.placeholder_hint and any(f.action == "mask" for f in findings)
        if hint:
            sent = [{"role": "system", "content": HINT}] + sent
        return Protected(sent, findings, hint)

    # ---- restore ----------------------------------------------------------------------------
    def restore(self, text: str) -> RestoreResult:
        return restore_text(text, self.vault.get)

    def restorer(self) -> StreamRestorer:
        return StreamRestorer(self.vault.get)

    # ---- calls ------------------------------------------------------------------------------
    def _block(self, p: Protected, model_id: str) -> None:
        entry = self.egress.write(build_entry(model=model_id, status="blocked", findings=p.findings, sent=None,
                                              source=self.source))
        raise Blocked(p.findings, entry)

    def call(self, messages: list[dict], complete: Callable[[list[dict]], str], model_id: str | None = None) -> ShieldedReply:
        model_id = model_id or self.model_id
        p = self.protect(messages)
        if p.blocked:
            self._block(p, model_id)
        model_text = complete(p.messages)
        r = self.restore(model_text)
        entry = self.egress.write(build_entry(model=model_id, status="sent", findings=p.findings, sent=p.messages,
                                              restore=r.report.summary(), source=self.source, hint=p.hint))
        return ShieldedReply(r.text, model_text, p.messages, p.findings, r.report, entry)

    def stream(self, messages: list[dict], stream_fn: Callable[[list[dict]], Iterable[str]],
               model_id: str | None = None, on_chunk: Callable[[str], None] | None = None) -> ShieldedReply:
        model_id = model_id or self.model_id
        p = self.protect(messages)
        if p.blocked:
            self._block(p, model_id)
        sr = self.restorer()
        chunks, out = [], []
        for chunk in stream_fn(p.messages):
            chunks.append(chunk)
            piece = sr.feed(chunk)
            if piece:
                out.append(piece)
                if on_chunk:
                    on_chunk(piece)
        tail = sr.flush()
        if tail:
            out.append(tail)
            if on_chunk:
                on_chunk(tail)
        entry = self.egress.write(build_entry(model=model_id, status="sent", findings=p.findings, sent=p.messages,
                                              restore=sr.report.summary(), source=self.source, hint=p.hint))
        return ShieldedReply("".join(out), "".join(chunks), p.messages, p.findings, sr.report, entry, chunks, sr.held)

    def wrap(self, complete: Callable[[list[dict]], str], model_id: str | None = None) -> Callable[[list[dict]], str]:
        def wrapped(messages: list[dict]) -> str:
            return self.call(messages, complete, model_id).text
        wrapped.shield = self  # type: ignore[attr-defined]
        return wrapped


def wrap(complete: Callable[[list[dict]], str], **kwargs) -> Callable[[list[dict]], str]:
    """Drop-in: `ask = piishield.wrap(ask)`; `ask(messages)` now masks, calls, restores and logs.
    Raises `Blocked` if the policy blocks a type present in the prompt."""
    model_id = kwargs.pop("model_id", None)
    return Shield(**kwargs).wrap(complete, model_id)
