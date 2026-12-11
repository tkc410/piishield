"""`make demo CASE=...`: one case end to end, printed as a split view, with a receipt.

Left column: what the model saw. Right column: what the user sees. Then the egress log line and
the receipt path. Receipts and the egress log carry types, counts, positions and hashes, never values.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import textwrap
from datetime import datetime, timezone
from pathlib import Path

from piishield import fakes
from piishield.audit import DEFAULT_LOG, EgressLog, format_counts
from piishield.detect import line_col
from piishield.policy import Policy
from piishield.shield import Blocked, Shield

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "demo" / "cases"
RECEIPTS = ROOT / "receipts"


def list_cases() -> list[str]:
    return sorted(p.stem for p in CASES.glob("*.json"))


def load_case(case_id: str) -> dict:
    p = CASES / f"{Path(case_id).name}.json"
    if not p.exists():
        raise LookupError(f"unknown case {case_id!r} (have: {', '.join(list_cases())})")
    case = json.loads(p.read_text())
    for m in case["messages"]:
        m["content"] = fakes.expand(m["content"])
    return case


def model_for(case: dict, mode: str | None = None):
    from models import get_model
    name = (os.environ.get("MODEL") or "mock").lower()
    if name == "mock":
        return get_model("mock", mode=mode or case.get("mode", "normal"))
    return get_model(name)


# --------------------------------------------------------------------------- printing

def _rel(p) -> str:
    p = Path(p)
    return str(p.relative_to(ROOT)) if p.is_relative_to(ROOT) else str(p)


class Style:
    def __init__(self, enabled: bool):
        self.on = enabled

    def _c(self, code: str, s: str) -> str:
        return f"\x1b[{code}m{s}\x1b[0m" if self.on else s

    def bold(self, s): return self._c("1", s)
    def dim(self, s): return self._c("2", s)
    def red(self, s): return self._c("31;1", s)
    def green(self, s): return self._c("32;1", s)
    def yellow(self, s): return self._c("33", s)
    def cyan(self, s): return self._c("36", s)


def _wrap(text: str, width: int) -> list[str]:
    out: list[str] = []
    for line in text.split("\n"):
        out += textwrap.wrap(line, width, replace_whitespace=False, break_long_words=True,
                             break_on_hyphens=False) or [""]
    return [ln.rstrip() for ln in out]


def _render_messages(messages: list[dict]) -> str:
    return "\n".join(f"[{m['role']}] {m['content']}" for m in messages)


def split_view(st: Style, rows: list[tuple[str, str, str, str]], width: int) -> list[str]:
    col = (width - 3) // 2
    out = [st.bold("WHAT THE MODEL SAW".ljust(col)) + " │ " + st.bold("WHAT THE USER SEES")]
    ph = re.compile(r"&lt;\w+_\d+&gt;|<[A-Za-z]+\\?[_-] ?\d+ ?\\?>|\[[A-Z]+_\d+\]|\b[A-Za-z]+_\d+\b")
    for lt, left, rt, right in rows:
        out.append(st.dim(f"── {lt} ".ljust(col, "─")) + " │ " + st.dim(f"── {rt} ".ljust(col, "─")))
        lw, rw = _wrap(left, col), _wrap(right, col)
        for i in range(max(len(lw), len(rw))):
            a = lw[i] if i < len(lw) else ""
            b = rw[i] if i < len(rw) else ""
            a_pad = a.ljust(col)
            out.append(ph.sub(lambda m: st.cyan(m.group(0)), a_pad) + " │ " + b)
    return out


def findings_table(st: Style, findings) -> list[str]:
    out = []
    for f in findings:
        arrow = {"mask": f"mask  → {f.placeholder}", "block": st.red("BLOCK"), "allow": st.yellow("allow (sent as-is)")}[f.action]
        out.append(f"  {f.span.type:<8} msg {f.message} L{f.line}:C{f.column:<4} {f.span.detector:<18} "
                   f"{f.span.validator[:34]:<34} {arrow}")
    return out


# --------------------------------------------------------------------------- run

def write_receipt(case_id: str, data: dict, directory: Path | None = None) -> Path:
    d = directory or RECEIPTS
    d.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    p = d / f"{case_id}-{stamp}-{data['egress']['call_id']}.json"
    p.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    return p


def run_case(case_id: str, *, out=print, color: bool | None = None, egress_path: Path | None = DEFAULT_LOG,
             receipts_dir: Path | None = None, policy: Policy | None = None) -> dict:
    case = load_case(case_id)
    if color is None:
        color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    st = Style(color)
    width = max(90, min(shutil.get_terminal_size((140, 40)).columns, 170))
    model = model_for(case)
    policy = policy or Policy.load()
    shield = Shield(policy, egress=EgressLog(egress_path), model_id=model.model_id, source="demo")
    user = next(m for m in case["messages"] if m["role"] == "user")

    out(st.bold(f"piishield · {case['id']}") + f" · {case['title']}")
    out(st.dim(f"model {model.model_id} · policy config/policy.yaml · {'streaming' if case.get('stream') else 'single reply'}"))
    out("")
    result: dict = {"case": case["id"], "model": model.model_id, "status": None}
    try:
        if case.get("stream"):
            reply = shield.stream(case["messages"], model.stream)
        else:
            reply = shield.call(case["messages"], model.complete)
    except Blocked as b:
        p = shield.protect(case["messages"])        # recompute findings for display only (same vault)
        out(st.bold(f"Detected ({len(p.findings)})"))
        for ln in findings_table(st, p.findings):
            out(ln)
        out("")
        out(st.red("BLOCKED · prompt not sent to the model"))
        for f in b.findings:
            out(f"  {f.span.type} at {f.where()}  [{f.span.detector}: {f.span.validator}]")
            src = case["messages"][f.message - 1]["content"]
            line_text = src.split("\n")[f.line - 1]
            start = f.column - 1
            end = min(len(line_text), start + len(f.span.value))
            masked = line_text[:start] + "█" * min(12, end - start) + line_text[end:]
            out(st.dim(f"    {f.line:>3} | ") + masked)
            out(st.dim("        | ") + " " * start + st.red("^ " + f"{f.span.type}, {len(f.span.value)} chars, value not shown"))
        others = [f for f in p.findings if f.action != "block"]
        if others:
            out(st.dim("  Also detected, not sent either: "
                       + ", ".join(f"{f.span.type} L{f.line}:C{f.column} ({f.action})" for f in others)))
        out("")
        out(st.bold("Egress log: ") + f"blocked · {format_counts(b.entry)} · nothing left this machine"
            + st.dim(f"  ({_rel(egress_path) if egress_path else 'memory only'})"))
        receipt = {"case": case["id"], "model": model.model_id, "status": "blocked", "policy": policy.as_dict(),
                   "findings": [f.public() for f in p.findings], "egress": b.entry}
        rp = write_receipt(case["id"], receipt, receipts_dir)
        out(st.bold("Receipt: ") + _rel(rp))
        result.update(status="blocked", entry=b.entry, findings=p.findings, blocked=b, receipt=rp)
        return result

    out(st.bold(f"Detected ({len(reply.findings)})"))
    for ln in findings_table(st, reply.findings):
        out(ln)
    out("")
    sent_user = next(m for m in reply.sent if m["role"] == "user")
    rows = [("prompt, as sent", _render_messages(reply.sent), "prompt, original (stays here)", _render_messages(case["messages"])),
            ("reply, from the model", reply.model_text, "reply, restored locally", reply.text)]
    for ln in split_view(st, rows, width):
        out(ln)
    out("")
    if reply.chunks is not None:
        out(st.bold(f"Stream: {len(reply.chunks)} chunks from the model") + st.dim("  (chunk boundaries shown as ┊)"))
        for ln in _wrap("┊".join(reply.chunks).replace("\n", "⏎"), width - 4):
            out("  " + ln)
        splits = [h for h in reply.held if any(h.lower().startswith(p) for p in ("<", "&", "[", "\\"))]
        if splits:
            out("  held at a chunk boundary until complete: " + ", ".join(repr(h) for h in dict.fromkeys(splits)))
        out("")
    rep = reply.restore
    out(st.bold("Restore: ") + f"{rep.restored} placeholders put back ({rep.exact} exact, {len(rep.tolerant)} tolerant)")
    for t in rep.tolerant:
        out(f"  {t['as_written']!r:<16} → {t['placeholder']}")
    for u in rep.unknown:
        ln, col = line_col(reply.model_text, u["offset"])
        out(st.red("  UNKNOWN ") + f"{u['as_written']} at reply line {ln}, column {col}: never issued by this session's "
            "vault. Left as written, not guessed.")
    out("")
    out(st.bold("Egress log: ") + f"sent · {format_counts(reply.entry)} · sha256 {reply.entry['sanitized_sha256'][:12]}…"
        + st.dim(f"  ({_rel(egress_path) if egress_path else 'memory only'})"))
    receipt = {"case": case["id"], "model": model.model_id, "status": "sent", "policy": policy.as_dict(),
               "findings": [f.public() for f in reply.findings], "egress": reply.entry, "restore": rep.as_dict(),
               "stream": {"chunks": len(reply.chunks)} if reply.chunks is not None else None,
               "sent_user_chars": len(sent_user["content"])}
    rp = write_receipt(case["id"], receipt, receipts_dir)
    out(st.bold("Receipt: ") + _rel(rp))
    result.update(status="sent", entry=reply.entry, findings=reply.findings, reply=reply, receipt=rp)
    return result
