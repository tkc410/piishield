#!/usr/bin/env python3
"""Browser view for piishield.

  make ui      -> http://127.0.0.1:8769

Paste or pick text, see the detected spans by type (hover for detector and validator), then three
panes: original · sent to model · restored reply. Policy toggles per type re-run instantly. Egress
log table, and an eval tab with per-type precision/recall. Standard library server, binds to
127.0.0.1, always uses the deterministic mock model. The egress log here is memory-only.
"""
from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
UI = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from eval import make_corpus  # noqa: E402
from eval.run_eval import evaluate  # noqa: E402
from models.mock import MockModel  # noqa: E402
from piishield.audit import DISPLAY_ORDER, EgressLog, build_entry  # noqa: E402
from piishield.demo import list_cases, load_case  # noqa: E402
from piishield.detect import WEAK  # noqa: E402
from piishield.policy import ACTIONS, Policy  # noqa: E402
from piishield.restore import restore_text  # noqa: E402
from piishield.shield import Shield  # noqa: E402

MAX_TEXT = 20_000
MAX_BODY = 64_000
EGRESS = EgressLog(None)          # memory only: the browser view never writes the log file
POLICY = Policy.load()
DEFAULT_SYSTEM = "You are a helpful assistant. Reply briefly."


def cases() -> list[dict]:
    out = []
    for cid in list_cases():
        c = load_case(cid)
        user = next(m for m in c["messages"] if m["role"] == "user")
        system = next((m["content"] for m in c["messages"] if m["role"] == "system"), DEFAULT_SYSTEM)
        out.append({"id": cid, "title": c["title"], "mode": c.get("mode", "normal"), "stream": bool(c.get("stream")),
                    "system": system, "text": user["content"]})
    return out


def run(body: dict) -> dict:
    text = body.get("text")
    if not isinstance(text, str) or not text.strip():
        raise ValueError("text required")
    if len(text) > MAX_TEXT:
        raise ValueError(f"text too long (max {MAX_TEXT} characters)")
    system = body.get("system") if isinstance(body.get("system"), str) and body.get("system").strip() else DEFAULT_SYSTEM
    overrides = body.get("policy") or {}
    if not isinstance(overrides, dict) or any(t not in DISPLAY_ORDER or a not in ACTIONS for t, a in overrides.items()):
        raise ValueError(f"policy: map of type -> one of {', '.join(ACTIONS)}")
    mode = body.get("mode", "normal")
    if mode not in ("normal", "mangle"):
        raise ValueError("mode must be normal or mangle")
    stream = bool(body.get("stream"))

    policy = POLICY.with_actions(overrides)
    model = MockModel(mode)
    shield = Shield(policy, egress=EGRESS, model_id=model.model_id, source="ui")
    messages = [{"role": "system", "content": system[:4000]}, {"role": "user", "content": text}]
    p = shield.protect(messages)
    user_idx = 2
    findings = [{**f.public()} for f in p.findings if f.message == user_idx]
    sent_user = next(m["content"] for m in p.messages if m["role"] == "user")
    base = {"model": model.model_id, "policy": policy.as_dict()["types"], "findings": findings}
    if p.blocked:
        entry = EGRESS.write(build_entry(model=model.model_id, status="blocked", findings=p.findings, sent=None, source="ui"))
        return {**base, "status": "blocked", "sent": None, "entry": entry,
                "blocked": [f.public() for f in p.blocked]}
    chunks = list(model.stream(p.messages)) if stream else [model.complete(p.messages)]
    sr = shield.restorer()
    pieces = [sr.feed(c) for c in chunks] + [sr.flush()]
    model_text = "".join(chunks)
    segments: list[dict] = []
    restore_text(model_text, shield.vault.get, segments=segments)
    entry = EGRESS.write(build_entry(model=model.model_id, status="sent", findings=p.findings, sent=p.messages,
                                     restore=sr.report.summary(), source="ui", hint=p.hint))
    return {**base, "status": "sent", "sent": p.messages, "sent_user": sent_user, "model_text": model_text,
            "chunks": chunks if stream else None, "held": sr.held, "restored": "".join(pieces),
            "segments": [s for s in segments if s["text"]], "restore": sr.report.as_dict(), "entry": entry}


def run_eval() -> dict:
    res = evaluate(make_corpus.build())
    res["false_positives"] = res["false_positives"][:25]
    res["false_negatives"] = res["false_negatives"][:60]
    return res


class Handler(BaseHTTPRequestHandler):
    server_version = "piishield-ui"

    def log_message(self, fmt, *args):
        pass

    def _send(self, status: int, body: bytes, ctype: str):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, obj) -> None:
        self._send(status, json.dumps(obj, default=str).encode(), "application/json; charset=utf-8")

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            return self._send(200, (UI / "index.html").read_bytes(), "text/html; charset=utf-8")
        if path == "/app.js":
            return self._send(200, (UI / "app.js").read_bytes(), "text/javascript; charset=utf-8")
        if path == "/api/cases":
            return self._json(200, cases())
        if path == "/api/policy":
            return self._json(200, {"types": list(DISPLAY_ORDER), "actions": POLICY.as_dict()["types"],
                                    "choices": list(ACTIONS), "weak": sorted(WEAK)})
        if path == "/api/egress":
            return self._json(200, list(reversed(EGRESS.entries[-50:])))
        self._json(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            return self._json(413, {"error": "request too large"})
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return self._json(400, {"error": "invalid JSON"})
        try:
            if path == "/api/run":
                return self._json(200, run(body))
            if path == "/api/eval":
                return self._json(200, run_eval())
        except ValueError as e:
            return self._json(400, {"error": str(e)})
        except Exception as e:  # noqa: BLE001
            return self._json(500, {"error": f"{type(e).__name__}: {e}"})
        self._json(404, {"error": "not found"})


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8769)
    args = ap.parse_args()
    httpd = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"piishield view: http://127.0.0.1:{args.port}  (mock model, loopback only, Ctrl-C to stop)", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
