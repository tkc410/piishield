"""Local chat-completions-style proxy. Binds to the loopback interface only.

    make serve                      # http://127.0.0.1:8770
    curl -s 127.0.0.1:8770/v1/chat/completions -d '{"messages":[{"role":"user","content":"..."}]}'

POST /v1/chat/completions  {"messages": [...], "stream": false}
  -> masks every message, calls MODEL (mock by default, no key), restores the reply, logs egress.
  -> 400 {"error": {"type": "piishield_blocked", ...}} if the policy blocks a type in the prompt.
  -> "stream": true answers as server-sent events, restored chunk by chunk.
  Header X-Piishield-Session: <id> keeps one vault (stable numbering) across requests of a session.
GET /healthz
"""
from __future__ import annotations

import json
import re
import threading
import time
import uuid
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from piishield.audit import DEFAULT_LOG, EgressLog
from piishield.policy import Policy
from piishield.shield import Blocked, Shield
from piishield.vault import Vault

LOOPBACK = {"127.0.0.1", "localhost", "::1"}
MAX_BODY = 1_000_000
MAX_SESSIONS = 200
SESSION_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


class Sessions:
    def __init__(self) -> None:
        self._v: OrderedDict[str, Vault] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, sid: str | None) -> Vault:
        if not sid:
            return Vault()
        with self._lock:
            v = self._v.pop(sid, None)
            if v is None:
                v = Vault()
            self._v[sid] = v
            while len(self._v) > MAX_SESSIONS:
                self._v.popitem(last=False)
            return v


def make_handler(model, policy: Policy, egress: EgressLog):
    sessions = Sessions()

    class Handler(BaseHTTPRequestHandler):
        server_version = "piishield-proxy"

        def log_message(self, fmt, *args):
            pass                                   # never log request bodies

        def _json(self, status: int, obj) -> None:
            body = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/healthz":
                return self._json(200, {"ok": True, "model": model.model_id, "policy": policy.as_dict()["types"]})
            self._json(404, {"error": {"type": "not_found", "message": "POST /v1/chat/completions"}})

        def do_POST(self):
            if self.path.rstrip("/") not in ("/v1/chat/completions", "/chat/completions"):
                return self._json(404, {"error": {"type": "not_found", "message": "POST /v1/chat/completions"}})
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                return self._json(413, {"error": {"type": "too_large", "message": "request too large"}})
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
                messages = body["messages"]
                if not isinstance(messages, list) or not all(isinstance(m, dict) and "role" in m for m in messages):
                    raise ValueError
            except (ValueError, KeyError, TypeError):
                return self._json(400, {"error": {"type": "invalid_request", "message": "body must be JSON with a 'messages' list"}})
            sid = self.headers.get("X-Piishield-Session")
            if sid and not SESSION_RE.match(sid):
                return self._json(400, {"error": {"type": "invalid_request", "message": "bad X-Piishield-Session"}})
            shield = Shield(policy, vault=sessions.get(sid), egress=egress, model_id=model.model_id, source="proxy")
            cid = "chatcmpl-" + uuid.uuid4().hex[:16]
            try:
                if body.get("stream"):
                    return self._stream(shield, messages, cid)
                reply = shield.call(messages, model.complete)
            except Blocked as b:
                return self._blocked(b)
            except Exception as e:  # noqa: BLE001  (model unavailable, provider error)
                return self._json(502, {"error": {"type": "upstream_error", "message": f"{type(e).__name__}: {e}"}})
            self._json(200, {
                "id": cid, "object": "chat.completion", "created": int(time.time()), "model": model.model_id,
                "choices": [{"index": 0, "message": {"role": "assistant", "content": reply.text}, "finish_reason": "stop"}],
                "piishield": {"call_id": reply.entry["call_id"], "masked": reply.entry["masked"],
                              "allowed": reply.entry["allowed"], "restore": reply.entry["restore"]},
            })

        def _blocked(self, b: Blocked):
            self._json(400, {"error": {"type": "piishield_blocked", "message": str(b),
                                       "findings": [{"type": f.span.type, "message": f.message, "line": f.line,
                                                     "column": f.column, "detector": f.span.detector} for f in b.findings]}})

        def _stream(self, shield: Shield, messages, cid: str):
            started = False

            def send(piece: str):
                nonlocal started
                if not started:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    started = True
                chunk = {"id": cid, "object": "chat.completion.chunk", "model": model.model_id,
                         "choices": [{"index": 0, "delta": {"content": piece}, "finish_reason": None}]}
                self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode())
                self.wfile.flush()

            try:
                reply = shield.stream(messages, model.stream, on_chunk=send)
            except Blocked as b:
                if not started:
                    return self._blocked(b)
                raise
            send("")
            final = {"id": cid, "object": "chat.completion.chunk", "model": model.model_id,
                     "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                     "piishield": {"call_id": reply.entry["call_id"], "masked": reply.entry["masked"],
                                   "restore": reply.entry["restore"]}}
            self.wfile.write(f"data: {json.dumps(final)}\n\ndata: [DONE]\n\n".encode())

    return Handler


def build_server(host: str = "127.0.0.1", port: int = 8770, model=None, policy: Policy | None = None,
                 egress: EgressLog | None = None) -> ThreadingHTTPServer:
    if host not in LOOPBACK:
        raise ValueError(f"refusing to bind to {host!r}: the proxy listens on loopback only (127.0.0.1)")
    if model is None:
        from models import get_model
        model = get_model()
    handler = make_handler(model, policy or Policy.load(), egress if egress is not None else EgressLog(DEFAULT_LOG))
    httpd = ThreadingHTTPServer(("127.0.0.1" if host == "localhost" else host, port), handler)
    httpd.model_id = model.model_id  # type: ignore[attr-defined]
    return httpd


def serve(host: str = "127.0.0.1", port: int = 8770, policy_path=None) -> int:
    from models import ModelUnavailable
    try:
        httpd = build_server(host, port, policy=Policy.load(policy_path))
    except (ValueError, ModelUnavailable) as e:
        print(e)
        return 2
    h, p = httpd.server_address[:2]
    print(f"piishield proxy: http://{h}:{p}/v1/chat/completions  (model {httpd.model_id}, loopback only, Ctrl-C to stop)",
          flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0
