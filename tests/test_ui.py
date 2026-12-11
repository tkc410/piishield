"""Browser view API: run, policy overrides, blocking, egress, eval, bad input."""
import json
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ui"))
import server  # noqa: E402


@pytest.fixture
def base():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def call(base, path, body=None):
    req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def test_page_has_strict_csp(base):
    with urllib.request.urlopen(base + "/") as r:
        assert "script-src 'self'" in r.headers["Content-Security-Policy"]
        assert b"<script src=\"/app.js\">" in r.read()


def test_cases_and_policy(base):
    _, cases = call(base, "/api/cases")
    assert {c["id"] for c in cases} >= {"support_ticket", "pasted_key", "mangled_placeholders"}
    _, pol = call(base, "/api/policy")
    assert pol["actions"]["SECRET"] == "block" and "NAME" in pol["weak"]


def test_run_support_ticket(base):
    _, cases = call(base, "/api/cases")
    c = next(c for c in cases if c["id"] == "support_ticket")
    status, r = call(base, "/api/run", {"text": c["text"]})
    assert status == 200 and r["status"] == "sent"
    assert {f["type"] for f in r["findings"]} == {"NAME", "EMAIL", "PHONE", "CARD"}
    f = next(f for f in r["findings"] if f["type"] == "CARD")
    assert c["text"][f["start"]:f["end"]] == "4111 1111 1111 1111" and "Luhn" in f["validator"]
    assert "value" not in f
    assert "maria.testwood@example.test" not in r["sent_user"] and "maria.testwood@example.test" in r["restored"]


def test_policy_toggle_reruns(base):
    _, cases = call(base, "/api/cases")
    text = next(c for c in cases if c["id"] == "pasted_key")["text"]
    _, r = call(base, "/api/run", {"text": text})
    assert r["status"] == "blocked" and r["blocked"][0]["line"] == 6 and r["sent"] is None
    _, r = call(base, "/api/run", {"text": text, "policy": {"SECRET": "mask"}})
    assert r["status"] == "sent" and "<SECRET_1>" in r["sent_user"]
    _, r = call(base, "/api/run", {"text": "mail dev@example.test", "policy": {"EMAIL": "allow"}})
    assert "dev@example.test" in r["sent_user"] and r["entry"]["allowed"] == {"EMAIL": 1}
    _, log = call(base, "/api/egress")
    assert log[0]["allowed"] == {"EMAIL": 1} and "dev@example.test" not in json.dumps(log)


def test_mangle_stream(base):
    _, r = call(base, "/api/run", {"text": "This is Dev Ashgrove, dev@example.test, (312) 555-0188", "mode": "mangle", "stream": True})
    assert r["restore"]["unknown"][0]["placeholder"] == "<EMAIL_9>"
    assert any(s["kind"] == "unknown" for s in r["segments"]) and r["chunks"]


@pytest.mark.parametrize("body", [{"text": ""}, {"text": 5}, {"text": "x", "policy": {"EMAIL": "shred"}},
                                  {"text": "x", "policy": {"BOGUS": "mask"}}, {"text": "x", "mode": "evil"}])
def test_rejects_bad_input(base, body):
    status, r = call(base, "/api/run", body)
    assert status == 400 and r["error"]


def test_eval_endpoint(base):
    status, r = call(base, "/api/eval", {})
    assert status == 200 and r["gate"]["passed"] is True
    assert {x["type"] for x in r["rows"]} >= {"NAME", "ADDRESS", "CARD"}
