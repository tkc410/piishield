"""The localhost proxy: masks, restores, blocks, streams, keeps sessions, refuses non-loopback binds."""
import json
import threading
import urllib.error
import urllib.request

import pytest

from models.mock import MockModel
from piishield import EgressLog, Policy
from piishield.fakes import fake_secret
from piishield.proxy import build_server


class Recorder(MockModel):
    def __init__(self, mode="normal"):
        super().__init__(mode)
        self.seen = []

    def complete(self, messages):
        self.seen.append(messages)
        return super().complete(messages)

    def stream(self, messages):
        self.seen.append(messages)
        return super().stream(messages)


@pytest.fixture
def proxy():
    model, log = Recorder(), EgressLog(None)
    httpd = build_server("127.0.0.1", 0, model=model, policy=Policy.load(), egress=log)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", model, log
    httpd.shutdown()


def post(base, body, headers=None, raw=False):
    req = urllib.request.Request(base + "/v1/chat/completions", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req) as r:
            data = r.read().decode()
            return r.status, (data if raw else json.loads(data))
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def test_mask_and_restore(proxy):
    base, model, log = proxy
    status, r = post(base, {"messages": [{"role": "user", "content": "Hi, my name is Maria Testwood, mail maria@example.test"}]})
    assert status == 200
    assert "maria@example.test" in r["choices"][0]["message"]["content"]
    assert "maria@example.test" not in json.dumps(model.seen[-1])
    assert r["piishield"]["masked"] == {"NAME": 1, "EMAIL": 1}
    assert log.entries[-1]["source"] == "proxy"


def test_blocked_returns_400_without_value(proxy):
    base, model, log = proxy
    key = fake_secret("github", 9)
    status, r = post(base, {"messages": [{"role": "user", "content": f"token {key}"}]})
    assert status == 400 and r["error"]["type"] == "piishield_blocked"
    assert r["error"]["findings"][0] == {"type": "SECRET", "message": 1, "line": 1, "column": 7, "detector": "secret.github"}
    assert key not in json.dumps(r) and model.seen == []


def test_stream_sse_restores(proxy):
    base, model, _ = proxy
    model.mode = "mangle"
    status, raw = post(base, {"stream": True, "messages": [{"role": "user", "content": "call (312) 555-0188 or dev@example.test"}]}, raw=True)
    assert status == 200 and raw.rstrip().endswith("data: [DONE]")
    events = [json.loads(line[6:]) for line in raw.splitlines() if line.startswith("data: {")]
    text = "".join(e["choices"][0]["delta"].get("content", "") for e in events)
    assert "(312) 555-0188" in text and "<PHO" not in text
    assert events[-1]["piishield"]["restore"]["unknown"] == ["<EMAIL_9>"]


def test_session_header_keeps_numbering(proxy):
    base, model, _ = proxy
    h = {"X-Piishield-Session": "s1"}
    post(base, {"messages": [{"role": "user", "content": "a@example.test"}]}, h)
    post(base, {"messages": [{"role": "user", "content": "b@example.test then a@example.test"}]}, h)
    assert "<EMAIL_2> then <EMAIL_1>" in model.seen[-1][-1]["content"]
    post(base, {"messages": [{"role": "user", "content": "b@example.test"}]})          # no session: fresh vault
    assert model.seen[-1][-1]["content"] == "<EMAIL_1>"


def test_bad_requests(proxy):
    base, _, _ = proxy
    assert post(base, {"nope": 1})[0] == 400
    assert post(base, {"messages": []}, {"X-Piishield-Session": "bad id!"})[0] == 400
    with urllib.request.urlopen(base + "/healthz") as r:
        assert json.load(r)["ok"] is True


def test_refuses_non_loopback():
    with pytest.raises(ValueError):
        build_server("0.0.0.0", 0, model=MockModel())
