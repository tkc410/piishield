"""wrap(), blocking, and the egress log never holding raw values."""
import json

import pytest

import piishield
from eval import make_corpus
from models.mock import MockModel
from piishield import Blocked, EgressLog, Policy, Shield
from piishield.fakes import fake_secret


def test_wrap_masks_calls_restores_and_logs():
    seen = []

    def call(messages):
        seen.append(messages)
        return "We will write to <EMAIL_1>."

    log = EgressLog(None)
    ask = piishield.wrap(call, egress=log, model_id="test-model")
    out = ask([{"role": "user", "content": "please email maria@example.test"}])
    assert out == "We will write to maria@example.test."
    sent = json.dumps(seen[0])
    assert "maria@example.test" not in sent and "<EMAIL_1>" in sent
    assert seen[0][0]["role"] == "system" and "placeholder" in seen[0][0]["content"]   # the hint
    e = log.entries[0]
    assert e["status"] == "sent" and e["masked"] == {"EMAIL": 1} and e["model"] == "test-model"
    assert ask.shield.vault.get("<EMAIL_1>") == "maria@example.test"


def test_hint_can_be_turned_off():
    p = Policy.load()
    p.placeholder_hint = False
    prot = Shield(p).protect([{"role": "user", "content": "maria@example.test"}])
    assert [m["role"] for m in prot.messages] == ["user"]


def test_blocked_prompt_never_reaches_the_model():
    called = []
    key = fake_secret("aws", 5)
    s = Shield(Policy.load())
    with pytest.raises(Blocked) as e:
        s.call([{"role": "system", "content": "be brief"},
                {"role": "user", "content": f"line one\nmy key is {key}"}], lambda m: called.append(m) or "x")
    assert called == []
    msg = str(e.value)
    assert "SECRET at message 2 (user), line 2, column 11" in msg and key not in msg
    assert e.value.entry["status"] == "blocked" and e.value.entry["sanitized_sha256"] is None


def test_list_content_parts_are_masked():
    prot = Shield(Policy.load()).protect([{"role": "user", "content": [{"type": "text", "text": "dev@example.test"}]}])
    assert prot.messages[-1]["content"][0]["text"] == "<EMAIL_1>"


def test_stream_through_shield_restores_split_placeholders():
    m = MockModel("mangle")
    r = Shield(Policy.load()).stream([{"role": "user", "content": "This is Dev Ashgrove, call (312) 555-0188, "
                                                                   "mail dev@example.test"}], m.stream)
    assert "(312) 555-0188" in r.text and "PHO" not in r.text.replace("PHONE", "")
    assert any(c.endswith("<PHO") for c in r.chunks)
    assert r.restore.summary()["unknown"] == ["<EMAIL_9>"]


def _raw_values(records):
    vals = set()
    for r in records:
        for sp in r["spans"]:
            vals.add(r["text"][sp["start"]:sp["end"]])
    return vals


def test_egress_log_never_contains_raw_values(tmp_path):
    """Every corpus record through the shield, under mask, allow and block policies. The log file must
    not contain a single detected or labelled value."""
    path = tmp_path / "egress.jsonl"
    log = EgressLog(path)
    records = make_corpus.build()[:120]
    values = _raw_values(records)
    mock = MockModel("mangle")
    for action in ("mask", "allow", "block"):
        policy = Policy.load().with_actions({t: action for t in piishield.TYPES})
        for r in records:
            s = Shield(policy, egress=log, model_id=mock.model_id)
            try:
                s.call([{"role": "user", "content": r["text"]}], mock.complete)
            except Blocked:
                pass
            values.update(f.span.value for f in s.protect([{"role": "user", "content": r["text"]}]).findings)
    text = path.read_text()
    assert text.count("\n") == 3 * len(records)
    leaked = [v for v in values if len(v) >= 4 and v in text]
    assert leaked == []
