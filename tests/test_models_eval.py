"""Mock model, real adapters failing cleanly, corpus determinism, eval gate, fake keys."""
import pytest

from eval import make_corpus
from eval.run_eval import evaluate, main
from models import ModelUnavailable, get_model
from models.mock import MockModel
from piishield.fakes import KINDS, fake_secret


def test_mock_is_deterministic_and_uses_placeholders():
    msgs = [{"role": "user", "content": "<NAME_1> <EMAIL_1> <PHONE_1>"}]
    a, b = MockModel().complete(msgs), MockModel().complete(msgs)
    assert a == b and "Hi <NAME_1>," in a and "<EMAIL_1>" in a and "<PHONE_1>" in a


def test_mock_mangle_variants():
    out = MockModel("mangle").complete([{"role": "user", "content": "<NAME_1> <EMAIL_1> <PHONE_1>"}])
    for v in ("<Name_1>", "Email_1", "<email_1 >", "[PHONE_1]", "<EMAIL_9>"):
        assert v in out


@pytest.mark.parametrize("name", ["anthropic", "openai"])
def test_real_adapters_need_keys(name):
    with pytest.raises(ModelUnavailable) as e:
        get_model(name)
    assert "MODEL=mock needs no key" in str(e.value)


def test_ollama_needs_server(monkeypatch):
    monkeypatch.setenv("OLLAMA_URL", "http://127.0.0.1:9/api/chat")
    with pytest.raises(ModelUnavailable):
        get_model("ollama")


def test_anthropic_default_model_id(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-not-a-key")
    assert get_model("anthropic").model_id == "claude-sonnet-5-5"
    monkeypatch.setenv("ANTHROPIC_MODEL", "some-other-id")
    assert get_model("anthropic").model_id == "some-other-id"


def test_unknown_model():
    with pytest.raises(ModelUnavailable):
        get_model("nope")


def test_fake_keys_are_obviously_fake_and_stable():
    for k in KINDS:
        assert "FAKE" in fake_secret(k, 1) and fake_secret(k, 1) == fake_secret(k, 1)


def test_corpus_is_seeded_and_labelled():
    a, b = make_corpus.build(), make_corpus.build()
    assert a == b and len(a) >= 200
    kinds = {r["kind"] for r in a}
    assert {"support_ticket", "log", "code", "email", "hard_negative", "weak"} <= kinds
    for r in a:
        for s in r["spans"]:
            assert 0 <= s["start"] < s["end"] <= len(r["text"])


def test_eval_gate_and_weak_rows():
    res = evaluate(make_corpus.build())
    rows = {r["type"]: r for r in res["rows"]}
    assert res["gate"]["passed"]
    for t in ("CARD", "SSN", "SECRET"):
        assert rows[t]["recall"] >= 0.99 and rows[t]["precision"] >= 0.95
    assert rows["NAME"]["recall"] < 0.9 and rows["NAME"]["gate"] is None      # the honest weak row
    assert rows["ADDRESS"]["fn"] > 0
    assert any(fp["type"] == "IP" for fp in res["false_positives"])           # firmware 10.x.2.1 trap


def test_eval_gate_fails_when_a_gated_type_regresses(monkeypatch):
    import importlib
    d = importlib.import_module("piishield.detect")
    monkeypatch.setitem(d.DETECTORS, "CARD", lambda text: iter(()))
    import eval.run_eval as re_
    monkeypatch.setattr(re_, "detect", lambda t: d.resolve(d.candidates(t)))
    assert main(["--no-write"]) == 1
