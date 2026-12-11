"""Each demo case end to end, as `make demo CASE=...` runs it."""
import json

import pytest

from piishield.demo import list_cases, load_case, run_case


@pytest.fixture
def runner(tmp_path):
    def go(case):
        lines = []
        res = run_case(case, out=lines.append, color=False, egress_path=tmp_path / "egress.jsonl",
                       receipts_dir=tmp_path / "receipts")
        return res, "\n".join(lines), tmp_path
    return go


def test_cases_present():
    assert {"support_ticket", "pasted_key", "mangled_placeholders"} <= set(list_cases())


def test_support_ticket(runner):
    res, out, _ = runner("support_ticket")
    assert res["status"] == "sent"
    assert res["entry"]["masked"] == {"NAME": 1, "EMAIL": 1, "PHONE": 1, "CARD": 1}
    assert "EMAIL×1 PHONE×1 CARD×1 NAME×1 masked" in out
    reply = res["reply"]
    sent = json.dumps(reply.sent)
    for raw in ("maria.testwood@example.test", "4111 1111 1111 1111", "(415) 555-0142", "Maria Testwood"):
        assert raw not in sent
        assert raw in reply.text
    assert "#4155550123" in sent                       # the order number is not a phone
    for ph in ("<NAME_1>", "<EMAIL_1>", "<PHONE_1>", "<CARD_1>"):
        assert ph in reply.model_text


def test_pasted_key_blocked_with_position(runner):
    res, out, tmp = runner("pasted_key")
    assert res["status"] == "blocked"
    assert res["entry"]["blocked"] == {"SECRET": 1} and res["entry"]["sanitized_sha256"] is None
    assert "BLOCKED" in out and "SECRET at message 2 (user), line 6, column 12" in out
    key = next(f.span.value for f in res["findings"] if f.span.type == "SECRET")
    assert key not in out                               # not even in the terminal output
    assert key not in (tmp / "egress.jsonl").read_text()
    assert key not in res["receipt"].read_text()


def test_mangled_placeholders(runner):
    res, out, _ = runner("mangled_placeholders")
    reply = res["reply"]
    assert res["status"] == "sent"
    for written in ("Email_1", "<email_1 >", "<Name_1>", "[PHONE_1]"):
        assert written in reply.model_text and written not in reply.text
    assert any(c.endswith("<PHO") for c in reply.chunks) and any(c.startswith("NE_1>") for c in reply.chunks)
    assert "'<PHO'" in out
    assert reply.text.count("dev.ashgrove@example.test") == 2 and reply.text.count("(312) 555-0188") == 2
    assert "<EMAIL_9>" in reply.text                    # left as written
    assert res["entry"]["restore"]["unknown"] == ["<EMAIL_9>"]
    assert "UNKNOWN <EMAIL_9>" in out


@pytest.mark.parametrize("case", ["support_ticket", "pasted_key", "mangled_placeholders"])
def test_receipts_hold_no_values(runner, case):
    res, _, tmp = runner(case)
    text = res["receipt"].read_text() + (tmp / "egress.jsonl").read_text()
    for f in res["findings"]:
        assert f.span.value not in text
    expect = load_case(case)["expect"]
    assert res["status"] == expect["status"]


def test_unknown_case():
    with pytest.raises(LookupError):
        load_case("../../etc/passwd")
