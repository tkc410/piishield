"""Tolerant restore, unknown placeholders, streaming across chunk boundaries."""
import pytest

from piishield.restore import StreamRestorer, restore_text

VALUES = {"<EMAIL_1>": "maria@example.test", "<PHONE_1>": "(415) 555-0142", "<NAME_1>": "Maria Testwood",
          "<PHONE_12>": "(312) 555-0188"}
look = VALUES.get


@pytest.mark.parametrize("written", ["<EMAIL_1>", "<Email_1>", "EMAIL_1", "Email_1", "<email_1 >", "< EMAIL_1 >",
                                     "<EMAIL\\_1>", "\\<EMAIL\\_1\\>", "&lt;EMAIL_1&gt;", "[EMAIL_1]", "<EMAIL-1>",
                                     "<EMAIL 1>", "EMAIL_1>", "<EMAIL_1"])
def test_tolerant_variants(written):
    r = restore_text(f"sent to {written}.", look)
    assert r.text == "sent to maria@example.test."
    assert r.report.restored == 1 and not r.report.unknown


def test_exact_vs_tolerant_counted():
    r = restore_text("<EMAIL_1> and Email_1", look)
    assert r.report.exact == 1 and r.report.tolerant == [{"as_written": "Email_1", "placeholder": "<EMAIL_1>"}]


@pytest.mark.parametrize("text", ["my_EMAIL_1 var", "EMAIL_1x", "phone 1 is busy", "PHONE 1", "an email-1 thing",
                                  "EMAILS_1"])
def test_not_placeholders(text):
    r = restore_text(text, look)
    assert r.text == text and r.report.restored == 0


def test_invented_placeholder_is_flagged_not_guessed():
    r = restore_text("ask <EMAIL_9> or <Email_1>", look)
    assert r.text == "ask <EMAIL_9> or maria@example.test"
    assert r.report.unknown == [{"as_written": "<EMAIL_9>", "placeholder": "<EMAIL_9>", "offset": 4}]
    assert r.report.summary()["unknown"] == ["<EMAIL_9>"]


def test_longer_number_not_confused():
    assert restore_text("<PHONE_12>", look).text == "(312) 555-0188"
    assert restore_text("PHONE_1 PHONE_12", look).text == "(415) 555-0142 (312) 555-0188"


def test_segments_for_display():
    segs = []
    restore_text("hi <NAME_1>, <EMAIL_9>", look, segments=segs)
    kinds = [s["kind"] for s in segs if s["text"]]
    assert kinds == ["text", "restored", "text", "unknown"]


def _stream(text, cuts):
    sr = StreamRestorer(look)
    parts, last = [], 0
    for c in cuts + [len(text)]:
        parts.append(sr.feed(text[last:c]))
        last = c
    parts.append(sr.flush())
    return "".join(parts), sr


REPLY = ("Hi <Name_1>,\nWe emailed Email_1 and copied <email_1 >; call <PHONE_1> or [PHONE_1] or PHONE\\_12.\n"
         "Escaped &lt;EMAIL_1&gt; and \\<NAME\\_1\\>. A specialist at <EMAIL_9> will follow up. my_EMAIL_1 stays.")


def test_stream_every_single_split_point_matches_whole():
    whole = restore_text(REPLY, look)
    for i in range(len(REPLY) + 1):
        out, sr = _stream(REPLY, [i])
        assert out == whole.text, f"split at {i}: {REPLY[:i]!r} | {REPLY[i:]!r}"
        assert sr.report.restored == whole.report.restored


def test_stream_char_by_char_matches_whole():
    whole = restore_text(REPLY, look)
    out, sr = _stream(REPLY, list(range(1, len(REPLY))))
    assert out == whole.text
    assert [u["placeholder"] for u in sr.report.unknown] == ["<EMAIL_9>"]
    assert [u["offset"] for u in sr.report.unknown] == [u["offset"] for u in whole.report.unknown]


def test_split_placeholder_is_held_until_complete():
    sr = StreamRestorer(look)
    assert sr.feed("call <PHO") == "call "
    assert sr.pending == "<PHO"
    assert sr.feed("NE_1> now") == "(415) 555-0142 now"
    assert sr.flush() == ""


def test_held_tail_released_when_it_cannot_be_a_placeholder():
    sr = StreamRestorer(look)
    assert sr.feed("x <EM") == "x "
    assert sr.feed("BER") == "<EMBER"          # "<EMBER" can no longer become a placeholder
    assert sr.flush() == ""
