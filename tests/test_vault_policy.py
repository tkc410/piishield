"""Session-stable numbering, policy actions, demo-only vault file."""
import os
import stat

import pytest

from piishield import Blocked, Policy, Shield, Vault


def test_same_value_same_placeholder_across_messages_and_calls():
    s = Shield(Policy.load())
    t1, _ = s.sanitize_text("mail maria@example.test and dev@example.test")
    t2, _ = s.sanitize_text("again: MARIA@example.test")
    assert t1 == "mail <EMAIL_1> and <EMAIL_2>"
    assert t2 == "again: <EMAIL_1>"                           # case-folded: same address, same placeholder


def test_numbering_is_per_type():
    s = Shield(Policy.load())
    t, _ = s.sanitize_text("dev@example.test (415) 555-0142 maria@example.test")
    assert t == "<EMAIL_1> <PHONE_1> <EMAIL_2>"


def test_phone_formats_normalise_to_one_placeholder():
    v = Vault()
    assert v.placeholder_for("PHONE", "(415) 555-0142") == v.placeholder_for("PHONE", "415.555.0142")
    assert v.get("<PHONE_1>") == "(415) 555-0142"            # first form seen is what comes back


def test_new_session_restarts_numbering():
    a, b = Shield(Policy.load()), Shield(Policy.load())
    a.sanitize_text("x@example.test y@example.test")
    assert b.sanitize_text("y@example.test")[0] == "<EMAIL_1>"


def test_policy_mask_block_allow():
    p = Policy.load().with_actions({"EMAIL": "allow", "PHONE": "mask", "CARD": "block"})
    s = Shield(p)
    text, findings = s.sanitize_text("maria@example.test (415) 555-0142")
    assert text == "maria@example.test <PHONE_1>"
    assert {f.span.type: f.action for f in findings} == {"EMAIL": "allow", "PHONE": "mask"}
    with pytest.raises(Blocked) as e:
        s.call([{"role": "user", "content": "card 4111 1111 1111 1111"}], lambda m: "unused")
    assert "CARD at message 1 (user), line 1, column 6" in str(e.value)
    assert "4111" not in str(e.value)


def test_default_policy_blocks_secret_and_ssn():
    p = Policy.load()
    assert p.action("SECRET") == "block" and p.action("SSN") == "block" and p.action("EMAIL") == "mask"


def test_policy_rejects_unknown_type_and_action():
    with pytest.raises(ValueError):
        Policy({"EMIAL": "mask"})
    with pytest.raises(ValueError):
        Policy({"EMAIL": "redact"})


def test_vault_file_roundtrip_is_0600(tmp_path):
    v = Vault()
    v.placeholder_for("EMAIL", "maria@example.test")
    p = tmp_path / "demo.vault.json"
    v.save(p)
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    w = Vault.load(p)
    assert w.get("<EMAIL_1>") == "maria@example.test"
    assert w.placeholder_for("EMAIL", "dev@example.test") == "<EMAIL_2>"   # numbering continues
