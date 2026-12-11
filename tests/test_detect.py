"""Detectors, validators and overlap resolution. All values synthetic."""
import pytest

from piishield.detect import (Span, card_brand, class_transitions, detect, iban_ok, line_col, looks_random, luhn_ok,
                              resolve, shannon_entropy, ssn_ok)
from piishield.fakes import KINDS, fake_secret


def types(text, **kw):
    return [(s.type, s.value) for s in detect(text, **kw)]


# ---------------------------------------------------------------- validators

@pytest.mark.parametrize("n", ["4111111111111111", "5555555555554444", "378282246310005", "6011111111111117",
                               "3530111333300000", "30569309025904", "2223003122003222"])
def test_luhn_accepts_documented_test_cards(n):
    assert luhn_ok(n) and card_brand(n)


def test_luhn_rejects_off_by_one():
    assert not luhn_ok("4111111111111112")


def test_bin_length_rules():
    assert card_brand("4111111111111111") == "visa"
    assert card_brand("378282246310005") == "amex"
    assert card_brand("37828224631000") is None          # amex must be 15 digits
    assert card_brand("9400100000000000") is None        # unknown prefix


def test_iban_mod97():
    assert iban_ok("GB82WEST12345698765432")[0]
    assert iban_ok("DE89370400440532013000")[0]
    assert not iban_ok("GB83WEST12345698765432")[0]      # check digits off by one
    assert not iban_ok("GB82WEST1234569876543")[0]       # wrong length for GB
    assert not iban_ok("ZZ82WEST12345698765432")[0]      # unknown country


@pytest.mark.parametrize("area,group,serial,ok", [("123", "45", "6780", True), ("000", "12", "3456", False),
                                                  ("666", "12", "3456", False), ("912", "34", "5678", False),
                                                  ("123", "00", "4567", False), ("123", "45", "0000", False)])
def test_ssn_ranges(area, group, serial, ok):
    assert ssn_ok(area, group, serial)[0] is ok


def test_entropy_heuristic():
    assert shannon_entropy("aaaa") == 0
    assert looks_random(fake_secret("generic", 3))[0]
    assert not looks_random("9fceb02d0ae598e95dc970b74767f19372d61af8")[0]          # git sha: hex only
    assert not looks_random("123e4567-e89b-42d3-a456-426614174000")[0]              # UUID
    assert not looks_random("getUserAccountSettingsForRegion2Impl")[0]              # camelCase
    assert class_transitions("getUserAccountSettings") < 0.3


def test_line_col():
    assert line_col("ab\ncd", 4) == (2, 2)


# ---------------------------------------------------------------- detectors: positives

def test_email():
    assert types("write to maria.testwood@example.test today") == [("EMAIL", "maria.testwood@example.test")]


@pytest.mark.parametrize("p", ["(415) 555-0142", "415-555-0142", "+1 415 555 0142", "415.555.0142", "+44 20 7946 0958"])
def test_phone_formats(p):
    assert types(f"call {p} now") == [("PHONE", p)]


@pytest.mark.parametrize("c", ["4111 1111 1111 1111", "4111-1111-1111-1111", "4111111111111111", "3782 822463 10005"])
def test_card_formats(c):
    assert types(f"card {c} please") == [("CARD", c)]


def test_ssn_dashed_and_context():
    assert types("SSN: 123-45-6780") == [("SSN", "123-45-6780")]
    assert types("social security number 123 45 6780") == [("SSN", "123 45 6780")]


def test_iban_spaced_and_compact():
    assert types("pay GB82 WEST 1234 5698 7654 32 now") == [("IBAN", "GB82 WEST 1234 5698 7654 32")]
    assert types("pay DE89370400440532013000.") == [("IBAN", "DE89370400440532013000")]


def test_ip_v4_v6():
    assert types("from 203.0.113.7 and 2001:db8::42") == [("IP", "203.0.113.7"), ("IP", "2001:db8::42")]


@pytest.mark.parametrize("kind", KINDS)
def test_secret_kinds(kind):
    key = fake_secret(kind, 1)
    text = f"Authorization: Bearer {key}" if kind == "bearer" else f"config value {key} end"
    found = detect(text)
    assert [s.type for s in found] == ["SECRET"]
    assert key in found[0].value or found[0].value in key


def test_secret_assignment():
    assert types('password = "Tr0ub4dor&3-horse-FAKE"') == [("SECRET", "Tr0ub4dor&3-horse-FAKE")]


def test_address():
    assert types("Ship to 742 Maple Avenue, Apt 4B, Springfield, IL 62704 please") == \
        [("ADDRESS", "742 Maple Avenue, Apt 4B, Springfield, IL 62704")]


@pytest.mark.parametrize("text,name", [("Hi Maria,\nthanks", "Maria"), ("My name is Maria Testwood.", "Maria Testwood"),
                                       ("Name: Dev Ashgrove\n", "Dev Ashgrove"), ("Best regards,\nPriya Larkspire", "Priya Larkspire")])
def test_name_heuristics(text, name):
    assert ("NAME", name) in types(text)


def test_name_list_from_policy():
    assert ("NAME", "Ravi Quillby") in types("ask Ravi Quillby about it", names=("Ravi Quillby",))
    assert types("ask Ravi Quillby about it") == []           # the known gap without a list


# ---------------------------------------------------------------- hard negatives

@pytest.mark.parametrize("text", [
    "Order #4155550123 shipped.",                      # order number that looks like a phone
    "Reference number: 2125550147",
    "Card 4111 1111 1111 1112 fails Luhn.",            # 16 digits, not Luhn
    "Tracking 9400 1000 0000 1234 5678 00.",           # long digit run, no known BIN
    "Upgrade to version 1.2.3.4 today.",               # version string, not an IP
    "SNMP OID 1.3.6.1.4.1.311.1.2",
    "build 10.0.19041.1",
    "Request id 123e4567-e89b-42d3-a456-426614174000.",  # UUID, not a secret
    "Commit 9fceb02d0ae598e95dc970b74767f19372d61af8.",  # git sha, not a secret
    "Part 000-12-3456 and 666-01-2345 and 912-34-5678.",  # never-issued SSN ranges
    "Bad IBAN GB83 WEST 1234 5698 7654 32.",
    "Retina asset logo@2x.png",
    "Meeting at 12:30:45 on 2026-12-10.",
    "MAC 00:1a:2b:3c:4d:5e",
    'API_KEY = "your-api-key-here"',
    "token: ${GITHUB_TOKEN}",
    "Use sk-learn naming.",
    "Hi team, thanks all!",
    "Dear Customer, your ticket was updated.",
])
def test_hard_negatives(text):
    assert detect(text) == []


# ---------------------------------------------------------------- overlaps

def test_overlap_priority_beats_length():
    a = Span("NAME", 0, 20, "x" * 20, "t", "", 0.5)
    b = Span("EMAIL", 5, 10, "y" * 5, "t", "", 0.9)
    assert resolve([a, b]) == [b]


def test_overlap_same_type_longer_wins():
    a = Span("SECRET", 0, 10, "a" * 10, "t", "", 0.9)
    b = Span("SECRET", 2, 30, "b" * 28, "t", "", 0.8)
    assert resolve([a, b]) == [b]


def test_overlap_in_text_secret_beats_assignment_duplicate():
    key = fake_secret("sk", 2)
    found = detect(f'API_KEY = "{key}"')
    assert len(found) == 1 and found[0].value == key and found[0].detector == "secret.sk"


def test_iban_wins_over_card_digits_inside_it():
    found = detect("IBAN DE89 3704 0044 0532 0130 00")
    assert [s.type for s in found] == ["IBAN"]
