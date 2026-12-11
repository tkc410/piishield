"""Seeded generator for the labelled synthetic corpus (eval/corpus.jsonl).

    uv run python -m eval.make_corpus          # writes eval/corpus.jsonl (byte-identical every time)

Every value is synthetic: documented test card numbers, 555-01xx and UK drama-range phone numbers,
documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), the two
documented example IBANs plus generated ones with computed check digits, randomly generated SSNs in
the valid format, example.test domains, invented surnames, and obviously fake keys from
piishield.fakes (built at run time, every one contains FAKE).

Each record: {"id", "kind", "text", "spans": [{"type", "start", "end"}]}. Hard negatives (order
numbers, 16-digit numbers that fail Luhn, version strings, UUIDs, git hashes, ...) carry no span.
A handful of records are deliberately hard for pattern matching (names mid-sentence, addresses
without a street suffix, obfuscated emails, 7-digit local numbers) so the weak rows are honest.
"""
from __future__ import annotations

import json
import random
import string
from pathlib import Path

from piishield.detect import iban_mod97
from piishield.fakes import fake_secret

OUT = Path(__file__).resolve().parent / "corpus.jsonl"
SEED = 20261210

FIRST = ["Maria", "Dev", "Priya", "Tomas", "Aiko", "Lena", "Omar", "Grace", "Felix", "Nadia", "Ravi", "Elena",
         "Jonah", "Mei", "Samuel", "Ines", "Kofi", "Hana", "Pavel", "Zara"]
LAST = ["Testwood", "Ashgrove", "Brindlemoor", "Corwick", "Dellamare", "Everholt", "Quillby", "Marrowfield",
        "Thistlecombe", "Larkspire", "Fernsby", "Ombrevale", "Pellinore", "Ravensmere", "Sablecroft", "Wrenfold"]
STREETS = ["Maple", "Harbor View", "Cedar", "Juniper", "Old Mill", "Lakeshore", "Willow Bend", "Granite", "Orchard"]
SUFFIX = ["Street", "St", "Avenue", "Ave", "Road", "Rd", "Lane", "Drive", "Court", "Way", "Boulevard"]
CITIES = [("Springfield", "IL", "62704"), ("Riverton", "WY", "82501"), ("Fairview", "OR", "97024"),
          ("Lakewood", "CO", "80226"), ("Brookfield", "WI", "53045")]
AREAS = ["212", "312", "415", "503", "617", "720", "206", "404"]
CARDS = ["4111111111111111", "4012888888881881", "4242424242424242", "5555555555554444", "5105105105105100",
         "2223003122003222", "378282246310005", "371449635398431", "6011111111111117", "6011000990139424",
         "3530111333300000", "3566002020360505", "30569309025904", "36227206271667"]
IBAN_DOC = ["GB82 WEST 1234 5698 7654 32", "DE89 3704 0044 0532 0130 00"]
IBAN_FMT = {"DE": ("", 18), "NL": ("ABNA", 10), "ES": ("", 20), "FR": ("", 23), "GB": ("NWBK", 14), "IT": ("X", 22)}


class B:
    """Text builder that records labelled spans."""

    def __init__(self) -> None:
        self.parts: list[str] = []
        self.spans: list[dict] = []
        self.n = 0

    def t(self, s: str) -> "B":
        self.parts.append(s)
        self.n += len(s)
        return self

    def v(self, type_: str, s: str) -> "B":
        self.spans.append({"type": type_, "start": self.n, "end": self.n + len(s)})
        return self.t(s)

    def text(self) -> str:
        return "".join(self.parts)


class Gen:
    def __init__(self, seed: int = SEED) -> None:
        self.r = random.Random(seed)
        self.k = 0

    def name(self, full=True):
        f = self.r.choice(FIRST)
        return f"{f} {self.r.choice(LAST)}" if full else f

    def email(self, name: str | None = None):
        name = name or self.name()
        f, l = (name.split() + ["x"])[:2]
        return self.r.choice([f"{f}.{l}@example.test".lower(), f"{f[0]}{l}@mail.example.test".lower(),
                              f"{f}_{self.r.randint(1, 99)}@support.example.test".lower(),
                              f"billing+{self.r.randint(100, 999)}@shop.example.test"])

    def phone(self):
        a, n = self.r.choice(AREAS), self.r.randint(0, 99)
        return self.r.choice([f"({a}) 555-01{n:02d}", f"{a}-555-01{n:02d}", f"+1 {a} 555 01{n:02d}",
                              f"{a}.555.01{n:02d}", f"+44 20 7946 0{self.r.randint(0, 999):03d}"])

    def card(self):
        c = self.r.choice(CARDS)
        style = self.r.choice(["spaced", "dashed", "plain"])
        if style == "plain":
            return c
        sep = " " if style == "spaced" else "-"
        if len(c) == 15:
            return sep.join([c[:4], c[4:10], c[10:]])
        if len(c) == 14:
            return sep.join([c[:4], c[4:10], c[10:]])
        return sep.join(c[i:i + 4] for i in range(0, len(c), 4))

    def ssn(self):
        while True:
            a = self.r.randint(1, 899)
            if a != 666:
                break
        return f"{a:03d}-{self.r.randint(1, 99):02d}-{self.r.randint(1, 9999):04d}"

    def iban(self):
        if self.r.random() < 0.25:
            return self.r.choice(IBAN_DOC)
        cc = self.r.choice(sorted(IBAN_FMT))
        prefix, ndig = IBAN_FMT[cc]
        bban = prefix + "".join(self.r.choice(string.digits) for _ in range(ndig))
        check = 98 - iban_mod97(cc + "00" + bban)
        compact = f"{cc}{check:02d}{bban}"
        return " ".join(compact[i:i + 4] for i in range(0, len(compact), 4)) if self.r.random() < 0.7 else compact

    def bad_iban(self):
        good = self.iban().replace(" ", "")
        bad = good[:2] + f"{(int(good[2:4]) + 1) % 100:02d}" + good[4:]
        return " ".join(bad[i:i + 4] for i in range(0, len(bad), 4))

    def ip(self):
        if self.r.random() < 0.2:
            return f"2001:db8:{self.r.randint(1, 0xffff):x}::{self.r.randint(1, 0xff):x}"
        return f"{self.r.choice(['192.0.2', '198.51.100', '203.0.113'])}.{self.r.randint(1, 254)}"

    def address(self, full=None):
        num = self.r.randint(1, 9999)
        a = f"{num} {self.r.choice(STREETS)} {self.r.choice(SUFFIX)}"
        if self.r.random() < 0.3:
            a += f", Apt {self.r.randint(1, 40)}{self.r.choice('ABC')}"
        if full if full is not None else self.r.random() < 0.6:
            c, st, z = self.r.choice(CITIES)
            a += f", {c}, {st} {z}"
        return a

    def secret(self):
        self.k += 1
        kind = self.r.choice(["sk", "github", "aws", "slack", "generic", "pem", "bearer"])
        return kind, fake_secret(kind, self.k)

    def uuid(self):
        h = "".join(self.r.choice("0123456789abcdef") for _ in range(32))
        return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:]}"

    def sha(self):
        return "".join(self.r.choice("0123456789abcdef") for _ in range(40))

    def bad_card(self):
        c = list(self.r.choice(CARDS[:6]))
        c[-1] = str((int(c[-1]) + 1) % 10)
        c = "".join(c)
        return " ".join(c[i:i + 4] for i in range(0, len(c), 4))

    def order(self):
        return "".join(self.r.choice(string.digits) for _ in range(10))


# --------------------------------------------------------------------------- templates

def support(g: Gen) -> B:
    b = B()
    n = g.name()
    b.t(f"Subject: {g.r.choice(['Refund request', 'Billing question', 'Order problem', 'Account access'])} "
        f"#{g.order()}\n\n")
    b.t(g.r.choice(["Hi support,\n\n", "Hello,\n\n", "Hi there,\n\n"]))
    b.t(g.r.choice(["My name is ", "This is ", "I'm "])).v("NAME", n).t(". ")
    b.t(f"Order {g.r.choice(['#', 'no. ', ''])}{g.order()} arrived damaged. ")
    if g.r.random() < 0.6:
        b.t("I paid with ").v("CARD", g.card()).t(". ")
    if g.r.random() < 0.5:
        b.t("Ship the replacement to ").v("ADDRESS", g.address()).t(". ")
    if g.r.random() < 0.3:
        b.t("Your colleague ").v("NAME", g.name()).t(" promised a callback that never came. ")
    b.t("\nYou can reach me at ").v("EMAIL", g.email(n))
    if g.r.random() < 0.7:
        b.t(" or ").v("PHONE", g.phone())
    b.t(".\n\nThanks!")
    return b


def email(g: Gen) -> B:
    b = B()
    to, frm = g.name(full=False), g.name()
    b.t(g.r.choice(["Hi ", "Hello ", "Dear "])).v("NAME", to).t(",\n\n")
    b.t("Following up on the invoice from last week. ")
    if g.r.random() < 0.6:
        b.t("Please send the payment to ").v("IBAN", g.iban()).t(". ")
    else:
        b.t("The amount is $1,284.50, due 2026-12-31. ")
    if g.r.random() < 0.6:
        b.t("Call me on ").v("PHONE", g.phone()).t(" if anything is unclear. ")
    if g.r.random() < 0.3:
        b.t("Our office moved to ").v("ADDRESS", g.address(full=True)).t(". ")
    if g.r.random() < 0.3:
        b.t("I've copied ").v("NAME", g.name()).t(" from our finance team. ")
    b.t(g.r.choice(["\n\nBest,\n", "\n\nThanks,\n", "\n\nKind regards,\n"])).v("NAME", frm)
    b.t("\n").v("EMAIL", g.email(frm))
    return b


def log(g: Gen) -> B:
    b = B()
    for _ in range(g.r.randint(2, 4)):
        b.t(f"2026-12-{g.r.randint(1, 28):02d}T{g.r.randint(0, 23):02d}:{g.r.randint(0, 59):02d}:{g.r.randint(0, 59):02d}Z ")
        what = g.r.random()
        if what < 0.4:
            b.t("INFO login ok user=").v("EMAIL", g.email()).t(" ip=").v("IP", g.ip()).t(f" req={g.uuid()}\n")
        elif what < 0.7:
            b.t("WARN rate limit client=").v("IP", g.ip()).t(f" build {g.r.randint(1, 9)}.{g.r.randint(0, 20)}.{g.r.randint(0, 9)}.{g.r.randint(0, 99)}\n")
        elif what < 0.85:
            b.t(f"DEBUG commit {g.sha()} deployed, version {g.r.randint(1, 4)}.{g.r.randint(0, 9)}.{g.r.randint(0, 9)}.{g.r.randint(1, 9)}\n")
        else:
            b.t("ERROR webhook failed for ").v("EMAIL", g.email()).t(f" order={g.order()} retry=3\n")
    return b


def code(g: Gen) -> B:
    b = B()
    kind, sec = g.secret()
    style = g.r.choice(["py", "env", "yaml", "curl"])
    if kind == "pem":
        b.t("# deploy key, do not commit\n").v("SECRET", sec).t("\n")
    elif kind == "bearer":
        b.t("curl -H \"Authorization: Bearer ").v("SECRET", sec).t("\" https://api.example.test/v2/items\n")
    elif style == "py":
        b.t("import client\n\n").t(g.r.choice(["API_KEY = \"", "api_key = \"", "TOKEN = \""])).v("SECRET", sec).t("\"\n")
        b.t(f"REQUEST_ID = \"{g.uuid()}\"\nclient.connect(\"https://api.example.test\", key=API_KEY)\n")
    elif style == "env":
        b.t(g.r.choice(["SECRET_KEY=", "ACCESS_KEY=", "AUTH_TOKEN="])).v("SECRET", sec).t("\n")
        b.t(f"GIT_SHA={g.sha()}\nDEBUG=false\n")
    elif style == "yaml":
        b.t("service:\n  url: https://hooks.example.test/in\n  ").t(g.r.choice(["token: ", "apikey: "])).v("SECRET", sec)
        b.t(f"\n  release: {g.r.randint(1, 3)}.{g.r.randint(0, 9)}.{g.r.randint(0, 9)}.{g.r.randint(0, 9)}\n")
    else:
        b.t("Here's the command that fails:\n  tool --key ").v("SECRET", sec).t(" --region us-east-1\n")
    if g.r.random() < 0.4:
        b.t(g.r.choice(["# placeholder for local runs\nAPI_KEY = \"your-api-key-here\"\n",
                        "token: ${GITHUB_TOKEN}\n", "password = \"changeme\"\n",
                        "class UserAccountSettingsProviderFactory2: pass\n"]))
    return b


def form(g: Gen) -> B:
    b = B()
    n = g.name()
    b.t("New hire intake\n").t("Name: ").v("NAME", n).t("\n")
    ssn = g.ssn()
    if g.r.random() < 0.3:
        ssn = ssn.replace("-", " ")
    b.t("SSN: ").v("SSN", ssn).t("\n")
    if g.r.random() < 0.25:
        c, st, z = g.r.choice(CITIES)
        b.t("Home address: ").v("ADDRESS", f"{g.r.randint(1, 99)} {g.r.choice(STREETS)}, {c}, {st} {z}").t("\n")
    else:
        b.t("Home address: ").v("ADDRESS", g.address(full=True)).t("\n")
    if g.r.random() < 0.4:
        b.t("Emergency contact: ").v("NAME", g.name()).t(", ").v("PHONE", g.phone()).t("\n")
    b.t("Mobile: ").v("PHONE", g.phone()).t("\n")
    b.t("Email: ").v("EMAIL", g.email(n)).t("\n")
    if g.r.random() < 0.4:
        b.t("Payroll account: ").v("IBAN", g.iban()).t("\n")
    b.t(f"Start date: 2027-01-{g.r.randint(4, 29):02d}\n")
    return b


def hard_negative(g: Gen) -> B:
    b = B()
    picks = g.r.sample([
        f"Order #{g.order()} shipped.", f"Ticket {g.order()} is closed.", f"Reference number: {g.order()}.",
        f"Card on file: {g.bad_card()} (fails the check digit).",
        f"Tracking 9400 1000 0000 {g.r.randint(1000, 9999)} {g.r.randint(1000, 9999)} 00.",
        f"Upgrade to version {g.r.randint(1, 9)}.{g.r.randint(0, 20)}.{g.r.randint(0, 9)}.{g.r.randint(0, 99)} fixes it.",
        f"SNMP OID 1.3.6.1.4.1.{g.r.randint(100, 999)}.1.2", f"Request id {g.uuid()}.", f"Commit {g.sha()}.",
        "Part no. 000-12-3456 and 666-01-2345 are internal SKUs.", f"ITIN-like 9{g.r.randint(10, 99)}-7{g.r.randint(0, 9)}-1234 rejected.",
        f"Bad IBAN copy: {g.bad_iban()}.", "Retina asset: logo@2x.png", "Ping @here when the build is green.",
        "Meeting at 12:30:45 on 2026-12-10.", f"MAC 00:1a:2b:{g.r.randint(10, 99)}:4d:5e on port 8080.",
        "Price $1,234.56, ZIP 94105-1234.", "Set API_KEY = \"your-api-key-here\" in .env.",
        "Hi team, thanks all!", "class getUserAccountSettingsForRegion2Impl: pass", "Use sk-learn style naming.",
        f"Build 2026.12.{g.r.randint(1, 28)} is out.", "Dear Customer, your ticket was updated.",
    ], 3)
    b.t(" ".join(picks))
    return b


def trap(g: Gen, i: int) -> B:
    """Hard negatives that a pattern detector does get wrong. Kept in so precision isn't flattered."""
    b = B()
    options = [
        lambda: b.t(f"We upgraded the router firmware to 10.{g.r.randint(1, 9)}.2.1 last night and it's stable."),
        lambda: b.t("We now have 3 Main Street locations open on weekends."),
        lambda: b.t("Dear Hiring Manager,\n\nPlease find the application attached."),
        lambda: b.t("Gift code 4532 0151 1283 0366 was redeemed."),
        lambda: b.t("Hello Kitchen Crew, the dishwasher is fixed."),
    ]
    options[i % len(options)]()
    return b


def weak(g: Gen, i: int) -> B:
    """Real PII that pattern matching misses. Labelled, so recall pays for it."""
    b = B()
    n = g.name()
    f = g.r.choice(FIRST).lower()
    options = [
        lambda: b.t("I spoke with ").v("NAME", n).t(" on the phone yesterday and she confirmed the refund."),
        lambda: b.t("Forward this to ").v("NAME", n).t(" in accounting when you get a chance."),
        lambda: b.t("thanks, ").v("NAME", f).t(" (sent from my phone)"),
        lambda: b.t("Deliver to ").v("ADDRESS", f"Flat {g.r.randint(1, 9)}, {g.r.randint(1, 99)} Harbor View, Riverton").t(" please."),
        lambda: b.t("Mail the forms to ").v("ADDRESS", f"PO Box {g.r.randint(100, 9999)}, Fairview, OR 97024").t("."),
        lambda: b.t("my address is ").v("ADDRESS", f"{g.r.randint(1, 999)} maple avenue").t(", the blue house."),
        lambda: b.t("Write to me at ").v("EMAIL", f"{f} dot {g.r.choice(LAST).lower()} at example dot test").t("."),
        lambda: b.t("Call the front desk on ").v("PHONE", f"555-01{g.r.randint(10, 99)}").t(" after 9."),
        lambda: b.t("The case was escalated by ").v("NAME", n).t(", who will own it from here."),
        lambda: b.t("Ask ").v("NAME", n).t(" about the badge reader on floor 3."),
    ]
    options[i % len(options)]()
    return b


def build(seed: int = SEED) -> list[dict]:
    g = Gen(seed)
    plan = [("support_ticket", support, 50), ("email", email, 35), ("log", log, 35), ("code", code, 35),
            ("form", form, 20), ("hard_negative", hard_negative, 25)]
    records = []
    for kind, fn, count in plan:
        for _ in range(count):
            records.append((kind, fn(g)))
    for i in range(5):
        records.append(("trap", trap(g, i)))
    for i in range(15):
        records.append(("weak", weak(g, i)))
    out = []
    for i, (kind, b) in enumerate(records, 1):
        out.append({"id": f"c{i:03d}", "kind": kind, "text": b.text(), "spans": b.spans})
    return out


def write(path: Path = OUT, seed: int = SEED) -> list[dict]:
    recs = build(seed)
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in recs))
    return recs


if __name__ == "__main__":
    recs = write()
    print(f"wrote {len(recs)} records, {sum(len(r['spans']) for r in recs)} labelled spans -> {OUT}")
