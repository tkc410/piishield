"""Deterministic detectors. No model, no network.

Each detector proposes candidate spans with a regex, then a validator decides: a 16-digit number
is a CARD only if Luhn and the BIN-length rules say so, an IBAN only if mod-97 says so, an SSN only
if it is outside the never-issued ranges, a token is a SECRET if it carries a known key prefix or
looks random enough (Shannon entropy + character-class mixing). NAME and ADDRESS are pattern-based
and weak; the eval table says how weak.

Overlaps are resolved by type priority first, then span length.
"""
from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import asdict, dataclass

# Priority order for overlap resolution: earlier wins.
TYPES = ("SECRET", "IBAN", "CARD", "SSN", "EMAIL", "IP", "PHONE", "ADDRESS", "NAME")
PRIORITY = {t: i for i, t in enumerate(TYPES)}
WEAK = {"NAME", "ADDRESS"}


@dataclass(frozen=True)
class Span:
    type: str
    start: int
    end: int
    value: str
    detector: str
    validator: str
    confidence: float

    def public(self) -> dict:
        """Everything except the value. Safe for logs and receipts."""
        d = asdict(self)
        d.pop("value")
        return d


def line_col(text: str, idx: int) -> tuple[int, int]:
    line = text.count("\n", 0, idx) + 1
    col = idx - (text.rfind("\n", 0, idx) + 1) + 1
    return line, col


# --------------------------------------------------------------------------- validators

def luhn_ok(digits: str) -> bool:
    if not digits.isdigit() or len(digits) < 2:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def card_brand(d: str) -> str | None:
    """BIN (issuer prefix) + length rules for the major networks. Unknown prefix -> None."""
    n = len(d)
    p2, p3, p4, p6 = int(d[:2]), int(d[:3]), int(d[:4]), int(d[:6])
    if d[0] == "4" and n in (13, 16, 19):
        return "visa"
    if (51 <= p2 <= 55 or 2221 <= p4 <= 2720) and n == 16:
        return "mastercard"
    if p2 in (34, 37) and n == 15:
        return "amex"
    if (p4 == 6011 or p2 == 65 or 644 <= p3 <= 649 or 622126 <= p6 <= 622925) and 16 <= n <= 19:
        return "discover"
    if 3528 <= p4 <= 3589 and 16 <= n <= 19:
        return "jcb"
    if (300 <= p3 <= 305 or p2 in (36, 38, 39) or p4 == 3095) and 14 <= n <= 19:
        return "diners"
    return None


def _card_grouping_ok(groups: list[str], seps: list[str]) -> bool:
    if len(groups) == 1:
        return True
    if len(set(seps)) != 1:
        return False
    lens = [len(g) for g in groups]
    if lens in ([4, 6, 5], [4, 6, 4]):           # amex / diners print style
        return True
    return all(x == 4 for x in lens[:-1]) and 1 <= lens[-1] <= 4


IBAN_LENGTHS = {
    "AD": 24, "AT": 20, "BE": 16, "BG": 22, "CH": 21, "CY": 28, "CZ": 24, "DE": 22, "DK": 18,
    "EE": 20, "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GR": 27, "HR": 21, "HU": 28, "IE": 22,
    "IS": 26, "IT": 27, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MT": 31, "NL": 18,
    "NO": 15, "PL": 28, "PT": 25, "RO": 24, "SE": 24, "SI": 19, "SK": 24,
}


def iban_mod97(iban: str) -> int:
    s = iban[4:] + iban[:4]
    num = "".join(str(int(c, 36)) for c in s)
    return int(num) % 97


def iban_ok(compact: str) -> tuple[bool, str]:
    cc = compact[:2]
    if cc not in IBAN_LENGTHS:
        return False, f"unknown country {cc}"
    if len(compact) != IBAN_LENGTHS[cc]:
        return False, f"length {len(compact)} != {IBAN_LENGTHS[cc]} for {cc}"
    if not compact[2:4].isdigit():
        return False, "check digits not numeric"
    if iban_mod97(compact) != 1:
        return False, "mod-97 failed"
    return True, "mod-97 ok"


def ssn_ok(area: str, group: str, serial: str) -> tuple[bool, str]:
    a = int(area)
    if a == 0 or a == 666 or a >= 900:
        return False, f"area {area} never issued"
    if group == "00":
        return False, "group 00 never issued"
    if serial == "0000":
        return False, "serial 0000 never issued"
    return True, "area/group/serial ranges ok"


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def _char_class(c: str) -> int:
    return 0 if c.islower() else 1 if c.isupper() else 2 if c.isdigit() else 3


def class_transitions(s: str) -> float:
    """Share of adjacent character pairs that switch class (lower/upper/digit/other).
    Random tokens switch about half the time; camelCase identifiers rarely do."""
    if len(s) < 2:
        return 0.0
    return sum(_char_class(a) != _char_class(b) for a, b in zip(s, s[1:])) / (len(s) - 1)


def looks_random(tok: str, min_len: int = 32) -> tuple[bool, str]:
    if len(tok) < min_len:
        return False, "too short"
    if re.fullmatch(r"[0-9a-fA-F-]+", tok):
        return False, "hex only (hash / UUID)"
    up = sum(c.isupper() for c in tok)
    lo = sum(c.islower() for c in tok)
    dg = sum(c.isdigit() for c in tok)
    if up < 2 or lo < 2 or dg < 2:
        return False, "not mixed case + digits"
    h = shannon_entropy(tok)
    t = class_transitions(tok)
    if h < 4.2 or t < 0.3:
        return False, f"entropy {h:.2f} / transitions {t:.2f} too low"
    return True, f"entropy {h:.2f} bits/char, transitions {t:.2f}"


# --------------------------------------------------------------------------- detectors

FILE_EXT_TLDS = {"png", "jpg", "jpeg", "gif", "svg", "webp", "js", "ts", "css", "py", "json", "txt",
                 "md", "html", "lock", "map", "yaml", "yml", "toml", "zip", "gz", "pdf", "exe", "sh"}
EMAIL_RE = re.compile(
    r"(?<![\w.+%-])([A-Za-z0-9](?:[A-Za-z0-9._%+-]{0,62}[A-Za-z0-9_%+-])?"
    r"@((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+([A-Za-z]{2,24})))(?![\w-]|\.[A-Za-z0-9])")


def detect_email(text: str):
    for m in EMAIL_RE.finditer(text):
        local = m.group(1).split("@")[0]
        tld = m.group(3).lower()
        if ".." in local:
            continue
        if tld in FILE_EXT_TLDS:
            continue
        yield Span("EMAIL", m.start(1), m.end(1), m.group(1), "email.regex", f"TLD .{tld} ok", 0.95)


ID_CONTEXT = re.compile(r"(?i)(?:order|invoice|ticket|tracking|ref(?:erence)?|account|acct|case|id|no\.?|number|#)\s*[:#]?\s*$")
NANP_RE = re.compile(r"(?<![\w+#/.-])(?:(\+)?1[ .-]?)?(\(\d{3}\)|\d{3})[ .-]?(\d{3})[ .-]?(\d{4})(?![\w-]|\.\d)")
E164_RE = re.compile(r"(?<![\w+])\+([2-9]\d{0,2})((?:[ .-]?\d){6,13})(?![\w-]|\.\d)")


def detect_phone(text: str):
    for m in NANP_RE.finditer(text):
        raw = m.group(0)
        digits = re.sub(r"\D", "", raw)
        if len(digits) == 11:
            digits = digits[1:]
        area, exch = digits[:3], digits[3:6]
        if len(digits) != 10 or area[0] in "01" or exch[0] in "01":
            continue
        if raw.isdigit():
            continue                          # bare 10-digit run: more likely an id than a phone
        if ID_CONTEXT.search(text[max(0, m.start() - 20):m.start()]):
            continue
        yield Span("PHONE", m.start(), m.end(), raw, "phone.nanp", "NANP 10 digits, area/exchange ok", 0.9)
    for m in E164_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if not 8 <= len(digits) <= 15:
            continue
        yield Span("PHONE", m.start(), m.end(), m.group(0), "phone.e164", f"E.164 {len(digits)} digits", 0.85)


DIGIT_RUN = re.compile(r"(?<![\w.])\d+(?:[ -]\d+)*(?![\w]|\.\d)")


def detect_card(text: str):
    for run in DIGIT_RUN.finditer(text):
        groups = list(re.finditer(r"\d+", run.group(0)))
        i = 0
        while i < len(groups):
            found = None
            for j in range(len(groups), i, -1):
                sub = groups[i:j]
                digits = "".join(g.group(0) for g in sub)
                if not 13 <= len(digits) <= 19:
                    continue
                seps = [run.group(0)[a.end():b.start()] for a, b in zip(sub, sub[1:])]
                if not _card_grouping_ok([g.group(0) for g in sub], seps):
                    continue
                if not luhn_ok(digits):
                    continue
                brand = card_brand(digits)
                if not brand:
                    continue
                found = (j, sub, brand, digits)
                break
            if found:
                j, sub, brand, digits = found
                s, e = run.start() + sub[0].start(), run.start() + sub[-1].end()
                yield Span("CARD", s, e, text[s:e], "card.digits", f"Luhn ok, BIN {brand}/{len(digits)}", 0.99)
                i = j
            else:
                i += 1


SSN_RE = re.compile(r"(?<![\w-])(\d{3})-(\d{2})-(\d{4})(?![\w-])")
SSN_CTX_RE = re.compile(r"(?i)\b(?:ssn|social security(?: number| no\.?)?)\b[^\d\n]{0,20}(\d{3})[ ]?(\d{2})[ ]?(\d{4})(?!\d)")


def detect_ssn(text: str):
    for rx, name in ((SSN_RE, "ssn.dashed"), (SSN_CTX_RE, "ssn.context")):
        for m in rx.finditer(text):
            ok, why = ssn_ok(*m.groups())
            if not ok:
                continue
            s = m.start(1)
            yield Span("SSN", s, m.end(), text[s:m.end()], name, why, 0.97)


IBAN_RE = re.compile(r"(?<![A-Za-z0-9])([A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?)(?![A-Za-z0-9])")


def detect_iban(text: str):
    for m in IBAN_RE.finditer(text):
        compact = m.group(1).replace(" ", "")
        ok, why = iban_ok(compact)
        if ok:
            yield Span("IBAN", m.start(1), m.end(1), m.group(1), "iban.regex", why, 0.99)


IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
IPV6_RE = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
VERSION_CTX = re.compile(r"(?i)(?:version|ver\.?|build|release|firmware|oid|v)\s*:?\s*$")


def detect_ip(text: str):
    for m in IPV4_RE.finditer(text):
        try:
            ipaddress.IPv4Address(m.group(0))
        except ValueError:
            continue
        if VERSION_CTX.search(text[max(0, m.start() - 12):m.start()]):
            continue
        yield Span("IP", m.start(), m.end(), m.group(0), "ip.v4", "IPv4 parse ok", 0.9)
    for m in IPV6_RE.finditer(text):
        cand = m.group(0)
        if len(cand) < 6 or ("::" not in cand and cand.count(":") != 7):
            continue
        if not re.search(r"\d", cand):
            continue
        try:
            ipaddress.IPv6Address(cand)
        except ValueError:
            continue
        yield Span("IP", m.start(), m.end(), cand, "ip.v6", "IPv6 parse ok", 0.9)


_PEM_B = "-----BEGIN "
_PEM_E = "-----END "
SECRET_PREFIX = [
    ("secret.sk", re.compile(r"(?<![\w-])sk-[A-Za-z0-9_-]{20,}")),
    ("secret.github", re.compile(r"(?<![\w])(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("secret.aws_akid", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])")),
    ("secret.slack", re.compile(r"(?<![\w-])xox[abposr]-[A-Za-z0-9-]{10,}")),
    ("secret.pem", re.compile(re.escape(_PEM_B) + r"((?:[A-Z0-9]+ )*)PRIVATE KEY-----[\s\S]*?" + re.escape(_PEM_E) + r"\1PRIVATE KEY-----")),
]
SECRET_ASSIGN = re.compile(
    r"(?i)(?:api[_-]?key|apikey|secret(?:[_-]?key)?|access[_-]?key|auth[_-]?token|token|passw(?:or)?d|pwd|client[_-]?secret)"
    r"[\"']?\s*[:=]\s*[\"']?([^\s\"'`,;]{12,})")
SECRET_BEARER = re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{20,})")
TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_+/-])[A-Za-z0-9_+/-]{32,}={0,2}(?![A-Za-z0-9_+/=-])")
NOT_A_SECRET = re.compile(r"(?i)^(?:<.*>|\$\{.*\}|\{\{.*\}\}|your[_-].*|x{6,}.*|\*{4,}.*|changeme.*|example.*|placeholder.*|os\.environ.*|process\.env.*|none|null|true|false)$")


def detect_secret(text: str):
    for name, rx in SECRET_PREFIX:
        for m in rx.finditer(text):
            yield Span("SECRET", m.start(), m.end(), m.group(0), name, "known key prefix", 0.99)
    for rx, name in ((SECRET_ASSIGN, "secret.assignment"), (SECRET_BEARER, "secret.bearer")):
        for m in rx.finditer(text):
            val = m.group(1)
            if NOT_A_SECRET.match(val):
                continue
            h = shannon_entropy(val)
            if h < 3.0:
                continue
            yield Span("SECRET", m.start(1), m.end(1), val, name, f"key-like name, entropy {h:.2f}", 0.9)
    for m in TOKEN_RE.finditer(text):
        ok, why = looks_random(m.group(0))
        if ok:
            yield Span("SECRET", m.start(), m.end(), m.group(0), "secret.entropy", why, 0.8)


STREET_SUFFIX = (r"Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Place|Pl|"
                 r"Terrace|Ter|Circle|Cir|Parkway|Pkwy|Highway|Hwy|Square|Sq|Trail|Trl")
ADDRESS_RE = re.compile(
    r"(?<![\w#-])\d{1,6}[A-Za-z]?\s+(?:(?:N|S|E|W|NE|NW|SE|SW)\.?\s+)?"
    r"(?:(?:[A-Z][a-zA-Z'-]+|\d+(?:st|nd|rd|th))\s+){1,4}(?:" + STREET_SUFFIX + r")\b\.?"
    r"(?:,?\s+(?:Apt|Apartment|Suite|Ste|Unit|#)\.?\s*[A-Za-z0-9-]+)?"
    r"(?:,\s*[A-Z][a-zA-Z]+(?:\s[A-Z][a-zA-Z]+)*,\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?)?")


def detect_address(text: str):
    for m in ADDRESS_RE.finditer(text):
        yield Span("ADDRESS", m.start(), m.end(), m.group(0), "address.us_street", "weak: number + street + suffix", 0.6)


NOT_NAMES = {
    "Support", "Team", "All", "There", "Everyone", "Sir", "Madam", "Customer", "Service", "Billing", "Again",
    "Urgent", "Folks", "Guys", "Friend", "Friends", "Admin", "Sales", "Hello", "Thanks", "Regards", "Best",
    "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday", "January", "February",
    "March", "April", "May", "June", "July", "August", "September", "October", "November", "December",
    "The", "This", "That", "We", "You", "It", "Not", "Just", "Getting", "Trying", "Unable", "Sorry", "Please",
    "Writing", "Following", "Looking", "Still", "Here", "Glad", "Happy", "Sure", "Ok", "Okay", "Yes", "No",
    "Mr", "Mrs", "Ms", "Dr", "Hi", "Dear", "Hey", "Cheers", "Sincerely", "Kind", "Warm", "Morning", "Afternoon",
}
_NAME = r"([A-Z][a-z]+(?:[ -][A-Z][a-z'-]+){0,2})"
NAME_RULES = [
    ("name.greeting", re.compile(r"\b(?:Hi|Hello|Hey|Dear|Thanks|Thank you|Cheers)\b,?[ \t]+" + _NAME + r"\b")),
    ("name.signoff", re.compile(r"(?m)^[ \t]*(?:Thanks|Thank you|Best|Regards|Best regards|Kind regards|Cheers|Sincerely|Warm regards)[,.!]?[ \t]*\n[ \t]*(?:-{1,2}[ \t]*)?" + _NAME + r"[ \t]*$")),
    ("name.intro", re.compile(r"\b(?:[Mm]y name is|[Tt]his is|I am|I'm)[ \t]+" + _NAME + r"\b")),
    ("name.field", re.compile(r"(?im)^[ \t]*(?:name|full name|customer|contact|employee|applicant)[ \t]*:[ \t]*" + r"([A-Z][a-z]+(?:[ -][A-Z][a-z'-]+){0,2})")),
]


def detect_name(text: str, names: tuple[str, ...] = ()):
    for name, rx in NAME_RULES:
        for m in rx.finditer(text):
            words = m.group(1).split()
            while words and words[-1] in NOT_NAMES:
                words.pop()
            if not words or words[0] in NOT_NAMES:
                continue
            val = " ".join(words)
            s = m.start(1)
            yield Span("NAME", s, s + len(val), val, name, "weak: pattern only", 0.5)
    for n in names:
        if not n.strip():
            continue
        for m in re.finditer(r"(?<!\w)" + re.escape(n) + r"(?!\w)", text):
            yield Span("NAME", m.start(), m.end(), m.group(0), "name.list", "user-supplied name list", 0.9)


DETECTORS = {
    "SECRET": detect_secret, "IBAN": detect_iban, "CARD": detect_card, "SSN": detect_ssn,
    "EMAIL": detect_email, "IP": detect_ip, "PHONE": detect_phone, "ADDRESS": detect_address,
}


def candidates(text: str, names: tuple[str, ...] = (), types=None) -> list[Span]:
    out: list[Span] = []
    for t, fn in DETECTORS.items():
        if types is None or t in types:
            out.extend(fn(text))
    if types is None or "NAME" in types:
        out.extend(detect_name(text, tuple(names)))
    return out


def resolve(spans: list[Span]) -> list[Span]:
    """Keep non-overlapping spans: higher-priority type wins, then the longer span, then the earlier one."""
    chosen: list[Span] = []
    for s in sorted(spans, key=lambda s: (PRIORITY[s.type], -(s.end - s.start), s.start)):
        if all(s.end <= c.start or s.start >= c.end for c in chosen):
            chosen.append(s)
    return sorted(chosen, key=lambda s: s.start)


def detect(text: str, names: tuple[str, ...] = (), types=None) -> list[Span]:
    return resolve(candidates(text, names, types))
