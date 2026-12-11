"""piishield scan | mask | restore | serve | demo

  python -m piishield scan  [FILE]                 findings: type, position, detector, validator (no values)
  python -m piishield mask  [FILE] [--vault PATH]  sanitized text on stdout; exit 3 if the policy blocks
  python -m piishield restore [FILE] --vault PATH  restored text on stdout; unknown placeholders on stderr
  python -m piishield serve [--port 8770]          local chat-completions-style proxy, 127.0.0.1 only
  python -m piishield demo CASE                    support_ticket | pasted_key | mangled_placeholders

FILE defaults to stdin. --vault writes/reads a plaintext JSON mapping: for demos only.
"""
from __future__ import annotations

import argparse
import json
import sys

from piishield.policy import Policy
from piishield.shield import Shield
from piishield.vault import Vault


def _read(path: str | None) -> str:
    if not path or path == "-":
        return sys.stdin.read()
    with open(path) as f:
        return f.read()


def cmd_scan(a) -> int:
    shield = Shield(Policy.load(a.policy))
    text = _read(a.file)
    _, findings = shield.sanitize_text(text)
    if a.json:
        rows = [{**f.public(), **({"value": f.span.value} if a.values else {})} for f in findings]
        print(json.dumps(rows, indent=2))
        return 0
    if not findings:
        print("nothing detected")
    for f in findings:
        extra = f"  {f.span.value!r}" if a.values else ""
        print(f"{f.span.type:<8} L{f.line}:C{f.column:<5} {f.action:<6} {f.span.detector:<18} {f.span.validator}{extra}")
    return 0


def cmd_mask(a) -> int:
    vault = Vault.load(a.vault) if a.vault and a.append else Vault()
    shield = Shield(Policy.load(a.policy), vault=vault)
    text, findings = shield.sanitize_text(_read(a.file))
    blocked = [f for f in findings if f.action == "block"]
    if blocked:
        for f in blocked:
            print(f"blocked: {f.span.type} at line {f.line}, column {f.column} [{f.span.detector}]", file=sys.stderr)
        print("Nothing written. Change config/policy.yaml or remove the value.", file=sys.stderr)
        return 3
    sys.stdout.write(text)
    if a.vault:
        vault.save(a.vault)
        print(f"vault: {a.vault} ({len(vault)} placeholders, plaintext, demo only: delete after use)", file=sys.stderr)
    return 0


def cmd_restore(a) -> int:
    shield = Shield(Policy.load(a.policy), vault=Vault.load(a.vault))
    r = shield.restore(_read(a.file))
    sys.stdout.write(r.text)
    for t in r.report.tolerant:
        print(f"tolerant: {t['as_written']!r} -> {t['placeholder']}", file=sys.stderr)
    for u in r.report.unknown:
        print(f"unknown placeholder {u['as_written']!r} at offset {u['offset']}: left as written", file=sys.stderr)
    return 0


def cmd_serve(a) -> int:
    from piishield.proxy import serve
    return serve(host=a.host, port=a.port, policy_path=a.policy)


def cmd_demo(a) -> int:
    from piishield.demo import run_case
    from models import ModelUnavailable
    try:
        run_case(a.case)
    except LookupError as e:
        print(e, file=sys.stderr)
        return 2
    except ModelUnavailable as e:
        print(e, file=sys.stderr)
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="piishield", description="The model only ever sees <EMAIL_1>.")
    ap.add_argument("--policy", default=None, help="policy YAML (default config/policy.yaml)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="list findings")
    s.add_argument("file", nargs="?")
    s.add_argument("--json", action="store_true")
    s.add_argument("--values", action="store_true", help="also print the detected values (local terminal only)")
    s.set_defaults(fn=cmd_scan)
    s = sub.add_parser("mask", help="print the sanitized text")
    s.add_argument("file", nargs="?")
    s.add_argument("--vault", help="write the placeholder mapping here (plaintext JSON, demo only)")
    s.add_argument("--append", action="store_true", help="reuse an existing --vault so numbering stays stable")
    s.set_defaults(fn=cmd_mask)
    s = sub.add_parser("restore", help="put values back using a vault file")
    s.add_argument("file", nargs="?")
    s.add_argument("--vault", required=True)
    s.set_defaults(fn=cmd_restore)
    s = sub.add_parser("serve", help="local proxy")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8770)
    s.set_defaults(fn=cmd_serve)
    s = sub.add_parser("demo", help="run a demo case")
    s.add_argument("case")
    s.set_defaults(fn=cmd_demo)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())
