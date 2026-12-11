"""Per-type precision / recall / F1 on the synthetic corpus, plus the release gate.

    make eval        # regenerates eval/corpus.jsonl (seeded), scores the detectors, applies the gate

Matching: a predicted span is a true positive if it has the same type as an unmatched gold span and
covers at least half of it (one-to-one). Gate: CARD, SSN and SECRET need recall >= 0.99 and
precision >= 0.95, otherwise exit code 1. NAME and ADDRESS are reported, not gated: they are the
known weak rows.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

from eval import make_corpus
from piishield.detect import TYPES, WEAK, detect

ROOT = Path(__file__).resolve().parents[1]
GATED = {"CARD": (0.99, 0.95), "SSN": (0.99, 0.95), "SECRET": (0.99, 0.95)}   # type: (min recall, min precision)
ROW_ORDER = ("EMAIL", "PHONE", "CARD", "SSN", "IBAN", "IP", "SECRET", "ADDRESS", "NAME")


def _overlap(a: dict, b) -> int:
    return max(0, min(a["end"], b.end) - max(a["start"], b.start))


def evaluate(records: list[dict]) -> dict:
    tp, fp, fn = defaultdict(int), defaultdict(int), defaultdict(int)
    fps, fns = [], []
    for r in records:
        pred = detect(r["text"])
        gold = list(r["spans"])
        used = set()
        for p in pred:
            match = None
            for gi, g in enumerate(gold):
                if gi in used or g["type"] != p.type:
                    continue
                if _overlap(g, p) * 2 >= (g["end"] - g["start"]):
                    match = gi
                    break
            if match is None:
                fp[p.type] += 1
                fps.append({"id": r["id"], "kind": r["kind"], "type": p.type, "text": r["text"][p.start:p.end],
                            "detector": p.detector, "context": _context(r["text"], p.start, p.end)})
            else:
                used.add(match)
                tp[p.type] += 1
        for gi, g in enumerate(gold):
            if gi not in used:
                fn[g["type"]] += 1
                fns.append({"id": r["id"], "kind": r["kind"], "type": g["type"], "text": r["text"][g["start"]:g["end"]],
                            "context": _context(r["text"], g["start"], g["end"])})
    rows = []
    for t in ROW_ORDER:
        P = tp[t] / (tp[t] + fp[t]) if tp[t] + fp[t] else None
        R = tp[t] / (tp[t] + fn[t]) if tp[t] + fn[t] else None
        F = 2 * P * R / (P + R) if P and R else (0.0 if P is not None and R is not None else None)
        gate = None
        if t in GATED:
            min_r, min_p = GATED[t]
            gate = "pass" if (R or 0) >= min_r and (P if P is not None else 1.0) >= min_p else "FAIL"
        rows.append({"type": t, "support": tp[t] + fn[t], "tp": tp[t], "fp": fp[t], "fn": fn[t],
                     "precision": P, "recall": R, "f1": F, "weak": t in WEAK, "gate": gate})
    passed = all(r["gate"] != "FAIL" for r in rows)
    return {"records": len(records), "gold_spans": sum(len(r["spans"]) for r in records), "rows": rows,
            "gate": {"passed": passed, "rule": "CARD/SSN/SECRET: recall >= 0.99 and precision >= 0.95"},
            "false_positives": fps, "false_negatives": fns}


def _context(text: str, s: int, e: int, pad: int = 30) -> str:
    left = text[max(0, s - pad):s].replace("\n", " ")
    right = text[e:e + pad].replace("\n", " ")
    return f"…{left}[{text[s:e]}]{right}…".replace("\n", "⏎")


def _f(x) -> str:
    return "  n/a" if x is None else f"{x:.3f}"


def print_report(res: dict, out=print) -> None:
    out(f"piishield eval · {res['records']} synthetic records · {res['gold_spans']} labelled spans · "
        "match = same type, covers >= 50% of the gold span")
    out("")
    out(f"{'type':<8} {'support':>7} {'TP':>4} {'FP':>4} {'FN':>4} {'precision':>9} {'recall':>7} {'F1':>6}  gate")
    for r in res["rows"]:
        gate = r["gate"] or ("not gated (weak)" if r["weak"] else "not gated")
        out(f"{r['type']:<8} {r['support']:>7} {r['tp']:>4} {r['fp']:>4} {r['fn']:>4} {_f(r['precision']):>9} "
            f"{_f(r['recall']):>7} {_f(r['f1']):>6}  {gate}")
    out("")
    out("False positives that would have broken the task (the model would have seen a placeholder instead):")
    for x in res["false_positives"][:8]:
        out(f"  {x['type']:<8} {x['id']} {x['context']}")
    if not res["false_positives"]:
        out("  none")
    out("")
    out(f"Missed ({len(res['false_negatives'])}), up to 2 per type:")
    shown: dict[str, int] = {}
    for x in res["false_negatives"]:
        if shown.get(x["type"], 0) < 2:
            shown[x["type"]] = shown.get(x["type"], 0) + 1
            out(f"  {x['type']:<8} {x['id']} {x['context']}")
    out("")
    g = res["gate"]
    out(f"Gate ({g['rule']}): " + ("PASS" if g["passed"] else "FAIL"))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true", help="print the full result as JSON")
    ap.add_argument("--no-write", action="store_true", help="don't write eval/corpus.jsonl or receipts/eval.json")
    a = ap.parse_args(argv)
    records = make_corpus.build() if a.no_write else make_corpus.write()
    res = evaluate(records)
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        print_report(res)
    if not a.no_write:
        (ROOT / "receipts").mkdir(exist_ok=True)
        summary = {k: v for k, v in res.items() if k not in ("false_positives", "false_negatives")}
        (ROOT / "receipts" / "eval.json").write_text(json.dumps(summary, indent=2) + "\n")
    return 0 if res["gate"]["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
