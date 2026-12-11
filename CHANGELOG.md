# Changelog

All notable changes to this project are documented here. Versions follow semver.

## 0.1.0 (2026-12-10)

First release.

### Added
- Deterministic detectors for EMAIL, PHONE (NANP, E.164), CARD, SSN, IBAN, IP (v4/v6), SECRET,
  ADDRESS (US street, weak) and NAME (greetings, introductions, fields, sign-offs, optional name
  list; weak). Validators: Luhn + BIN/length rules, IBAN mod-97 + country lengths, never-issued
  SSN ranges, Shannon entropy + character-class mixing for secrets. Overlaps resolved by type
  priority, then span length.
- Vault with typed, numbered, session-stable placeholders and value normalisation. In memory by
  default; plaintext 0600 file mode for demos.
- Per-type policy (`config/policy.yaml`): mask (default), block (SECRET and SSN by default), allow.
  Optional placeholder hint as a system message.
- Tolerant restore (case, dropped brackets, spaces, square brackets, Markdown and HTML escaping)
  and streaming restore across chunk boundaries. Unknown placeholders flagged, never guessed.
- Egress log (`receipts/egress.jsonl`): status, model id, per-type counts, blocked positions,
  SHA-256 of the sanitized prompt, restore summary. Never values.
- `Shield`, `wrap()`, `Shield.stream()`.
- CLI: `python -m piishield scan|mask|restore|serve|demo`.
- Localhost chat-completions-style proxy with JSON and SSE responses and optional sessions.
- Deterministic mock model with a normal and a mangling mode. Optional stdlib-only adapters
  (`MODEL=anthropic|openai|ollama`).
- Three demo cases with split-view output and receipts: `support_ticket`, `pasted_key`,
  `mangled_placeholders`.
- Seeded synthetic corpus (220 records, 672 labelled spans) and `make eval` with per-type
  precision/recall/F1 and a gate on CARD, SSN and SECRET.
- Browser view (`make ui`): highlighted spans, original · sent · restored panes, policy toggles,
  egress table, eval tab.
- 146 unit tests.
