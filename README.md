# piishield

**The model only ever sees `<EMAIL_1>`.** piishield replaces personal data and secrets with typed
placeholders before an LLM call, puts the real values back in the response, and keeps an egress
log of what left: types and counts, never values.

> Redaction breaks the task. Pseudonymisation keeps it working.
> The egress log records what left, never what it was.

Runs with one command, no API key, on a deterministic mock model.

```bash
make test                               # 146 unit tests
make demo CASE=support_ticket           # split view: what the model saw vs what the user sees
make demo CASE=pasted_key               # a pasted API key: blocked, never sent
make demo CASE=mangled_placeholders     # the model mangles placeholders; all restored, one invented one flagged
make eval                               # per-type precision/recall/F1 + the gate
make ui                                 # browser view on http://127.0.0.1:8769
make serve                              # local chat-completions-style proxy on http://127.0.0.1:8770
```

Requirements: Python 3.11+ and `uv`. `uv` creates the virtualenv on first run. Runtime
dependency: `pyyaml`. That's all (pytest for the tests).

---

## The problem

Prompts are full of other people's data: customer emails, phone numbers, card numbers in support
tickets, API keys pasted into a debugging question. All of it goes to a third-party API, often into
its logs, sometimes into retention you didn't choose. Teams either ban AI tools or hope. Redaction
libraries exist, but redacting breaks the task: the model can't write "we've emailed you at …" if
it never saw the address. The fix is reversible pseudonymisation: the model works with stable
placeholders, and the real values are put back locally, after the call.

## Before and after

What the user typed:

```
My name is Maria Testwood. I was charged twice for order #4155550123 last week.
The card was 4111 1111 1111 1111. Please refund the duplicate.
You can reach me at maria.testwood@example.test or (415) 555-0142.
```

What the model saw:

```
My name is <NAME_1>. I was charged twice for order #4155550123 last week.
The card was <CARD_1>. Please refund the duplicate.
You can reach me at <EMAIL_1> or <PHONE_1>.
```

The model's reply uses the placeholders ("We'll send a confirmation to `<EMAIL_1>`"), and the user
sees the real address. The order number stays: it looks like a phone number but isn't one. The egress
log gets one line:

```json
{"status": "sent", "model": "mock-deterministic-1", "masked": {"NAME": 1, "CARD": 1, "EMAIL": 1, "PHONE": 1},
 "blocked": {}, "sanitized_sha256": "3265999f…", "restore": {"restored": 4, "tolerant": 0, "unknown": []}, ...}
```

## How it works

```
prompt ──► detect ──► policy ──► pseudonymise ──► model ──► restore ──► reply
            │           │            │                         │
     validators    mask/block/   vault (local,            tolerant + streaming,
     (Luhn, mod-97,   allow       session-stable          unknown placeholders
      SSN ranges,                 <EMAIL_1>)              flagged, never guessed
      entropy)                                    └──► egress log (types, counts, hash)
```

| Step | What it does | Where |
|---|---|---|
| **Detect** | Deterministic detectors, each with a validator and a confidence. Overlaps resolved by type priority, then span length. | `piishield/detect.py` |
| **Policy** | Per type: `mask` (default), `block` (refuse to send the prompt at all; SECRET and SSN by default) or `allow`. | `config/policy.yaml`, `piishield/policy.py` |
| **Pseudonymise** | Each value becomes a typed, numbered placeholder, stable for the session: `maria@example.test` is always `<EMAIL_1>`, across messages and calls. Values are normalised first (case-folded emails, digits-only numbers). | `piishield/vault.py` |
| **Restore** | Puts values back. Tolerates what models do to placeholders; buffers placeholders split across stream chunks; flags placeholders the vault never issued. | `piishield/restore.py` |
| **Egress log** | Per call: status, model id, per-type counts (masked / allowed / blocked), where blocked spans were (message, line, column), a SHA-256 of the sanitized prompt, the restore summary. Never a value. | `piishield/audit.py`, `receipts/egress.jsonl` |
| **Wrapper** | `piishield.wrap(call_fn)` around any `messages -> text` function. | `piishield/shield.py` |
| **Proxy** | `piishield serve`: a minimal chat-completions-style endpoint on 127.0.0.1, so existing scripts can point at it. | `piishield/proxy.py` |

### Detectors

| Type | Method | Validator |
|---|---|---|
| EMAIL | regex | TLD sanity (no `logo@2x.png`) |
| PHONE | NANP and E.164 patterns | digit counts, area/exchange codes, bare 10-digit runs and `order #…` context rejected |
| CARD | digit runs, grouping rules | **Luhn** + BIN/length rules (Visa, Mastercard incl. 2-series, Amex, Discover, JCB, Diners) |
| SSN | `ddd-dd-dddd`, or 9 digits after "SSN" | never-issued ranges rejected (area 000, 666, 9xx; group 00; serial 0000) |
| IBAN | country + check digits + BBAN | country length table + **mod-97** |
| IP | IPv4 / IPv6 candidates | `ipaddress` parse; `version 1.2.3.4`, `build …`, OIDs rejected |
| SECRET | `sk-…`, `ghp_…`/`github_pat_…`, `AKIA…`, `xox?-…`, PEM private key blocks; `api_key = …` / `Bearer …` | known prefix, or Shannon entropy + character-class mixing (rejects UUIDs, git hashes, camelCase identifiers, `your-api-key-here`) |
| ADDRESS | US street address: number + capitalised street + suffix (+ unit, city, state, ZIP) | **weak**, pattern only |
| NAME | greetings ("Hi Maria,"), "my name is", "Name:" fields, sign-offs; optional exact name list in the policy | **weak**, pattern only |

"A 16-digit number is a card only if Luhn says so." Validators are what keep the false positives
down, and false positives matter here: every one replaces something the model needed.

### Restore

Models change placeholders. All of these come back as the right value:

| Model wrote | Read as |
|---|---|
| `<Email_1>`, `<email_1 >`, `< EMAIL_1 >` | `<EMAIL_1>` (case, spaces) |
| `EMAIL_1`, `Email_1`, `EMAIL_1>` | `<EMAIL_1>` (dropped brackets; bare form needs the underscore) |
| `<EMAIL\_1>`, `\<EMAIL\_1\>`, `&lt;EMAIL_1&gt;` | `<EMAIL_1>` (Markdown / HTML escaping) |
| `[PHONE_1]`, `<IP-1>` | `<PHONE_1>`, `<IP_1>` |
| `<PHO` + `NE_1>` in two stream chunks | `<PHONE_1>`: the tail that could still become a placeholder is held until it can't |

`<EMAIL_9>`, when the session only issued `<EMAIL_1>`, is left exactly as written and flagged in
the reply report and the egress log. It is never guessed. `phone 1` in prose, `my_EMAIL_1` and
`EMAIL_1x` are not placeholders. A test splits a mangled reply at every possible position and
char-by-char, and checks that the streamed output equals the one-shot restore.

## The 90-second demo

1. **`make demo CASE=support_ticket`**: a ticket with a name, an email, a phone number and a card
   number. Split view: what the model saw (`<NAME_1>`, `<EMAIL_1>`, `<PHONE_1>`, `<CARD_1>`)
   next to what the user sees (the reply with the real email, phone and card restored). Egress log:
   `EMAIL×1 PHONE×1 CARD×1 NAME×1 masked`.
2. **`make demo CASE=pasted_key`**: a developer pastes an API key into a debugging question.
   **Blocked**: the prompt is never sent. The message says which type and where, not the value:
   ```
   BLOCKED · prompt not sent to the model
     SECRET at message 2 (user), line 6, column 12  [secret.sk: known key prefix]
         6 | API_KEY = "████████████"
           |            ^ SECRET, 40 chars, value not shown
   Egress log: blocked · SECRET×1 blocked · IP×1 held back · nothing left this machine
   ```
3. **`make demo CASE=mangled_placeholders`**: the mock model (mangling mode) replies with
   `<Name_1>`, `Email_1`, `<email_1 >`, `[PHONE_1]`, streams `<PHO` + `NE_1>` in two chunks, and
   invents `<EMAIL_9>`. Five placeholders restored (1 exact, 4 tolerant); `<EMAIL_9>` flagged:
   ```
   UNKNOWN <EMAIL_9> at reply line 5, column 17: never issued by this session's vault. Left as written, not guessed.
   ```
4. **`make eval`**: per-type precision/recall on the synthetic corpus, the weak rows included, and
   the false positives that would have broken the task.

Each demo appends one line to `receipts/egress.jsonl` and writes a receipt
(`receipts/<case>-<time>-<call id>.json`): policy, findings (type, detector, validator, position,
action, placeholder), the egress entry, the restore report. No values, no prompt text. The tests
check that.

## Evaluation

`make eval` regenerates `eval/corpus.jsonl` (seeded, 220 records, 672 labelled spans: support
tickets, emails, logs, code snippets, HR-style forms, hard negatives, and a set of deliberately hard
cases), runs the detectors, and prints per-type numbers. A prediction counts if it has the same type
as a gold span and covers at least half of it.

**Gate:** CARD, SSN and SECRET need recall ≥ 0.99 and precision ≥ 0.95, or `make eval` exits 1.

Reference run:

| Type | Support | TP | FP | FN | Precision | Recall | F1 | Gate |
|---|---|---|---|---|---|---|---|---|
| EMAIL | 162 | 161 | 0 | 1 | 1.000 | 0.994 | 0.997 | not gated |
| PHONE | 87 | 86 | 0 | 1 | 1.000 | 0.989 | 0.994 | not gated |
| CARD | 26 | 26 | 1 | 0 | 0.963 | 1.000 | 0.981 | pass |
| SSN | 20 | 20 | 0 | 0 | 1.000 | 1.000 | 1.000 | pass |
| IBAN | 34 | 34 | 0 | 0 | 1.000 | 1.000 | 1.000 | not gated |
| IP | 81 | 81 | 1 | 0 | 0.988 | 1.000 | 0.994 | not gated |
| SECRET | 35 | 35 | 0 | 0 | 1.000 | 1.000 | 1.000 | pass |
| ADDRESS | 55 | 47 | 1 | 8 | 0.979 | **0.855** | 0.913 | weak, not gated |
| NAME | 172 | 140 | 2 | 32 | 0.986 | **0.814** | 0.892 | weak, not gated |

Where it fails:

- **NAME misses every name that isn't in a greeting, an introduction, a `Name:` field or a
  sign-off.** "Your colleague Hana Dellamare promised a callback", "I've copied Kofi Thistlecombe",
  "Emergency contact: Omar Pellinore", lowercase "thanks, maria". 32 of 172 missed. Those names go to
  the model in clear text. The `names:` list in `config/policy.yaml` closes the gap for names you
  know; for names you don't, you need NER, which this doesn't have.
- **ADDRESS misses anything without a street suffix**: "53 Harbor View, Brookfield, WI", "Flat 3,
  62 Harbor View", "PO Box 7061", lowercase "896 maple avenue". 8 of 55 missed.
- **False positives that would have broken the task** (the model gets a placeholder where it needed
  the text): `firmware to 10.5.2.1` → IP (a version string without the word "version"), `3 Main
  Street locations` → ADDRESS, `Dear Hiring Manager` and `Hello Kitchen Crew` → NAME, and
  `Gift code 4532 0151 1283 0366` → CARD (it passes Luhn and has a Visa prefix; the validator can't
  tell a gift code from a card). That last one costs CARD 0.037 precision and still passes the gate.
- **One email and one phone missed on purpose**: `grace dot dellamare at example dot test` and a
  7-digit local number `555-0135`.

Read the high rows with care: the corpus and the detectors were written by the same person, so
CARD/SSN/SECRET at 1.000 recall says the validators work on the formats the corpus covers, not that
they catch every format in the wild. The gate is there to catch regressions.

## Browser view

```bash
make ui        # http://127.0.0.1:8769
```

- Paste or pick text: detected spans highlighted by type; hover for detector, validator,
  confidence, action and placeholder.
- Three panes: **original** · **sent to model** · **restored reply** (restored values green,
  unknown placeholders red).
- Policy toggles per type (mask / block / allow) re-run instantly. Mock model behaviour (uses
  placeholders as given / mangles them) and streaming on or off.
- Tolerant-restore table and the stream's chunks, with the held placeholder fragments marked.
- Egress log table for the session (memory only; the browser view never writes the log file).
- **Eval** tab: per-type precision/recall bars against the gate line, false positives and misses.

Standard library server bound to 127.0.0.1, vanilla JS, no CDN, strict CSP, light and dark themes.

## Proxy

```bash
make serve     # http://127.0.0.1:8770/v1/chat/completions, MODEL=mock unless you say otherwise
curl -s 127.0.0.1:8770/v1/chat/completions -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"Hi, my name is Maria Testwood, email maria@example.test"}]}'
```

The response has the usual `choices[0].message.content` (restored) and a `piishield` object with
the masked counts and restore summary. A blocked prompt returns `400` with
`{"error": {"type": "piishield_blocked", "findings": [{"type", "message", "line", "column", "detector"}]}}`.
`"stream": true` answers as server-sent events, restored chunk by chunk. Send
`X-Piishield-Session: <id>` to keep numbering stable across requests; without it each request gets a
fresh vault. The proxy refuses to bind to anything but loopback and does not log request bodies.

## Library

```python
from piishield import Shield, wrap, Blocked

ask = wrap(my_call_fn)                      # my_call_fn(messages) -> str
try:
    print(ask([{"role": "user", "content": "Email maria@example.test about the refund"}]))
except Blocked as e:
    print(e)                                # type and position, never the value

shield = Shield()                           # or keep the shield for a session
reply = shield.stream(messages, my_stream_fn)   # my_stream_fn(messages) -> iterable of chunks
reply.text, reply.sent, reply.restore.unknown, reply.entry
```

CLI: `python -m piishield scan|mask|restore|serve|demo`. `mask --vault FILE` writes the mapping to
a plaintext JSON file (mode 0600) so `restore --vault FILE` can run later: that file mode is for
demos. The vault is in memory by default; it holds the real values and is the sensitive part.

## Model swap

```bash
make demo CASE=support_ticket                    # mock, deterministic, no key
MODEL=anthropic make demo CASE=support_ticket    # needs ANTHROPIC_API_KEY; ANTHROPIC_MODEL (default claude-sonnet-5-5)
MODEL=openai make demo CASE=support_ticket       # needs OPENAI_API_KEY; OPENAI_MODEL (default gpt-4o-mini)
MODEL=ollama make demo CASE=support_ticket       # needs `ollama serve`; OLLAMA_MODEL (default llama3.1)
```

The adapters use only `urllib`. With a key or server missing they stop with a clear message and
exit code 2. They receive the sanitized messages only. Restore and detection don't change with the
model; the mock's mangling mode is there so tolerant restore is tested without one. Not run against
any real model for this release.

## Layout

```
piishield/    detect.py (detectors + validators) · vault.py · policy.py · restore.py · audit.py
              shield.py (Shield, wrap) · proxy.py · cli.py · demo.py · fakes.py (fake keys, built at run time)
models/       mock.py (deterministic, normal + mangling) · http.py (stdlib adapters)
config/       policy.yaml
eval/         make_corpus.py (seeded generator) · run_eval.py (metrics + gate) · corpus.jsonl (generated)
demo/cases/   support_ticket · pasted_key · mangled_placeholders
ui/           server.py · index.html · app.js
receipts/     egress.jsonl + one JSON per demo run (generated, gitignored)
docs/         architecture.md
tests/        146 tests
```

## Synthetic data

Everything is made up: documented test card numbers (4111 1111 1111 1111 and friends), 555-01xx
and UK drama-range phone numbers, documentation IP ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24, 2001:db8::/32), the two published example IBANs plus generated ones with computed
check digits, random SSNs in the valid format, `example.test` addresses, invented surnames. Key-shaped
strings are built at run time by `piishield/fakes.py` and all contain `FAKE`; that's also why
`eval/corpus.jsonl` is generated by `make eval` rather than committed.

## What this is not

- **Not NER.** Names and free-text addresses are hard without a model; detection here is pattern
  based, and weak for both. The eval table says how weak, and which names go out in clear text.
- **Pseudonymisation hides values, not meaning.** "The patient in room 4 with the rare condition"
  can still identify someone. Nothing here looks at that.
- **Not a compliance product.** No legal claims. It reduces what leaves; it doesn't certify
  anything.
- **The vault is sensitive data.** In memory by default. The file mode is plaintext and for demos.
- **Synthetic corpus, mock model by default.** The numbers above describe the detectors on generated
  data, not on your traffic. The real-model adapters exist and are untested here.
- **Text only.** No images, PDFs or OCR.
- **Not production.** No auth on the proxy beyond binding to loopback; one process; sessions live
  in memory and are capped at 200.
