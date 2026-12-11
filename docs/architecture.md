# Architecture

One call = one list of messages. Everything left of the model runs locally and deterministically;
the model only sees placeholders (or nothing, if the policy blocks). The vault never leaves the
process. The egress log and receipts get types, counts, positions and hashes.

```mermaid
flowchart LR
    U[User / script<br/>messages] --> D

    subgraph Local["Local (this process)"]
        D[Detect<br/>detect.py<br/>regex candidates]
        V{{Validators<br/>Luhn · BIN length · mod-97 ·<br/>SSN ranges · entropy · ip parse}}
        R[Resolve overlaps<br/>type priority, then length]
        P{Policy<br/>config/policy.yaml}
        VA[(Vault<br/>placeholder ↔ value<br/>in memory, session-stable)]
        PS[Pseudonymise<br/>&lt;EMAIL_1&gt;]
        RS[Restore<br/>restore.py<br/>tolerant + streaming]
        F[[Unknown placeholder<br/>flagged, never guessed]]
        A[(Egress log<br/>receipts/egress.jsonl<br/>types · counts · sha256)]

        D --> V --> R --> P
        P -->|mask| PS
        P -->|allow| PS
        P -->|block| B[Blocked<br/>type + line/column,<br/>no value]
        PS <--> VA
        RS <--> VA
        RS --> F
    end

    PS -->|sanitized messages only| M[Model<br/>mock by default ·<br/>anthropic / openai / ollama]
    M -->|reply or chunks| RS
    RS --> OUT[Reply with real values]
    B --> A
    PS -.->|counts, hash| A
    RS -.->|restore summary| A
```

## Entry points

| Entry | What it wraps | Where |
|---|---|---|
| `Shield.call(messages, fn)` / `wrap(fn)` | any `messages -> text` function | `piishield/shield.py` |
| `Shield.stream(messages, fn)` | any `messages -> iterable of chunks` function | `piishield/shield.py` |
| `piishield serve` | `POST /v1/chat/completions` on 127.0.0.1 (JSON or SSE) | `piishield/proxy.py` |
| `make demo CASE=...` | one demo case, split view, receipt | `piishield/demo.py` |
| `make ui` | the same pipeline behind a browser view (mock model, memory-only log) | `ui/server.py` |

## Streaming restore

`StreamRestorer.feed(chunk)` appends the chunk to a buffer, finds the longest suffix that could
still grow into a placeholder (an opener like `<`, `&lt`, `[` or `\`, a prefix of a type name at a
word boundary, a type name plus separator and digits without a closer yet), emits the restored text
before it, and holds the suffix. `flush()` releases whatever is left. Output concatenated over all
chunks equals `restore_text()` on the whole reply; the tests check every split point.

## Egress entry

| Field | Meaning |
|---|---|
| `status` | `sent` or `blocked` |
| `masked` / `allowed` / `blocked` | per-type occurrence counts (`distinct`: distinct placeholders) |
| `not_sent` | on a blocked call, the other types that were held back with it |
| `blocked_at` | type, message index, line, column, detector of each blocking span |
| `sanitized_sha256` | hash of exactly what was sent (role + content per message) |
| `restore` | placeholders restored, how many needed tolerant matching, unknown placeholder names |

Keys outside a fixed allowlist are refused when an entry is built.
