# One command per thing. Everything runs on the deterministic mock model by default (no API key).
UV    ?= $(shell command -v uv 2>/dev/null || echo /opt/homebrew/bin/uv)
CASE  ?= support_ticket
MODEL ?= mock
PORT  ?= 8770
export MODEL

.PHONY: help demo demo-all eval ui serve test clean

help:
	@echo "make demo CASE=support_ticket|pasted_key|mangled_placeholders   one case, split view, receipt"
	@echo "make demo-all                     all three cases (the 90-second script)"
	@echo "make eval                         per-type precision/recall/F1 + gate (CARD/SSN/SECRET)"
	@echo "make ui                           browser view on http://127.0.0.1:8769"
	@echo "make serve [PORT=8770]            local chat-completions-style proxy (127.0.0.1 only)"
	@echo "make test                         unit tests"
	@echo "make clean                        remove receipts, the egress log and the generated corpus"

demo:
	$(UV) run python -m piishield demo $(CASE)

demo-all:
	$(UV) run python -m piishield demo support_ticket
	$(UV) run python -m piishield demo pasted_key
	$(UV) run python -m piishield demo mangled_placeholders

eval:
	$(UV) run python -m eval.run_eval

ui:
	$(UV) run python ui/server.py --port 8769

serve:
	$(UV) run python -m piishield serve --port $(PORT)

test:
	$(UV) run pytest -q

clean:
	rm -f receipts/*.json receipts/*.jsonl eval/corpus.jsonl
	rm -rf .pytest_cache
