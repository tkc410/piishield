"""HTTP adapters using only the standard library (urllib). No SDKs.

Optional: nothing in tests or the default demo needs them. Each one fails fast with a clear message
when its key or server is missing. They receive the sanitized messages, never raw values.

  MODEL=anthropic   ANTHROPIC_API_KEY (or ANTHROPIC_AUTH_TOKEN); ANTHROPIC_MODEL, default claude-sonnet-5-5
  MODEL=openai      OPENAI_API_KEY; OPENAI_MODEL, default gpt-4o-mini; OPENAI_URL to point elsewhere
  MODEL=ollama      a local `ollama serve`; OLLAMA_MODEL, default llama3.1; OLLAMA_URL
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Iterator

from models import ModelError, ModelUnavailable


def _post(url: str, headers: dict, body: dict, timeout: float = 60.0) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"content-type": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        detail = e.read().decode(errors="replace")[:300]
        raise ModelError(f"HTTP {e.code} from {url}: {detail}") from None
    except urllib.error.URLError as e:
        raise ModelUnavailable(f"cannot reach {url}: {e.reason}") from None


def _split_system(messages: list[dict]) -> tuple[str, list[dict]]:
    system = "\n\n".join(m["content"] for m in messages if m.get("role") == "system" and isinstance(m.get("content"), str))
    rest = [{"role": m["role"], "content": m["content"]} for m in messages if m.get("role") in ("user", "assistant")]
    return system, rest


class _Base:
    model_id = "unknown"

    def complete(self, messages: list[dict]) -> str:  # pragma: no cover - interface
        raise NotImplementedError

    def stream(self, messages: list[dict]) -> Iterator[str]:
        yield self.complete(messages)          # one chunk; restore handles it the same way


class AnthropicModel(_Base):
    """Messages API over raw HTTP."""

    def __init__(self):
        self.key = os.environ.get("ANTHROPIC_API_KEY")
        self.token = os.environ.get("ANTHROPIC_AUTH_TOKEN")
        if not (self.key or self.token):
            raise ModelUnavailable("MODEL=anthropic needs ANTHROPIC_API_KEY (or ANTHROPIC_AUTH_TOKEN) in the "
                                   "environment. The default MODEL=mock needs no key.")
        self.model_id = os.environ.get("ANTHROPIC_MODEL", "claude-sonnet-5-5")
        self.url = os.environ.get("ANTHROPIC_URL", "https://api.anthropic.com/v1/messages")

    def complete(self, messages):
        headers = {"anthropic-version": "2023-06-01"}
        if self.key:
            headers["x-api-key"] = self.key
        else:
            headers["authorization"] = f"Bearer {self.token}"
        system, rest = _split_system(messages)
        body = {"model": self.model_id, "max_tokens": 1024, "messages": rest}
        if system:
            body["system"] = system
        data = _post(self.url, headers, body)
        if data.get("stop_reason") == "refusal":
            raise ModelError("model declined the request")
        return "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")


class OpenAIModel(_Base):
    """Chat Completions over raw HTTP."""

    def __init__(self):
        self.key = os.environ.get("OPENAI_API_KEY")
        if not self.key:
            raise ModelUnavailable("MODEL=openai needs OPENAI_API_KEY in the environment. "
                                   "The default MODEL=mock needs no key.")
        self.model_id = os.environ.get("OPENAI_MODEL", "gpt-4o-mini")
        self.url = os.environ.get("OPENAI_URL", "https://api.openai.com/v1/chat/completions")

    def complete(self, messages):
        body = {"model": self.model_id, "messages": [{"role": m["role"], "content": m["content"]} for m in messages]}
        data = _post(self.url, {"authorization": f"Bearer {self.key}"}, body)
        return data["choices"][0]["message"]["content"] or ""


class OllamaModel(_Base):
    def __init__(self):
        self.model_id = os.environ.get("OLLAMA_MODEL", "llama3.1")
        self.url = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434/api/chat")
        base = self.url.split("/api/")[0]
        try:
            urllib.request.urlopen(base + "/api/tags", timeout=2).read()
        except Exception:
            raise ModelUnavailable(f"MODEL=ollama needs an Ollama server at {base} (run `ollama serve` and "
                                   f"`ollama pull {self.model_id}`). The default MODEL=mock needs no server.") from None

    def complete(self, messages):
        body = {"model": self.model_id, "stream": False,
                "messages": [{"role": m["role"], "content": m["content"]} for m in messages]}
        return _post(self.url, {}, body, 120.0)["message"]["content"]
