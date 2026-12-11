"""Model adapters. `messages -> text` (and `messages -> iterator of chunks` for streaming).

MODEL=mock (default, deterministic, no key) | anthropic | openai | ollama (stdlib urllib only).
"""
from __future__ import annotations

import os


class ModelUnavailable(RuntimeError):
    """A real adapter was asked for but its key or server is missing."""


class ModelError(RuntimeError):
    """The provider answered with an error."""


def get_model(name: str | None = None, **kwargs):
    name = (name or os.environ.get("MODEL") or "mock").lower()
    if name == "mock":
        from models.mock import MockModel
        return MockModel(**kwargs)
    if name in ("anthropic", "openai", "ollama"):
        from models import http
        return {"anthropic": http.AnthropicModel, "openai": http.OpenAIModel, "ollama": http.OllamaModel}[name]()
    raise ModelUnavailable(f"unknown MODEL={name!r}; use mock, anthropic, openai or ollama")
