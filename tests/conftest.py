import pytest


@pytest.fixture(autouse=True)
def no_model_env(monkeypatch):
    """Tests always run on the mock model, whatever the shell says."""
    for k in ("MODEL", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "OPENAI_API_KEY"):
        monkeypatch.delenv(k, raising=False)
