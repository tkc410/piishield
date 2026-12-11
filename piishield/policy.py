"""Per-type policy: mask (default), block, or allow. Loaded from config/policy.yaml."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from piishield.detect import TYPES

ACTIONS = ("mask", "block", "allow")
ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PATH = ROOT / "config" / "policy.yaml"


@dataclass
class Policy:
    actions: dict[str, str] = field(default_factory=dict)
    default: str = "mask"
    names: tuple[str, ...] = ()
    placeholder_hint: bool = True

    def __post_init__(self) -> None:
        if self.default not in ACTIONS:
            raise ValueError(f"default action must be one of {ACTIONS}, got {self.default!r}")
        for t, a in self.actions.items():
            if t not in TYPES:
                raise ValueError(f"unknown type {t!r} in policy (known: {', '.join(TYPES)})")
            if a not in ACTIONS:
                raise ValueError(f"action for {t} must be one of {ACTIONS}, got {a!r}")

    def action(self, type_: str) -> str:
        return self.actions.get(type_, self.default)

    def with_actions(self, overrides: dict[str, str]) -> "Policy":
        return Policy({**self.actions, **overrides}, self.default, self.names, self.placeholder_hint)

    def as_dict(self) -> dict:
        return {"default": self.default, "types": {t: self.action(t) for t in TYPES},
                "names": len(self.names), "placeholder_hint": self.placeholder_hint}

    @classmethod
    def load(cls, path: str | Path | None = None) -> "Policy":
        data = yaml.safe_load(Path(path or DEFAULT_PATH).read_text()) or {}
        return cls(actions=dict(data.get("types") or {}), default=data.get("default", "mask"),
                   names=tuple(data.get("names") or ()), placeholder_hint=bool(data.get("placeholder_hint", True)))
