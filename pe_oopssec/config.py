"""Configuration loading (built-in defaults + optional JSON rule overrides)."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Dict, Any, List

log = logging.getLogger("pe-oopssec.config")

DEFAULT_CONFIG: Dict[str, Any] = {
    "min_string_length": 5,
    "max_file_size_mb": 512,
    "exclude_rule_ids": [],
    "extra_patterns": {},   # rule_id -> list of {"pattern": ..., "severity": ..., "reason": ...}
    "known_usernames": [],  # org-specific usernames to treat as critical if found
}


@dataclass
class Config:
    min_string_length: int = 5
    max_file_size_mb: int = 512
    exclude_rule_ids: List[str] = field(default_factory=list)
    extra_patterns: Dict[str, List[Dict[str, str]]] = field(default_factory=dict)
    known_usernames: List[str] = field(default_factory=list)

    @classmethod
    def load(cls, path: str = None) -> "Config":
        cfg = dict(DEFAULT_CONFIG)
        if path:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    user = json.load(f)
                cfg.update(user)
                log.info("Loaded config from %s", path)
            except (OSError, json.JSONDecodeError) as e:
                log.warning("Could not load config %s: %s; using defaults", path, e)
        return cls(
            min_string_length=int(cfg["min_string_length"]),
            max_file_size_mb=int(cfg["max_file_size_mb"]),
            exclude_rule_ids=list(cfg["exclude_rule_ids"]),
            extra_patterns=dict(cfg.get("extra_patterns") or {}),
            known_usernames=list(cfg.get("known_usernames") or []),
        )
