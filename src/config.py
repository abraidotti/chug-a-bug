"""Loads .env and config/filters.yaml into one Config object."""
import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent

SEVERITY_ORDER = ["none", "low", "medium", "high", "critical"]


@dataclass
class Config:
    anthropic_api_key: str
    research_repo_path: Path
    weakness_allowlist: list = field(default_factory=list)
    weakness_denylist: list = field(default_factory=list)
    severity_floor: str = "medium"
    ai_target_keywords: list = field(default_factory=list)
    ai_boost: int = 50
    fresh_under_days: int = 3
    stale_over_days: int = 14

    def severity_passes(self, severity: str) -> bool:
        if severity is None:
            severity = "none"
        severity = severity.lower()
        if severity not in SEVERITY_ORDER:
            return False
        return SEVERITY_ORDER.index(severity) >= SEVERITY_ORDER.index(self.severity_floor)


def load_config() -> Config:
    load_dotenv(ROOT / ".env")

    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        raise RuntimeError(
            "ANTHROPIC_API_KEY not set. Copy .env.example to .env and fill it in."
        )

    research_repo_path = os.environ.get("RESEARCH_REPO_PATH")
    if not research_repo_path:
        raise RuntimeError(
            "RESEARCH_REPO_PATH not set. Point it at your h1-research checkout in .env."
        )

    with open(ROOT / "config" / "filters.yaml") as f:
        filters = yaml.safe_load(f)

    return Config(
        anthropic_api_key=api_key,
        research_repo_path=Path(research_repo_path).expanduser(),
        weakness_allowlist=filters.get("weakness_allowlist", []),
        weakness_denylist=filters.get("weakness_denylist", []),
        severity_floor=filters.get("severity_floor", "medium"),
        ai_target_keywords=filters.get("ai_target_keywords", []),
        ai_boost=filters.get("scoring", {}).get("ai_boost", 50),
        fresh_under_days=filters.get("freshness", {}).get("fresh_under_days", 3),
        stale_over_days=filters.get("freshness", {}).get("stale_over_days", 14),
    )
