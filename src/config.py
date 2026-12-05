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
    anthropic_api_key: str | None
    research_repo_path: Path | None
    weakness_allowlist: list = field(default_factory=list)
    weakness_denylist: list = field(default_factory=list)
    severity_floor: str = "medium"
    ai_target_keywords: list = field(default_factory=list)
    ai_boost: int = 50
    fresh_under_days: int = 3
    stale_over_days: int = 14
    # GitHub Advisory Database source (see src/advisories.py)
    adv_ecosystems: list = field(default_factory=lambda: ["go", "pip", "npm"])
    adv_lookback_days: int = 7
    adv_severities: list = field(default_factory=list)
    adv_cwe_allowlist: list = field(default_factory=list)
    adv_scoring: dict = field(default_factory=dict)
    digest: dict = field(default_factory=lambda: {"top_n": 10, "issue_leads": 5, "stale_watch_days": 14})
    github_token: str | None = None

    def severity_passes(self, severity: str) -> bool:
        if severity is None:
            severity = "none"
        severity = severity.lower()
        if severity not in SEVERITY_ORDER:
            return False
        return SEVERITY_ORDER.index(severity) >= SEVERITY_ORDER.index(self.severity_floor)


def load_config(require_key: bool = True, require_research_repo: bool = True) -> Config:
    """Load config. The Anthropic key and research repo path are only
    required by commands that use them (the advisory fetcher needs neither)."""
    load_dotenv(ROOT / ".env")

    api_key = os.environ.get("ANTHROPIC_API_KEY") or None
    if require_key and not api_key:
        raise RuntimeError(
            "ANTHROPIC_API_KEY not set. Copy .env.example to .env and fill it in."
        )

    research_repo_path = os.environ.get("RESEARCH_REPO_PATH") or None
    if require_research_repo and not research_repo_path:
        raise RuntimeError(
            "RESEARCH_REPO_PATH not set. Point it at your research repo checkout in .env."
        )

    with open(ROOT / "config" / "filters.yaml", encoding="utf-8") as f:
        filters = yaml.safe_load(f)

    adv = filters.get("advisories", {}) or {}
    floor = adv.get("severity_floor", "low")
    adv_severities = (
        SEVERITY_ORDER[SEVERITY_ORDER.index(floor):] if floor in SEVERITY_ORDER else []
    )
    adv_severities = [s for s in adv_severities if s != "none"]

    return Config(
        anthropic_api_key=api_key,
        research_repo_path=Path(research_repo_path).expanduser() if research_repo_path else None,
        adv_ecosystems=adv.get("ecosystems", ["go", "pip", "npm"]),
        adv_lookback_days=adv.get("lookback_days", 7),
        adv_severities=adv_severities,
        adv_cwe_allowlist=adv.get("cwe_allowlist", []),
        adv_scoring=adv.get("scoring", {}) or {},
        digest={"top_n": 10, "issue_leads": 5, "stale_watch_days": 14,
                **(filters.get("digest", {}) or {})},
        github_token=os.environ.get("GITHUB_TOKEN") or None,
        weakness_allowlist=filters.get("weakness_allowlist", []),
        weakness_denylist=filters.get("weakness_denylist", []),
        severity_floor=filters.get("severity_floor", "medium"),
        ai_target_keywords=filters.get("ai_target_keywords", []),
        ai_boost=filters.get("scoring", {}).get("ai_boost", 50),
        fresh_under_days=filters.get("freshness", {}).get("fresh_under_days", 3),
        stale_over_days=filters.get("freshness", {}).get("stale_over_days", 14),
    )
