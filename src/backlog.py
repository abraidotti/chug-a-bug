"""Scans the research repo's lead.md files and prints a ranked backlog."""
from datetime import datetime, timezone
from pathlib import Path

import frontmatter

from .config import Config


def _days_since(iso_str: str) -> int:
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return -1
    return (datetime.now(timezone.utc) - dt).days


def _freshness_label(days: int, cfg: Config) -> str:
    if days < 0:
        return "?"
    if days <= cfg.fresh_under_days:
        return "🟢 fresh"
    if days <= cfg.stale_over_days:
        return "🟡"
    return "🔴 stale"


def load_leads(cfg: Config, include_stale: bool = False) -> list[dict]:
    targets_dir = cfg.research_repo_path / "targets"
    leads = []
    if not targets_dir.exists():
        return leads

    for lead_file in targets_dir.glob("*/*/lead.md"):
        post = frontmatter.load(lead_file)
        status = post.get("status", "new")
        if status == "stale" and not include_stale:
            continue
        if status in ("reported", "dropped") and not include_stale:
            continue

        days = _days_since(str(post.get("disclosed_at", "")))
        leads.append({
            "path": lead_file,
            "title": post.content.strip().split("\n")[0].lstrip("# ").strip(),
            "program": post.get("program", "?"),
            "score": post.get("score", 0),
            "ai_related": post.get("ai_related", False),
            "days_since_disclosure": days,
            "freshness": _freshness_label(days, cfg),
            "status": status,
        })

    leads.sort(key=lambda l: (-l["score"], l["days_since_disclosure"]))
    return leads


def print_backlog(cfg: Config, include_stale: bool = False) -> None:
    leads = load_leads(cfg, include_stale=include_stale)
    if not leads:
        print("No active leads. Run `pull` to fetch new ones.")
        return

    for lead in leads:
        ai_tag = " [AI/MCP]" if lead["ai_related"] else ""
        print(
            f"{lead['freshness']:<10} score={lead['score']:<4} "
            f"{lead['days_since_disclosure']:>3}d  "
            f"{lead['program']}: {lead['title']}{ai_tag}"
        )
        print(f"           -> {lead['path']}")
