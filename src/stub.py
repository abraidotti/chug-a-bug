"""Writes a new lead folder into the research repo from templates/."""
import re
from datetime import datetime, timezone
from pathlib import Path

from .config import Config, ROOT


def _slugify(title: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    return slug[:50]


def already_exists(cfg: Config, program_handle: str, report_id: str) -> bool:
    target_dir = cfg.research_repo_path / "targets" / program_handle
    if not target_dir.exists():
        return False
    return any(p.name.startswith(f"{report_id}-") for p in target_dir.iterdir())


def write_stub(item: dict, cfg: Config) -> Path:
    """Creates targets/<program>/<report_id>-<slug>/{lead,scope,notes}.md."""
    program_handle = item.get("program_handle") or "unknown-program"
    slug = _slugify(item["title"])
    folder_name = f"{item['id']}-{slug}"
    target_dir = cfg.research_repo_path / "targets" / program_handle / folder_name
    (target_dir / "poc").mkdir(parents=True, exist_ok=True)

    now = datetime.now(timezone.utc).isoformat()
    fields = {
        "report_url": item.get("url", ""),
        "program": item.get("program_name", program_handle),
        "weakness": item.get("weakness", "unknown"),
        "severity": item.get("severity", "unknown"),
        "disclosed_at": item.get("disclosed_at", "unknown"),
        "score": item.get("score", 0),
        "ai_related": item.get("ai_related", False),
        "created_at": now,
        "title": item["title"],
        "reason": item.get("reason", ""),
        "summary": item.get("summary", ""),
    }

    for template_name in ("lead.md", "scope.md", "notes.md"):
        template_text = (ROOT / "templates" / template_name).read_text(encoding="utf-8")
        rendered = template_text.format(**fields)
        (target_dir / template_name).write_text(rendered, encoding="utf-8")

    return target_dir
