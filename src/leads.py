"""Writes advisory leads into the research repo, and builds the weekly digest.

Research repo layout (see that repo's README):
  targets/<ecosystem>__<package>/<id>/{lead.md, notes.md, poc/}
  snapshots/YYYY-MM-DD.json     every advisory matched that week, for trends
"""
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import frontmatter

from . import enrich

STATUSES = ("new", "watch", "pursue", "dropped", "reported", "stale")
_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def slug_package(item: dict) -> str:
    pkg = item["packages"][0] if item.get("packages") else {}
    eco = pkg.get("ecosystem") or "unknown"
    name = (pkg.get("name") or "unknown").replace("/", "_")
    return _SAFE.sub("-", f"{eco}__{name}")


def lead_dir(root: Path, item: dict) -> Path:
    return Path(root) / "targets" / slug_package(item) / _SAFE.sub("-", item["id"])


def rel_lead_path(root: Path, item: dict) -> str:
    """Lead folder relative to the research repo, always with forward slashes
    (it ends up in issue bodies and URLs, whatever OS wrote it)."""
    return lead_dir(root, item).relative_to(Path(root)).as_posix()


def already_exists(root: Path, item: dict) -> bool:
    return (lead_dir(root, item) / "lead.md").exists()


def write_lead(root: Path, item: dict) -> str:
    """Create the lead folder. Returns its path relative to the research repo."""
    d = lead_dir(root, item)
    (d / "poc").mkdir(parents=True, exist_ok=True)
    (d / "poc" / ".gitkeep").touch()

    pkg = item["packages"][0] if item.get("packages") else {}
    now = _now()
    meta = {
        "status": "new",
        "id": item["id"],
        "cve_id": item.get("cve_id"),
        "ghsa_id": item.get("ghsa_id"),
        "program": pkg.get("name"),
        "ecosystem": pkg.get("ecosystem"),
        "severity": item.get("severity"),
        "cwes": item.get("cwes", []),
        "score": item["score"],
        "reasons": item.get("reasons", []),
        "ai_related": bool(item.get("ai_related")),
        "disclosed_at": item.get("disclosed_at"),
        "advisory_url": item.get("url"),
        "repo": enrich.owner_repo(item),
        "fix_commits": item.get("fix_commits", []),
        "credits": [c["login"] for c in item.get("credits", [])],
        "created_at": now,
        "status_changed_at": now,
    }
    commits = "\n".join(f"- {u}" for u in item.get("fix_commits", [])) or "- (none listed)"
    lo = item.get("leftover")
    if lo and lo["hits"]:
        leftover_md = (f"## Leftover check (candidates, unverified)\n\n"
                       f"{lo['hits']} line(s) at the project's default branch have the same shape as code "
                       f"the fix removed. First hits: " + ", ".join(f"`{w}`" for w in lo["where"]) + "\n\n")
    elif lo:
        leftover_md = "## Leftover check\n\nNo line at HEAD matches the shape of what the fix removed.\n\n"
    else:
        leftover_md = ""
    body = (
        f"# {item['title']}\n\n"
        f"**Why it ranked:** {'; '.join(item.get('reasons', []))}\n\n"
        f"## Advisory summary\n\n{(item.get('summary') or '')[:1500]}\n\n"
        f"## Fix commits (the pattern to look for)\n\n{commits}\n\n"
        f"{leftover_md}"
        f"## Next steps\n\n"
        f"- [ ] Decide: label the issue `pursue`, `watch` or `drop`\n"
        f"- [ ] Research it with Claude (see this repo's CLAUDE.md)\n"
    )
    (d / "lead.md").write_text(frontmatter.dumps(frontmatter.Post(body, **meta)) + "\n",
                                encoding="utf-8")
    notes = d / "notes.md"
    if not notes.exists():
        notes.write_text(f"# Notes: {item['id']}\n\n", encoding="utf-8")
    return rel_lead_path(root, item)


def set_status(root: Path, lead_path: str, status: str) -> str:
    """Set `status` on a lead. lead_path must stay inside targets/."""
    if status not in STATUSES:
        raise ValueError(f"status must be one of {STATUSES}")
    root = Path(root).resolve()
    folder = (root / lead_path).resolve()
    targets = root / "targets"
    if folder == targets or not folder.is_relative_to(targets):
        raise ValueError("lead path must be inside targets/")
    lead_file = folder / "lead.md"
    if not lead_file.exists():
        raise FileNotFoundError(f"no lead.md at {lead_path}")
    post = frontmatter.load(lead_file)
    old = post.get("status", "new")
    post["status"] = status
    post["status_changed_at"] = _now()
    lead_file.write_text(frontmatter.dumps(post) + "\n", encoding="utf-8")
    return old


def _compact(item: dict) -> dict:
    pkg = item["packages"][0] if item.get("packages") else {}
    return {
        "id": item["id"], "title": item["title"], "severity": item["severity"],
        "cwes": item["cwes"], "ecosystem": pkg.get("ecosystem"), "package": pkg.get("name"),
        "score": item["score"], "ai_related": bool(item.get("ai_related")),
        "published_at": item.get("disclosed_at"), "fix_commits": item.get("fix_commits", []),
        "credits": [c["login"] for c in item.get("credits", [])],
    }


def write_snapshot(root: Path, all_items: list[dict], date: str) -> Path:
    snap_dir = Path(root) / "snapshots"
    snap_dir.mkdir(exist_ok=True)
    path = snap_dir / f"{date}.json"
    path.write_text(json.dumps({"date": date, "count": len(all_items),
                                "items": [_compact(i) for i in all_items]}, indent=1) + "\n",
                    encoding="utf-8")
    return path


def previous_snapshot(root: Path, date: str) -> dict | None:
    snap_dir = Path(root) / "snapshots"
    older = sorted(p for p in snap_dir.glob("*.json") if p.stem < date) if snap_dir.exists() else []
    return json.loads(older[-1].read_text(encoding="utf-8")) if older else None


def stale_watch_leads(root: Path, stale_days: int) -> list[dict]:
    """Leads marked `watch` whose status hasn't changed in `stale_days`."""
    out = []
    for f in (Path(root) / "targets").glob("*/*/lead.md"):
        post = frontmatter.load(f)
        if post.get("status") != "watch":
            continue
        try:
            changed = datetime.fromisoformat(str(post.get("status_changed_at")).replace("Z", "+00:00"))
        except ValueError:
            continue
        age = (datetime.now(timezone.utc) - changed).days
        if age >= stale_days:
            out.append({"id": post.get("id"), "program": post.get("program"), "days": age,
                        "path": f.parent.relative_to(Path(root)).as_posix()})
    return sorted(out, key=lambda x: -x["days"])


def build_digest(date: str, result: dict, new_leads: list[dict], prev: dict | None,
                 stale: list[dict], issue_count: int) -> str:
    total = result["total"]
    trend = ""
    if prev:
        delta = total - prev["count"]
        trend = f" (last week: {prev['count']}, {delta:+d})"
    cwes = Counter(c for i in result["all"] for c in i["cwes"]).most_common(5)
    lines = [
        f"# Weekly digest: {date}", "",
        f"{total} advisories matched the filters in the last {result['days']} days{trend}. "
        f"{len(result['kept'])} remain after grouping by package; "
        f"{len(new_leads)} are new leads below.", "",
        "Most common weakness classes: " + ", ".join(f"{c} ({n})" for c, n in cwes) + ".", "",
    ]
    if not result["enriched"]:
        lines += ["> Scores are partial: fix-size, repo-size and AI-config lookups did not run.", ""]

    lines += ["## New leads", ""]
    if new_leads:
        # A list rather than a table: tables are unreadable on a phone.
        for n, i in enumerate(new_leads, 1):
            pkg = i["packages"][0]["name"] if i.get("packages") else "?"
            ai = " 🤖" if i.get("ai_related") else ""
            lines += [f"{n}. **{i['score']}** `{pkg}`{ai}: {i['title']}",
                      f"   {i['id']} · {i['severity']} · {', '.join(i['cwes'])}",
                      f"   {'; '.join(i['reasons'])}", ""]
    else:
        lines.append("No new leads this week.")
    lines += [""]

    if stale:
        lines += ["## Watching: time to decide", ""]
        lines += [f"- `{s['path']}`: on watch for {s['days']} days" for s in stale]
        lines += [""]

    lines += [
        "## What to do", "",
        f"The top {issue_count} leads each have their own issue. Label it `pursue`, `watch` or `drop`; "
        "the status is written back to the lead file automatically. To research one, open a chat in the "
        "Claude app, attach this repo and chug-a-bug, and say which lead.",
    ]
    return "\n".join(lines) + "\n"


def build_issue(item: dict, rel_path: str, repo_url: str | None = None) -> dict:
    rel_path = Path(rel_path).as_posix()
    pkg = item["packages"][0] if item.get("packages") else {}
    link = f"{repo_url}/tree/main/{rel_path}" if repo_url else rel_path
    commits = "\n".join(f"- {u}" for u in item.get("fix_commits", [])) or "- (none listed)"
    body = (
        f"**Score {item['score']}**: {'; '.join(item['reasons'])}\n\n"
        f"{pkg.get('ecosystem', '?')}/{pkg.get('name', '?')} | {item['severity']} | "
        f"{', '.join(item['cwes'])}\n\n"
        f"Advisory: {item.get('url')}\n\nFix commits:\n{commits}\n\n"
        f"Lead folder: {link}\n\n"
        f"Decide by adding a label: `pursue`, `watch` or `drop`.\n\n"
        f"<!-- lead-path: {rel_path} -->\n"
    )
    return {"title": f"[{item['score']}] {item['id']} {pkg.get('name', '')}: {item['title']}"[:200],
            "body": body, "labels": ["lead"], "path": rel_path}
