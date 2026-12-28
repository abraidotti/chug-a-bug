"""Turn research verdicts into lead status and GitHub issues.

Leads are collected silently; an issue exists only once triage says GO or MAYBE.
Each lead folder can hold two verdict files, and research beats triage:

    summary.md   full research
    triage.md    quick pass, used only when there is no summary.md

This compares every lead with the issues that already exist and works out what is
missing, rather than looking at one push. So it is safe to run again, and a missed
run is caught up by the next one.

It never talks to GitHub: it writes the dropped status into lead.md and returns a
plan ({'open', 'edit', 'close'}) for the workflow to carry out.
"""
import re
from pathlib import Path

import frontmatter
import yaml

from . import leads

_VERDICT = re.compile(r"(NO-GO|MAYBE|GO)\b")
_MARKER = re.compile(r"<!-- lead-path: (\S+) -->")
_FINISHED = ("dropped", "reported", "stale")
_WHY_MAX = 1500


def read_verdict(folder: Path) -> dict | None:
    """{'verdict', 'why', 'source'} from summary.md, else triage.md, else None.

    'verdict' is None when the file is there but its first line isn't a verdict.
    """
    for name in ("summary.md", "triage.md"):
        path = Path(folder) / name
        if not path.exists():
            continue
        try:
            body = frontmatter.loads(path.read_text(encoding="utf-8")).content.strip()
        except (yaml.YAMLError, UnicodeDecodeError):
            body = ""
        first, _, rest = body.partition("\n")
        m = _VERDICT.match(first.strip())
        paragraphs = [p.strip() for p in re.split(r"\n\s*\n", rest) if p.strip()]
        why = next((p for p in paragraphs if not p.startswith("#")), "")
        return {"verdict": m.group(1) if m else None, "why": why, "source": name}
    return None


def _quote(text: str) -> str:
    """Verdict text for an issue body: it can quote target projects, so it must not
    be able to forge a lead-path marker or @mention anyone."""
    text = text.replace("<!--", "&lt;!--").replace("@", "@\u200b")
    return text if len(text) <= _WHY_MAX else text[:_WHY_MAX].rstrip() + " ..."


def build_issue(path: str, lead, v: dict, repo_url: str | None = None) -> dict:
    heading = re.search(r"^# (.+)$", lead.content, re.M)
    title = heading.group(1).strip() if heading else path
    if lead.get("kind") != "change":
        title = f"{lead.get('id') or ''} {lead.get('program') or ''}: {title}".strip()
    base = f"{repo_url}/blob/main/{path}" if repo_url else path
    stage = "full research" if v["source"] == "summary.md" else "quick triage"
    lines = [f"**{v['verdict']}** after {stage}, unverified.", ""]
    if v["why"]:
        lines += [_quote(v["why"]), ""]
    lines += [f"Write-up: {base}/{v['source']}", "", f"Lead: {base}/lead.md", "",
              "Decide by adding a label: `pursue`, `watch` or `drop`.", "",
              f"<!-- lead-path: {path} -->"]
    return {"title": f"[{v['verdict']}] {title}"[:200], "body": "\n".join(lines) + "\n", "path": path}


def _same(a: str, b: str) -> bool:
    return a.replace("\r\n", "\n").strip() == b.replace("\r\n", "\n").strip()


def sync(root: Path, issues: list[dict], repo_url: str | None = None, dry_run: bool = False) -> dict:
    """Drop NO-GO leads in lead.md and return the issue changes still needed.

    `issues` is `gh issue list --label lead --state all --json number,state,title,body`.
    """
    root = Path(root)
    by_path = {}
    for i in issues:
        m = _MARKER.search(i.get("body") or "")
        # Prefer an open issue if a lead somehow has several.
        if m and (m.group(1) not in by_path or i["state"] == "OPEN"):
            by_path[m.group(1)] = i

    plan = {"dropped": [], "open": [], "edit": [], "close": [], "unreadable": []}
    for lead_file in sorted((root / "targets").glob("*/*/lead.md")):
        folder = lead_file.parent
        path = folder.relative_to(root).as_posix()
        v = read_verdict(folder)
        if not v:
            continue
        lead = frontmatter.load(lead_file)
        status = lead.get("status", "new")
        issue = by_path.get(path)
        is_open = bool(issue) and issue["state"] == "OPEN"

        if v["verdict"] == "NO-GO":
            # Labelling a lead pursue/watch overrules a quick triage, not full research.
            if status not in _FINISHED and (status == "new" or v["source"] == "summary.md"):
                if not dry_run:
                    leads.set_status(root, path, "dropped")
                plan["dropped"].append(path)
                status = "dropped"
            if status == "dropped" and is_open:
                plan["close"].append({"number": issue["number"], "path": path})
        elif status in _FINISHED:
            continue
        elif v["verdict"] is None:
            # Never hide a lead because its verdict line was malformed.
            plan["unreadable"].append(f"{path}/{v['source']}")
        else:
            want = build_issue(path, lead, v, repo_url)
            if not issue:
                plan["open"].append(want)
            elif is_open and not (_same(issue["title"], want["title"]) and _same(issue["body"], want["body"])):
                plan["edit"].append({"number": issue["number"], **want})
            # A closed issue on a live lead was closed by hand: leave it.
    plan["open"].sort(key=lambda i: not i["title"].startswith("[GO]"))
    return plan


def render(plan: dict) -> str:
    lines = [f"{len(plan['open'])} to open, {len(plan['edit'])} to update, {len(plan['close'])} to close, "
             f"{len(plan['dropped'])} dropped, {len(plan['unreadable'])} unreadable"]
    lines += [f"open    {i['title']}" for i in plan["open"]]
    lines += [f"update  #{i['number']} {i['title']}" for i in plan["edit"]]
    lines += [f"close   #{i['number']} {i['path']}" for i in plan["close"]]
    lines += [f"dropped {p}" for p in plan["dropped"]]
    lines += [f"UNREADABLE verdict: {p}" for p in plan["unreadable"]]
    return "\n".join(lines)
