"""Which scoring signals actually predict a GO? Reads the research repo.

Each researched lead has a verdict on the first line of summary.md (GO / MAYBE /
NO-GO) and the reasons it ranked (lead.md frontmatter `reasons`, or the older
"Why it ranked" line). This tallies verdicts per signal so weights can be tuned
from evidence once there are enough leads. Until then it just prints counts.
"""
import re
from collections import defaultdict
from pathlib import Path

import frontmatter

VERDICTS = ("GO", "MAYBE", "NO-GO")


def signal_name(reason: str) -> str:
    """'small repo (120 stars) +15' -> 'small repo'; 'CWE-89 +70' -> 'CWE-89'."""
    r = re.sub(r"\s[+-]\d+$", "", reason.strip())
    r = re.sub(r"\s*\(.*?\)", "", r)
    r = re.sub(r"'[^']*'", "", r)
    r = re.sub(r"\d+", "N", r)
    return re.sub(r"\s+", " ", r).strip(" :")


def verdict_of(path: Path) -> str | None:
    try:
        first = (path / "summary.md").read_text(encoding="utf-8").strip().splitlines()[0].strip().upper()
    except (OSError, IndexError):
        return None
    for v in ("NO-GO", "MAYBE", "GO"):       # NO-GO first: it contains "GO"
        if first.startswith(v):
            return v
    return None


def reasons_of(path: Path) -> list[str]:
    try:
        post = frontmatter.load(path / "lead.md")
    except OSError:
        return []
    if post.get("reasons"):
        return list(post["reasons"])
    m = re.search(r"\*\*Why it ranked:\*\* (.+)", post.content)
    return m.group(1).split("; ") if m else []


def tally(root: Path) -> dict:
    """{'leads': n, 'verdicts': {v: n}, 'signals': {name: {v: n}}} for researched leads."""
    out = {"leads": 0, "verdicts": defaultdict(int), "signals": defaultdict(lambda: defaultdict(int))}
    for lead in sorted(Path(root, "targets").glob("*/*/lead.md")):
        d = lead.parent
        v = verdict_of(d)
        if not v:
            continue
        out["leads"] += 1
        out["verdicts"][v] += 1
        for name in {signal_name(r) for r in reasons_of(d)}:
            out["signals"][name][v] += 1
    return out


def render(t: dict) -> str:
    if not t["leads"]:
        return "No researched leads yet (no summary.md with a verdict)."
    lines = [f"{t['leads']} researched leads: " + ", ".join(f"{v} {t['verdicts'].get(v, 0)}" for v in VERDICTS), ""]
    if t["leads"] < 15:
        lines.append(f"Only {t['leads']} so far; too few to tune weights from. Keep recording verdicts.\n")
    lines.append(f"{'signal':<48}" + "".join(f"{v:>7}" for v in VERDICTS))
    for name, c in sorted(t["signals"].items(), key=lambda kv: -sum(kv[1].values())):
        lines.append(f"{name[:47]:<48}" + "".join(f"{c.get(v, 0):>7}" for v in VERDICTS))
    return "\n".join(lines)
