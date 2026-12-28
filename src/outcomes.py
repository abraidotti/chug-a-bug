"""Which scoring signals actually predict a GO? Reads the research repo.

Each researched lead has a verdict on the first line of summary.md (GO / MAYBE /
NO-GO) and the reasons it ranked (lead.md frontmatter `reasons`, or the older
"Why it ranked" line). This tallies verdicts per signal so weights can be tuned
from evidence once there are enough leads. Until then it just prints counts.

It also groups results by lane (how the lead was found) and by bug pattern,
read from optional YAML frontmatter at the top of summary.md:

    ---
    lane: access-path-audit     # default: lead.md `kind` (change), review-* folder, else advisory
    pattern: authz-alt-route    # or a list of tags
    depth: reproduced           # reproduced | code-read | not-checked
    hours: 3
    ---
    MAYBE (...)

With frontmatter, the verdict is the first line after it.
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


def summary_of(path: Path) -> tuple[dict, str] | None:
    """(frontmatter, body) of summary.md, or None if it can't be read."""
    try:
        post = frontmatter.loads((path / "summary.md").read_text(encoding="utf-8"))
    except OSError:
        return None
    return dict(post.metadata), post.content


def lane_of(path: Path, meta: dict) -> str:
    if meta.get("lane"):
        return str(meta["lane"])
    try:
        kind = frontmatter.load(path / "lead.md").get("kind")
    except OSError:
        kind = None
    if kind:
        return str(kind)
    return "review" if path.name.startswith("review-") else "advisory"


def patterns_of(meta: dict) -> list[str]:
    p = meta.get("pattern")
    if not p:
        return []
    return [str(x) for x in p] if isinstance(p, list) else [str(p)]


def verdict_of(path: Path) -> str | None:
    s = summary_of(path)
    try:
        first = s[1].strip().splitlines()[0].strip().upper()
    except (TypeError, IndexError):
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
    """Verdict counts for researched leads, per scoring signal, lane and pattern.

    {'leads': n, 'verdicts': {v: n}, 'untagged': n,
     'signals' / 'lanes' / 'patterns': {name: {v: n, 'reproduced': n, 'hours': h}}}
    """
    def counter():
        return defaultdict(lambda: defaultdict(int))
    out = {"leads": 0, "verdicts": defaultdict(int), "untagged": 0,
           "signals": counter(), "lanes": counter(), "patterns": counter()}
    for lead in sorted(Path(root, "targets").glob("*/*/lead.md")):
        d = lead.parent
        v = verdict_of(d)
        if not v:
            continue
        meta = summary_of(d)[0]
        out["leads"] += 1
        out["verdicts"][v] += 1
        for name in {signal_name(r) for r in reasons_of(d)}:
            out["signals"][name][v] += 1
        patterns = patterns_of(meta)
        if not patterns:
            out["untagged"] += 1
        for group, name in [("lanes", lane_of(d, meta))] + [("patterns", p) for p in patterns]:
            c = out[group][name]
            c[v] += 1
            if meta.get("depth") == "reproduced":
                c["reproduced"] += 1
            if isinstance(meta.get("hours"), (int, float)):
                c["hours"] += meta["hours"]
    return out


def render(t: dict) -> str:
    if not t["leads"]:
        return "No researched leads yet (no summary.md with a verdict)."
    lines = [f"{t['leads']} researched leads: " + ", ".join(f"{v} {t['verdicts'].get(v, 0)}" for v in VERDICTS), ""]
    if t["leads"] < 15:
        lines.append(f"Only {t['leads']} so far; too few to tune weights from. Keep recording verdicts.\n")
    lines.append(f"{'signal':<48}" + "".join(f"{v:>7}" for v in VERDICTS))
    for name, c in sorted(t["signals"].items(), key=lambda kv: -sum(kv[1].get(v, 0) for v in VERDICTS)):
        lines.append(f"{name[:47]:<48}" + "".join(f"{c.get(v, 0):>7}" for v in VERDICTS))
    for group, title in (("lanes", "lane"), ("patterns", "pattern")):
        if not t[group]:
            continue
        lines.append("")
        lines.append(f"{title:<48}" + "".join(f"{v:>7}" for v in VERDICTS) + f"{'repro':>7}{'hours':>7}")
        for name, c in sorted(t[group].items(), key=lambda kv: -sum(kv[1].get(v, 0) for v in VERDICTS)):
            lines.append(f"{name[:47]:<48}" + "".join(f"{c.get(v, 0):>7}" for v in VERDICTS)
                         + f"{c.get('reproduced', 0):>7}{c.get('hours', 0):>7g}")
    if t["untagged"]:
        lines.append(f"\n{t['untagged']} researched leads have no `pattern` in summary.md frontmatter.")
    return "\n".join(lines)
