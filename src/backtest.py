"""Does `watch` rank the commits that introduced known bugs? Measure it.

Past advisories make poor leads but good test cases, because we know where the bug
was. For each advisory with a fix commit:

  1. trace: blame the lines the fix changed, just before the fix, to find the commit
     that wrote most of them, then where that commit landed on the main branch;
  2. replay: score every commit that landed in the 7 days around it, and see whether
     the bug-introducing one makes its repo's top 2, which is what `watch` picks.

Tracing clones repos and takes minutes, so it runs once per advisory. The cases are
kept in <research repo>/benchmark/cases.json and each week's commits in a local cache;
scoring from there takes seconds, so a scoring change can be tried right away.

The newest third of each new batch of cases is held out. Tune on the rest, and look at
the held-out cases only for a final check: tuning against them makes them worthless.

Read-only, like `watch`: clones are never checked out, and nothing in them is run.

Limits: the commit that last wrote a line isn't always the one that made it unsafe,
and blame favours big commits. So always compare with the biggest-first baseline.

Read the report's first line: busy weeks, without the denial-of-service cases. In a
quiet week almost any ranking hits, and `watch` isn't meant to look for DoS bugs.
"""
import gzip
import json
import re
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path

import requests

from . import watch
from .advisories import _headers

TOP = 2                # watch's per-repo pick limit
HALF_WEEK = timedelta(days=3, hours=12)
BUSY = 5               # weeks with fewer source commits are nearly free hits
# Weaknesses that only take a service down: resource exhaustion, slow regexes, crashes.
_DOS = {f"CWE-{n}" for n in (248, 400, 401, 404, 405, 407, 409, 476, 606, 674, 770, 771, 772, 789, 834, 835, 1333)}
_COMMIT = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/commit/([0-9a-f]{7,40})$")
_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+")
_COMMENT = ("#", "//", "*", "/*", "import ", "from ")
_MAX_FILES, _MAX_HUNKS = 20, 25


def new_cases(snapshots: Path, known: set[str], per_repo: int = 2) -> list[dict]:
    """Advisories in the snapshots with a GitHub fix commit that aren't in `known` yet."""
    found = {}
    for f in sorted(Path(snapshots).glob("*.json")):
        for i in json.loads(f.read_text(encoding="utf-8")).get("items", []):
            found[i["id"]] = i
    out, repos, fixes = [], Counter(), set()
    for i in sorted(found.values(), key=lambda i: (i.get("published_at") or "", i["id"])):
        m = next((m for m in map(_COMMIT.match, i.get("fix_commits") or []) if m), None)
        if not m:
            continue
        repo, fix = m.group(1), m.group(2)
        if repos[repo.lower()] >= per_repo or fix in fixes:
            continue
        repos[repo.lower()] += 1
        fixes.add(fix)
        if i["id"] not in known:
            out.append({"id": i["id"], "repo": repo, "fix": fix, "cwes": i.get("cwes", []),
                        "published": i.get("published_at"), "title": i.get("title", "")})
    # Split once, by date, and store it: a case must never move out of the held-out set.
    cut = len(out) - len(out) // 3
    for n, c in enumerate(out):
        c["split"] = "tune" if n < cut else "holdout"
    return out


def changed_lines(diff: str) -> tuple[dict, str]:
    """({path: [(start, count)]} in the pre-fix file, how it was found).

    Lines the fix replaced or removed point at the bug. A fix that only adds lines (a
    missing check) has none, so use the lines around each addition instead.
    """
    removed, around, path = {}, {}, None
    for line in diff.split("\n"):
        if line.startswith("diff --git "):
            path = None
        elif line.startswith("--- a/") and path is None:
            path = line[6:] if watch.is_source(line[6:]) else None
        elif path and (m := _HUNK.match(line)):
            start, count = int(m.group(1)), int(m.group(2) or 1)
            if count:
                removed.setdefault(path, []).append((start, count))
            else:
                around.setdefault(path, []).append((max(start - 2, 1), 5))
    return (removed, "changed lines") if removed else (around, "lines around additions")


def _authors_of(clone: str, commit: str, path: str, start: int, count: int) -> Counter:
    """Which commits wrote these lines. -M -C -C follows code moved between files.

    Git only recognises a move in a block of 40+ characters, so blame some lines on
    either side as well, and count just the ones asked for.
    """
    out = watch._git("-C", clone, "blame", "--line-porcelain", "-w", "-M", "-C", "-C",
                     "-L", f"{max(start - 10, 1)},{start + count + 10}", commit, "--", path, timeout=60) or ""
    who, sha, at = Counter(), None, 0
    for line in out.split("\n"):
        if line.startswith("\t"):
            text = line.strip()
            if start <= at < start + count and len(text) > 3 and not text.startswith(_COMMENT):
                who[sha] += 1
        elif m := re.match(r"([0-9a-f]{40}) \d+ (\d+)", line):
            sha, at = m.group(1), int(m.group(2))
    return who


def trace(case: dict, clone: str) -> tuple[dict, list | None]:
    """(what we learned about the case, that week's commits), from a full clone.

    A case that can't be used gets a 'fail' reason and no commits.
    """
    def git(*args):
        return watch._git("-C", clone, *args, timeout=90)

    fix = git("rev-parse", "--verify", "--quiet", case["fix"] + "^{commit}")
    if not fix and git("fetch", "--quiet", "origin", case["fix"]) is not None:
        fix = git("rev-parse", "--verify", "--quiet", case["fix"] + "^{commit}")
    if not fix:
        return {"fail": "fix commit not found"}, None
    fix = fix.strip()
    diff = git("diff", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", f"{fix}^1", fix)
    if diff is None:
        return {"fail": "fix commit has no parent"}, None
    lines, how = changed_lines(diff)
    who = Counter()
    for path in sorted(lines)[:_MAX_FILES]:
        for start, count in lines[path][:_MAX_HUNKS]:
            who += _authors_of(clone, f"{fix}^1", path, start, count)
    if not who:
        return {"fail": "no existing source line to trace"}, None
    intro, owned = who.most_common(1)[0]
    info = {"how": how, "intro": intro, "share": round(owned / sum(who.values()), 2)}

    log = git("log", "--first-parent", "--reverse", "--format=%H%x00%cI%x00%an%x00%s", fix) or ""
    main = [r.split("\0", 3) for r in log.splitlines() if r.count("\0") >= 3]
    # First main-branch commit that contains the introducing one.
    lo, hi = 0, len(main) - 1
    while lo < hi:
        mid = (lo + hi) // 2
        if git("merge-base", "--is-ancestor", intro, main[mid][0]) is not None:
            hi = mid
        else:
            lo = mid + 1
    if lo == 0:
        return {**info, "fail": "introduced in the first commit"}, None
    landed, day = main[lo][0], datetime.fromisoformat(main[lo][1])
    info.update(landed=landed, landed_at=main[lo][1], subject=main[lo][3])
    week = []
    for sha, date, author, subject in main[max(1, lo - 150):lo + 150]:
        if abs(datetime.fromisoformat(date) - day) > HALF_WEEK:
            continue
        text = watch.commit_diff(clone, sha)
        files = watch.parse_diff(text) if text else {}
        if any(f["added"] for f in files.values()):
            week.append({"sha": sha, "author": author, "subject": subject, "files": files})
    if not any(c["sha"] == landed for c in week):
        return {**info, "fail": "introducing commit adds no source lines"}, None
    return info, week


def _repo_mb(repo: str, token: str) -> float | None:
    try:
        r = requests.get(f"https://api.github.com/repos/{repo}", headers=_headers(token), timeout=30)
        return r.json()["size"] / 1024 if r.ok else None
    except (requests.RequestException, KeyError, ValueError):
        return None


def _week_file(cache: Path, case_id: str) -> Path:
    return Path(cache) / (re.sub(r"[^A-Za-z0-9-]", "_", case_id) + ".json.gz")


def _trace_repo(repo: str, cases: list[dict], cache: Path, token: str, max_mb: int) -> None:
    """Clone one repo, trace its cases, update them in place, and drop the clone."""
    def fail(why):
        for c in cases:
            c["fail"] = why
    mb = _repo_mb(repo, token)
    if mb is None:
        return fail("repo not readable")
    if mb > max_mb:
        return fail(f"repo over {max_mb} MB")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        clone = str(Path(tmp) / "r")
        if watch._git("clone", "--no-checkout", "--single-branch", "--no-tags", "--quiet",
                      f"https://github.com/{repo}.git", clone, timeout=300) is None:
            return fail("clone failed")
        for c in cases:
            info, week = trace(c, clone)
            c.pop("fail", None)
            c.update(info)
            if week:
                with gzip.open(_week_file(cache, c["id"]), "wt", encoding="utf-8") as f:
                    json.dump(week, f)


def trace_all(cases: list[dict], cache: Path, token: str, max_mb: int = 80, workers: int = 8) -> None:
    Path(cache).mkdir(parents=True, exist_ok=True)
    by_repo = {}
    for c in cases:
        by_repo.setdefault(c["repo"], []).append(c)
    with ThreadPoolExecutor(workers) as ex:
        list(ex.map(lambda kv: _trace_repo(kv[0], kv[1], cache, token, max_mb), by_repo.items()))


def rank_of(target: int, scores: list) -> float | None:
    """1-based rank of scores[target], ties averaged. None if it has no score."""
    mine = scores[target]
    if mine is None:
        return None
    rest = [s for n, s in enumerate(scores) if n != target and s is not None]
    return 1 + sum(s > mine for s in rest) + sum(s == mine for s in rest) / 2


def _size(c: dict) -> int:
    return sum(len(f["added"]) for f in c["files"].values())


def _score(c: dict) -> int | None:
    s = watch.score_change(c["subject"], c["author"], c["files"])
    return s["score"] if s else None


def dos_only(cwes: list[str]) -> bool:
    """True if every CWE is denial of service. No CWE, or a mix, counts as not DoS."""
    return bool(cwes) and set(cwes) <= _DOS


def replay(cases: list[dict], cache: Path) -> list[dict]:
    """Rank the bug-introducing commit of every traced case within its week."""
    rows = []
    for c in cases:
        path = _week_file(cache, c["id"])
        if c.get("fail") or not path.exists():
            continue
        with gzip.open(path, "rt", encoding="utf-8") as f:
            week = json.load(f)
        at = next(n for n, x in enumerate(week) if x["sha"] == c["landed"])
        rows.append({"id": c["id"], "repo": c["repo"], "split": c["split"], "commits": len(week),
                     "dos": dos_only(c["cwes"]),
                     "rank": rank_of(at, [_score(x) for x in week]),
                     "size_rank": rank_of(at, [_size(x) for x in week])})
    return rows


def hit(rank: float | None) -> bool:
    return rank is not None and rank <= TOP


def summarize(rows: list[dict]) -> dict:
    return {"cases": len(rows), "watch": sum(hit(r["rank"]) for r in rows),
            "biggest": sum(hit(r["size_rank"]) for r in rows),
            "random": round(sum(min(1, TOP / r["commits"]) for r in rows), 1),
            "no_score": sum(r["rank"] is None for r in rows)}


def compare(rows: list[dict], before: list[dict]) -> tuple[list[str], list[str]]:
    """(gained, lost): cases whose top-2 result differs from an earlier run."""
    old = {r["id"]: hit(r["rank"]) for r in before}
    gained = [r["id"] for r in rows if old.get(r["id"]) is False and hit(r["rank"])]
    lost = [r["id"] for r in rows if old.get(r["id"]) is True and not hit(r["rank"])]
    return gained, lost


def render(rows: list[dict], cases: list[dict], split: str, before: list[dict] | None = None) -> str:
    busy = [r for r in rows if r["commits"] >= BUSY]
    lines = [f"Bug-introducing commit in its repo's top {TOP} for the week ({split} cases)",
             f"Busy = weeks with {BUSY}+ source commits. The first line is the one to improve.", "",
             f"{'':<24}{'cases':>7}{'watch':>7}{'biggest':>9}{'random':>8}{'no score':>10}"]
    for name, part in (("busy weeks, not DoS", [r for r in busy if not r["dos"]]),
                       ("busy weeks, DoS only", [r for r in busy if r["dos"]]),
                       ("busy weeks, all", busy),
                       ("all weeks", rows)):
        s = summarize(part)
        lines.append(f"{name:<24}{s['cases']:>7}{s['watch']:>7}{s['biggest']:>9}{s['random']:>8}{s['no_score']:>10}")
    if before is not None:
        gained, lost = compare(rows, before)
        kind = {r["id"]: f"{'busy' if r['commits'] >= BUSY else 'quiet'} week, {'DoS' if r['dos'] else 'not DoS'}"
                for r in rows}
        lines += ["", f"Compared with the earlier run: {len(gained)} gained, {len(lost)} lost"]
        lines += [f"  + {i} ({kind[i]})" for i in gained] + [f"  - {i} ({kind[i]})" for i in lost]
    fails = Counter(c["fail"] for c in cases if c.get("fail"))
    if fails:
        lines += ["", "Unusable cases (both splits): " + ", ".join(f"{n} {why}" for why, n in fails.most_common())]
    missing = sum(1 for c in cases if not c.get("fail") and c["split"] == split) - len(rows)
    if missing:
        lines += ["", f"{missing} traced case(s) are not in this cache: rerun with --retrace."]
    return "\n".join(lines)
