"""Watch chosen repos for new code worth reviewing before anyone has swept it.

For each repo on the watchlist, look at the default branch's recent commits
(merges count once, against their first parent), score the lines each one ADDED
for risky surface, and rank them. The unit of search is a recent change, not a
repo or an advisory.

Read-only, like the leftover check: history is fetched with a shallow,
no-checkout `git clone` and only read as text. Nothing is executed, installed or
sent to the project. No GitHub API calls, so no token is needed.

A score says "read this first", never "this is a bug".
"""
import json
import os
import re
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import frontmatter
import yaml

from .leftover import _SKIP_DIRS, _SKIP_NAME

_SRC_EXT = (".go", ".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".mts", ".rs", ".rb", ".java", ".php")
_SKIP_EXTRA = {"examples", "example", "fixtures", "scripts", "e2e", "bench", "benchmarks", "demo", "website"}
_BOT = re.compile(r"\[bot\]|dependabot|renovate", re.I)
_NOISE_SUBJECT = re.compile(r"^(chore\(deps|build\(deps|deps?:|bump |release\b|version packages|docs?[:(])", re.I)
_SECURITY_SUBJECT = re.compile(r"\b(security|vulnerab|CVE-\d|GHSA-)", re.I)
# A path under a dev-tool directory, in a language with no long-running server
# of its own (Go's cmd/ is excluded: there it's usually the server's own
# entrypoint, not a local CLI). A commit touching ONLY such paths is a tool
# the developer runs on their own machine, not attacker-reachable code.
_CLI_DIR = re.compile(r"(^|/)(cli|bin|scripts?|tools?|devtools?)(/|$)")
_CLI_EXT = (".ts", ".tsx", ".js", ".mjs", ".cjs", ".mts", ".py", ".rb")

# Titles that say the change is about who may do what.
_ACCESS_SUBJECT = re.compile(
    r"\b(access|auth\w*|permissions?|scoped?|roles?|tokens?|tenants?|sessions?|sign-?in|log-?in|acl|iam|sts|"
    r"share\w*|isolation|allow-?list)\b", re.I)
_CHORE_SUBJECT = re.compile(r"^(refactor|perf|tests?|style|ci|build|chore|docs?)\b", re.I)

# (label, points, pattern). Each counts once per commit, however many lines match.
# Risky operations. Only the strongest MAX_SINKS count: a big commit touches many
# kinds, and that says more about its size than about its risk.
MAX_SINKS = 2
SURFACE = [
    ("command execution", 25, r"exec\.Command|subprocess\.|os\.system\(|child_process|execSync\(|\bspawn\(|shell\s*=\s*True"),
    ("archive extraction", 25, r"archive/(zip|tar)|zipfile\.|tarfile\.|extractall\(|\.Extract\(|unzip|untar"),
    ("deserialization", 20, r"pickle\.loads?|yaml\.load\(|yaml\.unsafe|gob\.NewDecoder|unserialize\(|ObjectInputStream"),
    ("file path handling", 20, r"filepath\.Join|os\.path\.join|path\.(join|resolve)\(|os\.(Open|Create|WriteFile|ReadFile|Remove)\w*\(|\bopen\([^)]*(path|name|file)"),
    ("outbound request", 15, r"\bfetch\(|http\.(Get|Post|NewRequest)|requests\.(get|post|request)|httpx\.|urlopen\(|axios\b"),
    ("SQL built from strings", 20, r"(?i)(select|insert|update|delete)\b[^\n]*\b(from|into|set|where)\b[^\n]*(\+|\$\{|%s|\{\w)"),
    ("untrusted parsing", 10, r"json\.Unmarshal|xml\.Unmarshal|JSON\.parse\(|ParseForm|multipart"),
]
# Where outside input arrives. Counts once, whichever matches.
ENTRY = [
    ("request handler", 20, r"HandleFunc\(|\.Handle\(|@\w*(app|router)\.(get|post|put|delete|patch|route)\b"
     r"|\b(app|router|server)\.(get|post|put|delete|patch|use)\(|fiber\.Ctx|\*http\.Request|gin\.Context|echo\.Context"
     r"|\bDepends\(|request\.(headers|query|cookies|body|state)|req\.(headers|query|body|params)"),
    ("MCP tool", 20, r"@\w+\.tool\b|registerTool\(|\.tool\(\s*['\"`]|AddTool\(|CallToolRequest"),
]
# Code that decides who may do what, as opposed to code that only mentions a key or
# a permission (a client reading API_KEY). A mention is worth little and never
# makes a commit look reachable.
ACCESS = [
    ("access decision", 30, r"(?i)\bauthori[sz]e\w*\(|\b(check|verify|validate|require|has|can|enforce|ensure)_?\w*"
     r"(access|permission|auth|scope|role|token|owner|signature|tenant)\w*\(|\bis_?(admin|allowed|authori[sz]ed|owner)\b"
     r"|unauthori[sz]ed|forbidden|access_?denied|\b40[13]\b|compare_digest|ConstantTimeCompare|timingSafeEqual"
     r"|(allow|deny|block)_?list"),
    ("auth mention", 10, r"(?i)authori[sz]|authenticat|\bjwt\b|bearer|api[_-]?key|permission|\btoken\.(verify|valid)|verify(signature|token)"),
]
_SURFACE = [(label, pts, re.compile(rx)) for label, pts, rx in ACCESS + ENTRY + SURFACE]


def is_source(path: str) -> bool:
    parts = path.split("/")
    if not path.endswith(_SRC_EXT) or _SKIP_NAME.search(parts[-1]):
        return False
    return not any(p in _SKIP_DIRS or p in _SKIP_EXTRA for p in parts[:-1])


def parse_diff(text: str) -> dict[str, dict]:
    """{path: {'new': bool, 'added': [(line_no, line)]}} for source files."""
    files, cur, new, line_no, in_hunk = {}, None, False, 0, False
    for line in text.split("\n"):
        if line.startswith("diff --git "):
            cur, new, in_hunk = None, False, False
        elif not in_hunk and line.startswith("new file mode"):
            new = True
        elif not in_hunk and line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else None
            cur = path if path and is_source(path) else None
            if cur:
                files[cur] = {"new": new, "added": []}
        elif line.startswith("@@"):
            m = re.match(r"@@ -\S+ \+(\d+)", line)
            line_no, in_hunk = int(m.group(1)) if m else 0, True
        elif in_hunk and line.startswith("+"):
            if cur:
                files[cur]["added"].append((line_no, line[1:]))
            line_no += 1
    return files


def score_change(subject: str, author: str, files: dict) -> dict | None:
    """Score one commit's added source lines. None if it isn't worth listing."""
    if _BOT.search(author) or _NOISE_SUBJECT.search(subject):
        return None
    hits = {}
    for path, f in files.items():
        for n, line in f["added"]:
            if line.lstrip().startswith(("#", "//", "*", "/*", "import ", "from ")):
                continue
            for label, _, rx in _SURFACE:
                if rx.search(line):
                    hits.setdefault(label, []).append(f"{path}:{n}")
    if not hits:
        return None
    score, reasons = 0, []

    def add(points, why):
        nonlocal score
        score += points
        reasons.append(f"{why} {points:+d}")

    # Within each group the lists are ordered or equal, so the first hit is the one
    # that counts for access and entry.
    access = next(((label, pts) for label, pts, _ in ACCESS if label in hits), None)
    entry = next(((label, pts) for label, pts, _ in ENTRY if label in hits), None)
    sinks = sorted(((label, pts) for label, pts, _ in SURFACE if label in hits), key=lambda s: -s[1])
    for label, pts in [x for x in (access, entry) if x] + sinks[:MAX_SINKS]:
        add(pts, label)
    # Reachability: outside input next to an access decision or a risky operation is
    # attacker-reachable code, not a local helper.
    if entry and "access decision" in hits:
        add(20, "entry point that decides access")
    elif entry and sinks:
        add(15, "network-facing entry point with a risky sink")
    if _ACCESS_SUBJECT.search(subject):
        add(15, "title is about access")
    if _CHORE_SUBJECT.search(subject):
        add(-20, "refactor, release or tooling title")
    # Size earns nothing: it made the score track commit length (rank correlation
    # 0.77 over 337 commits), and long commits are harder to review.
    added = sum(len(f["added"]) for f in files.values())
    if any(f["new"] for f in files.values()):
        add(5, "new source file")
    if added > 3000:
        add(-30, "too big for one review")
    elif added > 1500:
        add(-15, "long for one review")
    if _SECURITY_SUBJECT.search(subject):
        add(-20, "security fix, already being looked at")
    if all(_CLI_DIR.search(p) and p.endswith(_CLI_EXT) for p in files):
        add(-35, "local CLI/dev tool, not server-side")
    where = [w for label, _, _ in _SURFACE for w in hits.get(label, [])[:2]]
    return {"score": score, "reasons": reasons, "added": added,
            "where": list(dict.fromkeys(where))[:10], "files": sorted(files)[:15]}


def _git(*args: str, timeout: int = 180) -> str | None:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
    try:
        r = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never", *args],
                           env=env, timeout=timeout, capture_output=True)
    except (subprocess.SubprocessError, OSError):
        return None
    return r.stdout.decode("utf-8", errors="replace") if r.returncode == 0 else None


def scan_repo(repo: str, days: int, last_sha: str | None, max_commits: int = 300,
              now: datetime | None = None) -> dict:
    """{'repo', 'head', 'changes': [...], 'error', 'truncated'} for one repo."""
    now = now or datetime.now(timezone.utc)
    out = {"repo": repo, "head": None, "changes": [], "error": None, "truncated": False}
    url = f"https://github.com/{repo}.git"
    ref = _git("ls-remote", url, "HEAD")
    if not ref:
        out["error"] = "unreachable"
        return out
    out["head"] = ref.split()[0]
    if out["head"] == last_sha:
        return out
    cutoff = now - timedelta(days=days)
    with tempfile.TemporaryDirectory() as tmp:
        dest = os.path.join(tmp, "r")
        # A week of margin, so commits at the edge of the window keep their parents.
        since = (cutoff - timedelta(days=7)).strftime("%Y-%m-%d")
        if _git("clone", f"--shallow-since={since}", "--no-checkout", "--single-branch",
                "--no-tags", "--quiet", url, dest) is None:
            # Also what git says when there are no commits that recent.
            out["error"] = "no recent history (quiet repo, or clone failed)"
            return out
        shallow = Path(dest, ".git", "shallow")
        grafted = set(shallow.read_text().split()) if shallow.exists() else set()
        log = _git("-C", dest, "log", "--first-parent", f"--since={cutoff.isoformat()}",
                   "--format=%H%x00%cI%x00%an%x00%s") or ""
        rows = [r.split("\0", 3) for r in log.splitlines() if r]
        if last_sha in [r[0] for r in rows]:
            rows = rows[:[r[0] for r in rows].index(last_sha)]
        out["truncated"] = len(rows) > max_commits
        for sha, date, author, subject in rows[:max_commits]:
            if sha in grafted:  # no parent here, so its diff would be the whole tree
                continue
            diff = _git("-C", dest, "diff", "--unified=0", "--no-color", "--no-ext-diff",
                        "--no-textconv", f"{sha}^1", sha)
            if diff is None:
                continue
            s = score_change(subject, author, parse_diff(diff))
            if s:
                out["changes"].append({"repo": repo, "sha": sha, "date": date, "subject": subject, **s})
    return out


def load_watchlist(path: Path) -> list[str]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    repos = data.get("repos") or []
    bad = [r for r in repos if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", str(r))]
    if bad:
        raise ValueError(f"not owner/name: {bad}")
    return repos


def lead_path(root: Path, change: dict) -> Path:
    return Path(root) / "targets" / f"repo__{change['repo'].replace('/', '_')}" / f"change-{change['sha'][:10]}"


def write_lead(root: Path, c: dict) -> str:
    d = lead_path(root, c)
    (d / "poc").mkdir(parents=True, exist_ok=True)
    (d / "poc" / ".gitkeep").touch()
    url = f"https://github.com/{c['repo']}/commit/{c['sha']}"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    meta = {"status": "new", "kind": "change", "id": f"change-{c['sha'][:10]}", "repo": c["repo"],
            "program": c["repo"], "commit": c["sha"], "commit_url": url, "disclosed_at": c["date"],
            "score": c["score"], "reasons": c["reasons"], "created_at": now, "status_changed_at": now}
    body = (f"# {c['repo']}: {c['subject']}\n\n"
            f"**New code to review, not a known bug.** There is no advisory behind this lead.\n\n"
            f"**Why it ranked:** {'; '.join(c['reasons'])}\n\n"
            f"Commit: {url} ({c['date'][:10]}, {c['added']} new source lines)\n\n"
            "## Read first\n\n" + "".join(f"- `{w}`\n" for w in c["where"]) +
            "\n## Source files changed\n\n" + "".join(f"- `{f}`\n" for f in c["files"]))
    (d / "lead.md").write_text(frontmatter.dumps(frontmatter.Post(body, **meta)) + "\n", encoding="utf-8")
    return d.relative_to(Path(root)).as_posix()


def run(root: Path, repos: list[str], days: int = 7, top: int = 5, per_repo: int = 2,
        dry_run: bool = True, scan=scan_repo) -> dict:
    state_file = Path(root) / "watch-state.json"
    state = json.loads(state_file.read_text(encoding="utf-8")) if state_file.exists() else {}
    results = [scan(r, days, state.get(r)) for r in repos]
    ranked = sorted((c for r in results for c in r["changes"]), key=lambda c: (c["score"], c["date"]), reverse=True)
    picked, counts = [], {}
    for c in ranked:
        if len(picked) >= top:
            break
        if counts.get(c["repo"], 0) < per_repo and not (lead_path(root, c) / "lead.md").exists():
            c["path"] = lead_path(root, c).relative_to(Path(root)).as_posix()
            picked.append(c)
            counts[c["repo"]] = counts.get(c["repo"], 0) + 1
    if not dry_run:
        for c in picked:
            write_lead(root, c)
        # A repo that could not be read keeps its old marker and is retried next run.
        state.update({r["repo"]: r["head"] for r in results if r["head"] and not r["error"]})
        state_file.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return {"results": results, "ranked": ranked, "picked": picked}


def build_issue(c: dict, repo_url: str | None = None) -> dict:
    """An issue body in the same shape as leads.build_issue, so the research
    repo's existing lead-decision workflow (label -> status) works on these
    too. There is no advisory: the lead-path marker is what it relies on."""
    link = f"{repo_url}/tree/main/{c['path']}" if repo_url else c["path"]
    body = (
        f"**Score {c['score']}**: {'; '.join(c['reasons'])}\n\n"
        f"New code to review, not a known bug. {c['added']} new source lines in `{c['repo']}`.\n\n"
        f"Commit: https://github.com/{c['repo']}/commit/{c['sha']} ({c['date'][:10]})\n\n"
        f"Lead folder: {link}\n\n"
        f"Decide by adding a label: `pursue`, `watch` or `drop`.\n\n"
        f"<!-- lead-path: {c['path']} -->\n"
    )
    return {"title": f"[{c['score']}] {c['repo']}: {c['subject']}"[:200],
            "body": body, "labels": ["lead"], "path": c["path"]}


def render(r: dict, days: int) -> str:
    lines = [f"# New code to review (last {days} days)", "",
             f"{len(r['results'])} repos checked, {len(r['ranked'])} changes with risky surface, "
             f"{len(r['picked'])} picked.", ""]
    for n, c in enumerate(r["picked"], 1):
        lines += [f"{n}. **{c['score']}** `{c['repo']}`: {c['subject']}",
                  f"   https://github.com/{c['repo']}/commit/{c['sha']}",
                  f"   {'; '.join(c['reasons'])}", ""]
    problems = [f"- {x['repo']}: {x['error']}" for x in r["results"] if x["error"]]
    problems += [f"- {x['repo']}: more commits than the cap, older ones skipped" for x in r["results"] if x["truncated"]]
    if problems:
        lines += ["## Not fully checked", ""] + problems
    return "\n".join(lines) + "\n"
