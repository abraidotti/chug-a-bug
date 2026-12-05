"""Extra GitHub lookups for advisory leads: fix-diff size and AI-config markers.

Each lookup costs one API call, so the CLI only enriches leads that survive
per-package grouping, and only when a GITHUB_TOKEN is available (the 60/hour
unauthenticated limit would run out). Every function tolerates failure and
returns None, so a rate limit never breaks a run.
"""
import re
from datetime import datetime

import requests

from .advisories import _headers

API = "https://api.github.com"
_COMMIT = re.compile(r"^https://github\.com/([^/]+/[^/]+)/commit/([0-9a-f]{7,40})$")
_REPO = re.compile(r"^https://github\.com/([^/]+/[^/]+?)(?:\.git)?/?$")

# Top-level files/dirs that suggest an AI coding assistant was used.
_STRONG_MARKERS = {
    "CLAUDE.md", ".claude", "AGENTS.md", ".cursorrules", ".cursor",
    "GEMINI.md", ".windsurfrules", ".aider.conf.yml", ".clinerules",
}

# Fix-shape detection. The point is to tell a NARROW, in-place fix (a check
# added to one existing function -- the maintainer plausibly did not look
# around, so a leftover may survive elsewhere) from a CENTRALIZING fix (a
# guard helper that many call sites are now routed through -- the fix was the
# sweep, so a leftover is unlikely). Computed from the fix commit's files[],
# which fix_stats already fetches, so there is no extra API call.
#
# Files that are not product source: tests, docs, changelogs, lockfiles, CI.
_SKIP_FILE = re.compile(
    r"(^|/)(tests?|spec|__tests__|__mocks__|e2e|fixtures?|docs?|examples?)/|"
    r"\.(test|spec)\.|[._-]test\.|_spec\.|(^|/)CHANGELOG|\.md$|"
    r"\.lock$|lock\.json$|(^|/)\.github/|"
    r"(^|/)(package(-lock)?\.json|tsconfig[^/]*\.json|yarn\.lock|"
    r"pnpm-lock\.yaml|poetry\.lock|Cargo\.lock|go\.(sum|mod))$", re.I)
# A newly ADDED source file whose name reads like a security guard/validator.
_GUARD_NAME = re.compile(
    r"(safe|guard|sanitiz|validat|secur|ssrf|escap|allowlist|denylist)", re.I)
# An ADDED line that routes through a guard: an import of or a call into one.
# This catches a fix that reroutes into a guard that already existed (so no new
# file is added), which a filename check alone would miss.
_GUARD_CALL = re.compile(
    r"\b(safe_?fetch|url_?guard|safe_?url|is_?safe_?url|validate_url|sanitiz\w*|"
    r"allowlist|deny_?list|ssrf\w*)\b|\bguard\b", re.I)
# An ADDED line that looks like an in-place check/bound (the local-fix tell).
_CHECK = re.compile(
    r"\b(if|elif|unless|raise|throw|return|abort|reject|assert|continue|clamp|"
    r"isinstance|startswith|endswith)\b|[<>]=?|\blen\(|SIZE_MAX|\b40[13]\b")


def _added_lines(files: list) -> list[str]:
    """Body of every '+' line across a commit's diffs (patch may be absent for
    very large files, in which case that file contributes nothing)."""
    out = []
    for f in files:
        for ln in (f.get("patch") or "").splitlines():
            if ln.startswith("+") and not ln.startswith("+++"):
                out.append(ln[1:])
    return out


def shape_facts(files: list) -> dict:
    """Facts about a fix commit's diff shape. Policy (thresholds, points) lives
    in score.py; this only reports what the diff contains."""
    src = [f for f in files if f.get("filename") and not _SKIP_FILE.search(f["filename"])]
    added_src = [f for f in src if f.get("status") == "added"]
    added = _added_lines(src)
    return {
        "src_files": len(src),
        "added_src_files": len(added_src),
        "new_guard_file": any(_GUARD_NAME.search(f["filename"].rsplit("/", 1)[-1]) for f in added_src),
        "routes_to_guard": any(_GUARD_CALL.search(ln) for ln in added),
        "adds_check": any(_CHECK.search(ln) for ln in added),
    }


def owner_repo(item: dict) -> str | None:
    """'owner/repo' from the first fix commit, else the source code location."""
    for url in item.get("fix_commits", []):
        m = _COMMIT.match(url)
        if m:
            return m.group(1)
    m = _REPO.match(item.get("source_code_location") or "")
    return m.group(1) if m else None


# A GHSA or CVE id, used to tell whether a fix commit is for THIS advisory.
_ADV_ID = re.compile(
    r"\b(GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|CVE-\d{4}-\d{3,})\b", re.I)


def _own_ids(item: dict) -> set[str]:
    return {v.upper() for v in (item.get("ghsa_id"), item.get("cve_id")) if v}


def _commit_mismatch(message: str | None, own: set[str]) -> tuple[bool, list[str]]:
    """Whether a fix commit's message points at a DIFFERENT advisory than the
    one being scored. Returns (mismatch, other_ids). A commit that names no
    advisory id, or names this one, is not a mismatch -- most fix commits name
    none, and we only flag a positive contradiction, so a leftover/fix-shape
    scan is skipped only when the linked commit is demonstrably for something
    else (the GitHub Advisory DB sometimes links the wrong commit)."""
    if not own:
        return False, []
    refs = {m.group(0).upper() for m in _ADV_ID.finditer(message or "")}
    if not refs or (own & refs):
        return False, []
    return True, sorted(refs)


def fix_stats(item: dict, token: str | None, max_commits: int = 4) -> dict | None:
    """Shape and size of the smallest fix commit (backports repeat the same
    change): {'files', 'changes', shape facts, 'fix_commit_mismatch',
    'commit_other_ids'}. The mismatch flag warns that the linked commit is for
    a different advisory, so the fix-derived signals should not be trusted."""
    best = None
    own = _own_ids(item)
    for url in item.get("fix_commits", [])[:max_commits]:
        m = _COMMIT.match(url)
        if not m:
            continue
        try:
            r = requests.get(f"{API}/repos/{m.group(1)}/commits/{m.group(2)}",
                             headers=_headers(token), timeout=30)
            if r.status_code != 200:
                continue
            data = r.json()
            files = data.get("files", [])
            mism, others = _commit_mismatch((data.get("commit") or {}).get("message"), own)
            stats = {"files": len(files),
                     "changes": (data.get("stats") or {}).get("total", 0),
                     "fix_commit_mismatch": mism, "commit_other_ids": others,
                     **shape_facts(files)}
        except (requests.RequestException, ValueError):
            continue
        if best is None or stats["changes"] < best["changes"]:
            best = stats
    return best


def repo_info(repo: str | None, token: str | None) -> dict | None:
    """{'stars': n, 'archived': bool} for a repo (one API call), else None."""
    if not repo:
        return None
    try:
        r = requests.get(f"{API}/repos/{repo}", headers=_headers(token), timeout=30)
        if r.status_code != 200:
            return None
        data = r.json()
        return {"stars": data.get("stargazers_count", 0), "archived": bool(data.get("archived"))}
    except (requests.RequestException, ValueError):
        return None


def _days_apart(a: str | None, b: str | None) -> float | None:
    try:
        fa = datetime.fromisoformat(a.replace("Z", "+00:00"))
        fb = datetime.fromisoformat(b.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None
    return abs((fa - fb).total_seconds()) / 86400


def package_history(item: dict, token: str | None, burst_days: int = 30) -> dict | None:
    """Other advisories for the same package (one API call), split two ways:

      same_cwe / cwe / ids : OLDER advisories (more than `burst_days` apart)
          sharing a weakness class. The mistake was fixed in one place before
          and may still be elsewhere. A bonus.
      recent / recent_ids  : advisories within `burst_days` of this one, any
          weakness. A burst means the project is being swept right now. A
          penalty.
      swept_by / swept_count : a researcher credited on this advisory who is
          also credited on other advisories in the burst.

    None if the lookup failed."""
    pkg = item["packages"][0] if item.get("packages") else {}
    if not pkg.get("name") or not pkg.get("ecosystem"):
        return None
    try:
        r = requests.get(f"{API}/advisories", headers=_headers(token), timeout=30, params={
            "ecosystem": pkg["ecosystem"], "affects": pkg["name"],
            "type": "reviewed", "per_page": 100})
        if r.status_code != 200:
            return None
        others = [a for a in r.json() if a.get("ghsa_id") != item.get("ghsa_id")]
    except (requests.RequestException, ValueError):
        return None

    def apart(a):
        return _days_apart(a.get("published_at"), item.get("disclosed_at"))

    recent = [a for a in others if (apart(a) is not None and apart(a) <= burst_days)]
    older = [a for a in others if a not in recent]

    mine = set(item.get("cwes") or [])
    shared = [a for a in older if mine & {c.get("cwe_id") for c in a.get("cwes") or []}]
    cwe = None
    if shared:
        counts = {}
        for a in shared:
            for c in a.get("cwes") or []:
                if c.get("cwe_id") in mine:
                    counts[c["cwe_id"]] = counts.get(c["cwe_id"], 0) + 1
        cwe = max(counts, key=counts.get)

    swept_by, swept_count = None, 0
    for login in (c["login"] for c in item.get("credits", [])):
        n = sum(1 for a in recent
                if login in {(c.get("user") or {}).get("login") for c in a.get("credits") or []})
        if n > swept_count:
            swept_by, swept_count = login, n

    ident = lambda a: a.get("cve_id") or a.get("ghsa_id")
    return {"same_cwe": len(shared), "cwe": cwe, "ids": [ident(a) for a in shared][:5],
            "recent": len(recent), "recent_ids": [ident(a) for a in recent][:5],
            "swept_by": swept_by, "swept_count": swept_count}


def repo_ai_markers(repo: str | None, token: str | None) -> list[str] | None:
    """AI-assistant config files at the repo's top level (one API call).
    None means the lookup failed; [] means it worked and found nothing."""
    if not repo:
        return None
    try:
        r = requests.get(f"{API}/repos/{repo}/contents/", headers=_headers(token), timeout=30)
        if r.status_code != 200:
            return None
        names = {e.get("name") for e in r.json() if isinstance(e, dict)}
    except (requests.RequestException, ValueError):
        return None
    return sorted(names & _STRONG_MARKERS)
