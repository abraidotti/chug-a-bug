"""Extra GitHub lookups for advisory leads: fix-diff size and AI-config markers.

Each lookup costs one API call, so the CLI only enriches leads that survive
per-package grouping, and only when a GITHUB_TOKEN is available (the 60/hour
unauthenticated limit would run out). Every function tolerates failure and
returns None, so a rate limit never breaks a run.
"""
import re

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


def owner_repo(item: dict) -> str | None:
    """'owner/repo' from the first fix commit, else the source code location."""
    for url in item.get("fix_commits", []):
        m = _COMMIT.match(url)
        if m:
            return m.group(1)
    m = _REPO.match(item.get("source_code_location") or "")
    return m.group(1) if m else None


def fix_stats(item: dict, token: str | None, max_commits: int = 4) -> dict | None:
    """Size of the smallest fix commit (backports repeat the same change):
    {'files': n, 'changes': additions+deletions}."""
    best = None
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
            stats = {"files": len(data.get("files", [])),
                     "changes": (data.get("stats") or {}).get("total", 0)}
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


def package_history(item: dict, token: str | None) -> dict | None:
    """Earlier advisories for the same package that share a weakness class with
    this one (one API call). {'same_cwe': n, 'ids': [...], 'cwe': 'CWE-22'}.
    None if the lookup failed. A repeat means the mistake was fixed in one
    place and may still be elsewhere, or that the project is already being
    watched closely; either way it is worth a look."""
    pkg = item["packages"][0] if item.get("packages") else {}
    if not pkg.get("name") or not pkg.get("ecosystem") or not item.get("cwes"):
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
    mine = set(item["cwes"])
    shared = [a for a in others if mine & {c.get("cwe_id") for c in a.get("cwes") or []}]
    cwe = None
    if shared:
        counts = {}
        for a in shared:
            for c in a.get("cwes") or []:
                if c.get("cwe_id") in mine:
                    counts[c["cwe_id"]] = counts.get(c["cwe_id"], 0) + 1
        cwe = max(counts, key=counts.get)
    return {"same_cwe": len(shared), "cwe": cwe,
            "ids": [a.get("cve_id") or a.get("ghsa_id") for a in shared][:5]}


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
