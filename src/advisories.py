"""
Pulls reviewed security advisories from the GitHub Advisory Database.

Unlike Hacktivity, this is an official, documented REST API
(GET https://api.github.com/advisories), so it is a far steadier data source.
Each advisory is normalized into the same item shape the rest of the tool
uses, plus fields that matter for pattern-hunting:

  - cve_id / ghsa_id : the lead is keyed on the CVE ID when one exists,
                       falling back to the GHSA ID.
  - cwes             : weakness classes, used for the allowlist gate.
  - fix_commits      : commit URLs found in the advisory references, so the
                       lead can show the before/after diff (the pattern).
  - credits          : who was credited, for following researchers later.

Unauthenticated calls are limited to 60/hour, which is plenty for a weekly
run. In GitHub Actions, pass the workflow's GITHUB_TOKEN for a higher limit.
"""
import re
from datetime import datetime, timedelta, timezone

import requests

ADVISORIES_URL = "https://api.github.com/advisories"
_COMMIT_RE = re.compile(r"^https://github\.com/[^/]+/[^/]+/commit/[0-9a-f]{7,40}$")


class AdvisoryError(RuntimeError):
    pass


def _headers(token: str | None) -> dict:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "chug-a-bug",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _cwe_ids(cwe_list: list[str]) -> str:
    """['CWE-20', 'CWE-22'] -> '20,22' (the API wants bare numbers)."""
    return ",".join(c.upper().removeprefix("CWE-") for c in cwe_list)


def normalize(adv: dict) -> dict:
    """Turn one raw advisory object into a lead item."""
    cwes = [c["cwe_id"] for c in (adv.get("cwes") or []) if c.get("cwe_id")]
    cwe_names = [c.get("name", "") for c in (adv.get("cwes") or [])]

    packages = []
    for v in adv.get("vulnerabilities") or []:
        pkg = v.get("package") or {}
        packages.append({
            "ecosystem": pkg.get("ecosystem"),
            "name": pkg.get("name"),
            "vulnerable_range": v.get("vulnerable_version_range"),
            "patched": v.get("first_patched_version"),
        })

    refs = adv.get("references") or []
    ref_urls = [r if isinstance(r, str) else r.get("url", "") for r in refs]
    fix_commits = sorted({u for u in ref_urls if _COMMIT_RE.match(u)})

    cve_id = adv.get("cve_id")
    ghsa_id = adv.get("ghsa_id")
    credits = [
        {"login": (c.get("user") or {}).get("login"), "type": c.get("type")}
        for c in (adv.get("credits") or [])
        if (c.get("user") or {}).get("login")
    ]

    return {
        "id": cve_id or ghsa_id,
        "cve_id": cve_id,
        "ghsa_id": ghsa_id,
        "title": adv.get("summary", ""),
        "url": adv.get("html_url", ""),
        "disclosed_at": adv.get("published_at"),
        "severity": (adv.get("severity") or "unknown").lower(),
        "cwes": cwes,
        "weakness": ", ".join(n for n in cwe_names if n),
        "packages": packages,
        "program_name": packages[0]["name"] if packages else None,
        "program_handle": (packages[0]["name"] or "unknown").replace("/", "_") if packages else "unknown",
        "summary": adv.get("description") or "",
        "source_code_location": adv.get("source_code_location"),
        "fix_commits": fix_commits,
        "credits": credits,
    }


def fetch_recent(
    ecosystems: list[str],
    cwes: list[str],
    days: int = 7,
    severities: list[str] | None = None,
    token: str | None = None,
    per_page: int = 100,
    max_pages: int = 5,
) -> list[dict]:
    """Fetch reviewed advisories published in the last `days` days.

    One API call series per ecosystem (the endpoint takes a single ecosystem
    at a time). Results are de-duplicated on the lead ID.
    """
    since = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")
    seen: dict[str, dict] = {}

    for ecosystem in ecosystems:
        params = {
            "ecosystem": ecosystem,
            "type": "reviewed",
            "published": f">={since}",
            "sort": "published",
            "direction": "desc",
            "per_page": per_page,
        }
        if cwes:
            params["cwes"] = _cwe_ids(cwes)
        # The API's `severity` filter takes a single value, not a list, so
        # severities are filtered client-side below.

        url, pages = ADVISORIES_URL, 0
        while url and pages < max_pages:
            resp = requests.get(url, params=params if pages == 0 else None,
                                headers=_headers(token), timeout=30)
            if resp.status_code != 200:
                raise AdvisoryError(
                    f"GitHub advisories API returned {resp.status_code} "
                    f"for ecosystem={ecosystem}: {resp.text[:200]}"
                )
            for raw in resp.json():
                item = normalize(raw)
                if severities and item["severity"] not in severities:
                    continue
                seen.setdefault(item["id"], item)
            url = resp.links.get("next", {}).get("url")
            pages += 1

    return sorted(seen.values(), key=lambda i: i["disclosed_at"] or "", reverse=True)
