"""Is anyone home? Rank repos by whether a private report would get answered.

For credit-only disclosure (no bounty), the biggest risk is silence: a valid
report filed with an inactive or unresponsive maintainer goes nowhere. This
checks the signals that a report would actually be read, fixed and credited:

  - credited_reporters  repo advisories published in the last year that credit
                        someone other than the owner. The strongest signal: this
                        maintainer has taken an outside report all the way to a
                        published, credited advisory before.
  - pvr                 GitHub private vulnerability reporting is enabled (the
                        "Report a vulnerability" button). Not required: some
                        responsive repos take reports by email instead.
  - closed_recent       issues/PRs from people other than the owner closed in
                        the last N days: the maintainer answers outsiders.
  - pushed_days         days since the last push.

Candidates come from recent GitHub advisories (any CWE), because a fresh
advisory is evidence that the project handles reports, or from `--repo`.
All calls are public REST reads. Nothing is cloned and nothing is sent to
the projects.
"""
from collections import Counter
from datetime import datetime, timedelta, timezone

import requests

from . import advisories, score
from .advisories import _headers
from .enrich import API, owner_repo

DEFAULTS = {"active_days": 60, "closed_days": 60, "advisory_days": 365, "max_stars": 5000,
            "crowded_advisories": 10}
_INSIDERS = {"OWNER", "MEMBER", "COLLABORATOR"}


def _get(path: str, token: str | None, **params):
    try:
        r = requests.get(f"{API}/{path}", headers=_headers(token), params=params or None, timeout=30)
        return r.json() if r.status_code == 200 else None
    except (requests.RequestException, ValueError):
        return None


def _age_days(iso: str | None, now: datetime) -> float | None:
    if not iso:
        return None
    try:
        return (now - datetime.fromisoformat(iso.replace("Z", "+00:00"))).total_seconds() / 86400
    except ValueError:
        return None


def check_repo(repo: str, token: str | None, s: dict = DEFAULTS,
               now: datetime | None = None) -> dict | None:
    """Facts about one repo, or None if it can't be read (deleted, private)."""
    now = now or datetime.now(timezone.utc)
    info = _get(f"repos/{repo}", token)
    if not info:
        return None
    owner = (info.get("owner") or {}).get("login", "")

    pvr = _get(f"repos/{repo}/private-vulnerability-reporting", token)

    advs = _get(f"repos/{repo}/security-advisories", token, per_page=100, state="published") or []
    reporters, credited = set(), 0
    for a in advs:
        age = _age_days(a.get("published_at"), now)
        if age is None or age > s["advisory_days"]:
            continue
        outside = {c["user"]["login"] for c in a.get("credits_detailed") or []
                   if c.get("user") and c["user"].get("login") != owner
                   and c.get("state", "accepted") == "accepted"}
        if outside:
            credited += 1
            reporters |= outside

    since = (now - timedelta(days=s["closed_days"])).strftime("%Y-%m-%dT%H:%M:%SZ")
    closed = _get(f"repos/{repo}/issues", token, state="closed", since=since,
                  per_page=100, sort="updated") or []
    # Distinct outside people whose issues/PRs were closed recently. Members,
    # collaborators, the owner and bots don't count. Neither does an author with
    # over half the items: that's usually a maintainer whose org membership is
    # private (shows as CONTRIBUTOR), not an outsider being answered.
    authors = [(i.get("user") or {}).get("login") for i in closed
               if i.get("author_association") not in _INSIDERS
               and (i.get("user") or {}).get("login") not in (owner, None)
               and not (i.get("user") or {}).get("login", "").endswith("[bot]")
               and (_age_days(i.get("closed_at"), now) or 1e9) <= s["closed_days"]]
    counts = Counter(authors)
    dominant = {a for a, n in counts.items() if len(authors) >= 5 and n * 2 > len(authors)}
    closed_recent = len(set(counts) - dominant)

    return {
        "repo": repo,
        "stars": info.get("stargazers_count", 0),
        "archived": bool(info.get("archived")),
        "pushed_days": round(_age_days(info.get("pushed_at"), now) or 1e9),
        "pvr": (pvr or {}).get("enabled"),          # True / False / None (unknown)
        "advisories_total": len(advs),              # all published advisories, any age
        "credited_advisories": credited,
        "reporters": sorted(reporters)[:5],
        "closed_recent": closed_recent,
    }


def verdict(f: dict, s: dict = DEFAULTS) -> tuple[str, list[str]]:
    """'home' / 'maybe' / 'away', with the reasons behind it."""
    why = []
    if f["archived"]:
        return "away", ["archived"]
    active = f["pushed_days"] <= s["active_days"]
    why.append(f"last push {f['pushed_days']}d ago" + ("" if active else " (inactive)"))
    if f.get("advisories_total") == 0:
        why.append("no advisory history (never reported here)")
    if f["credited_advisories"]:
        why.append(f"{f['credited_advisories']} advisory(ies) crediting outside reporters "
                   f"in the last year ({', '.join(f['reporters'])})")
    why.append({True: "private reporting ON", False: "private reporting off",
                None: "private reporting unknown"}[f["pvr"]])
    why.append(f"{f['closed_recent']} outside people answered (issue/PR closed) in {s['closed_days']}d")
    if f["stars"] > s["max_stars"]:
        why.append(f"large ({f['stars']} stars): likely well covered")
    if f["credited_advisories"] >= s["crowded_advisories"]:
        why.append("crowded: many researchers already here, duplicates likely")

    channel = bool(f["pvr"]) or f["credited_advisories"] > 0
    if active and channel and f["closed_recent"] >= 1:
        v = "home"
    elif active and (channel or f["closed_recent"] >= 1):
        v = "maybe"
    else:
        v = "away"
    return v, why


def rank_key(f: dict) -> tuple:
    """Home first; within that, small and not crowded first. A few credited
    advisories beats none (proven channel) and beats many (picked over)."""
    order = {"home": 0, "maybe": 1, "away": 2}[f["verdict"]]
    big = f["stars"] > DEFAULTS["max_stars"]
    crowded = f["credited_advisories"] >= DEFAULTS["crowded_advisories"]
    return (order, big, crowded, -min(f["credited_advisories"], 3), -bool(f["pvr"]),
            -f["closed_recent"], f["pushed_days"])


def candidates(cfg, days: int = 30, ai_only: bool = False) -> list[dict]:
    """Repos behind recent advisories (any CWE), one entry per repo, with the
    advisory ids and whether any looked AI/MCP-related."""
    items = advisories.fetch_recent(ecosystems=cfg.adv_ecosystems, cwes=[], days=days,
                                    token=cfg.github_token)
    by: dict[str, dict] = {}
    for i in items:
        repo = owner_repo(i)
        if not repo:
            continue
        ai = score.pre_score(i, cfg)["ai_related"]
        e = by.setdefault(repo, {"repo": repo, "ids": [], "ai": False})
        e["ids"].append(i["id"])
        e["ai"] = e["ai"] or ai
    out = list(by.values())
    return [c for c in out if c["ai"]] if ai_only else out


def topic_candidates(cfg, limit: int = 60, min_stars: int = 5, max_stars: int = 800,
                     pushed_days: int = 90) -> list[dict]:
    """Small, active MCP-server repos from the GitHub topic search (not from
    advisories), so repos with no advisory history can be considered."""
    since = (datetime.now(timezone.utc) - timedelta(days=pushed_days)).strftime("%Y-%m-%d")
    seen, out = set(), []
    for lang in ("Python", "TypeScript", "JavaScript", "Go"):
        q = (f"topic:mcp-server language:{lang} stars:{min_stars}..{max_stars} "
             f"pushed:>{since} fork:false archived:false")
        data = _get("search/repositories", cfg.github_token, q=q, sort="updated", per_page=limit)
        for it in (data or {}).get("items", []):
            name = it.get("full_name")
            if name and name not in seen:
                seen.add(name)
                out.append({"repo": name, "ids": [], "ai": True})
    return out


def run(cfg, repos: list[str] | None = None, days: int = 30, ai_only: bool = False,
        limit: int = 60, source: str = "advisories", max_advisories: int | None = None) -> list[dict]:
    if repos:
        cands = [{"repo": r, "ids": [], "ai": None} for r in repos]
    elif source == "topic":
        cands = topic_candidates(cfg, limit)
    else:
        cands = candidates(cfg, days, ai_only)
    cands = cands[:limit]
    out = []
    for c in cands:
        f = check_repo(c["repo"], cfg.github_token)
        if not f:
            continue
        if max_advisories is not None and f["advisories_total"] > max_advisories:
            continue
        f["verdict"], f["why"] = verdict(f)
        f["advisory_ids"], f["ai"] = c["ids"][:3], c["ai"]
        out.append(f)
    out.sort(key=rank_key)
    return out


def render(results: list[dict]) -> str:
    date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    n = {v: sum(1 for r in results if r["verdict"] == v) for v in ("home", "maybe", "away")}
    lines = [f"# Is anyone home? — {date}", "",
             f"{len(results)} repos checked: {n['home']} home, {n['maybe']} maybe, {n['away']} away.",
             "`home` = active, has a reporting channel that has worked (private reporting on, "
             "or a credited outside advisory), and closes outsiders' issues/PRs.", ""]
    for v in ("home", "maybe", "away"):
        rows = [r for r in results if r["verdict"] == v]
        if not rows:
            continue
        lines += [f"## {v} ({len(rows)})", ""]
        for r in rows:
            ai = " [AI/MCP]" if r.get("ai") else ""
            lines.append(f"- **{r['repo']}**{ai} ({r['stars']} stars) — {'; '.join(r['why'])}")
        lines.append("")
    return "\n".join(lines)
