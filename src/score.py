"""Heuristic scoring for advisory leads. No LLM involved.

Every point is explainable: each item gets a `reasons` list saying where its
score came from, so you can see why a lead ranks where it does and tune the
weights in config/filters.yaml (advisories.scoring).

Signals:
  - weakness clarity : how plain and repeatable the bug class is
  - freshness        : days since the advisory was published
  - ai_related       : AI/MCP keywords in the title, summary or package name
  - fix size         : a small fix diff means the pattern is easy to spot
  - ai_markers       : the repo has AI-assistant config files (CLAUDE.md,
                       AGENTS.md, .cursorrules, ...), a hint of AI-assisted code
"""
import re
from datetime import datetime, timezone

# Points for how clear and repeatable the bug class is. Anything on the CWE
# allowlist that isn't listed here gets DEFAULT_CWE_WEIGHT.
DEFAULT_CWE_WEIGHTS = {
    "CWE-22": 70, "CWE-78": 70, "CWE-89": 70,
    "CWE-190": 65, "CWE-918": 65, "CWE-20": 60, "CWE-502": 60,
    "CWE-639": 50, "CWE-285": 50, "CWE-287": 50, "CWE-306": 50,
    "CWE-862": 50, "CWE-863": 50,
    "CWE-400": 45, "CWE-770": 45,
}
DEFAULT_CWE_WEIGHT = 40

DEFAULTS = {
    "cwe_weights": DEFAULT_CWE_WEIGHTS,
    "fresh_days": 3, "fresh_points": 15,
    "recent_days": 14, "recent_points": 8,
    "ai_keyword_points": 20,
    "ai_marker_points": 15,
    # AI-config files are common in big, heavily audited projects too, so the
    # marker only counts in full for repos below this many stars.
    # Earlier advisories in the same package with the same weakness class.
    "repeat_one_points": 10,
    "repeat_many_points": 15,
    "ai_marker_full_below_stars": 5000,
    "ai_marker_points_large_repo": 5,
    # Repo size (stars): small = less picked over, huge = heavily audited.
    "small_repo": {"max_stars": 500, "points": 15},
    "mid_repo": {"max_stars": 5000, "points": 8},
    "huge_repo": {"min_stars": 20000, "points": -10},
    "small_fix": {"max_files": 2, "max_changes": 40, "points": 15},
    "medium_fix": {"max_files": 5, "max_changes": 100, "points": 8},
    "per_package_cap": 2,
}


def settings(cfg) -> dict:
    """Defaults overlaid with advisories.scoring from filters.yaml."""
    merged = {**DEFAULTS, **(getattr(cfg, "adv_scoring", None) or {})}
    return merged


def days_since(iso: str | None) -> int:
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return -1
    return (datetime.now(timezone.utc) - dt).days


def keyword_hit(text: str, keywords: list[str]) -> str | None:
    """First keyword found as a whole word (case-insensitive), else None.
    Word boundaries let 'MCP' match 'kicad-mcp-pro' but not 'mcpherson'."""
    for k in keywords:
        if re.search(rf"(?<![A-Za-z0-9]){re.escape(k)}(?![A-Za-z0-9])", text or "", re.IGNORECASE):
            return k
    return None


def pre_score(item: dict, cfg) -> dict:
    """Score from advisory data alone (no extra network calls)."""
    s = settings(cfg)
    reasons, score = [], 0

    weights = s["cwe_weights"]
    best_cwe = max(item["cwes"], key=lambda c: weights.get(c, DEFAULT_CWE_WEIGHT), default=None)
    if best_cwe:
        pts = weights.get(best_cwe, DEFAULT_CWE_WEIGHT)
        score += pts
        reasons.append(f"{best_cwe} +{pts}")

    d = days_since(item.get("disclosed_at"))
    if 0 <= d <= s["fresh_days"]:
        score += s["fresh_points"]
        reasons.append(f"fresh ({d}d) +{s['fresh_points']}")
    elif 0 <= d <= s["recent_days"]:
        score += s["recent_points"]
        reasons.append(f"recent ({d}d) +{s['recent_points']}")

    pkg_names = " ".join(p.get("name") or "" for p in item.get("packages", []))
    hit = keyword_hit(f"{item.get('title', '')} {item.get('summary', '')[:1500]} {pkg_names}",
                      cfg.ai_target_keywords)
    item["ai_related"] = bool(hit)
    if hit:
        score += s["ai_keyword_points"]
        reasons.append(f"AI/MCP keyword '{hit}' +{s['ai_keyword_points']}")

    return {**item, "score": score, "reasons": reasons}


def apply_enrichment(item: dict, cfg, fix: dict | None, markers: list[str] | None,
                     info: dict | None = None, history: dict | None = None) -> dict:
    """Add repo-size, fix-size, AI-marker and repeat-advisory points."""
    s = settings(cfg)
    score, reasons = item["score"], list(item["reasons"])
    stars = info["stars"] if info else None

    if stars is not None:
        for tier, label in (("small_repo", "small repo"), ("mid_repo", "mid-size repo")):
            if stars < s[tier]["max_stars"]:
                score += s[tier]["points"]
                reasons.append(f"{label} ({stars} stars) {s[tier]['points']:+d}")
                break
        else:
            if stars >= s["huge_repo"]["min_stars"]:
                score += s["huge_repo"]["points"]
                reasons.append(f"very large repo ({stars} stars) {s['huge_repo']['points']:+d}")

    if fix:
        for tier, label in (("small_fix", "small fix"), ("medium_fix", "modest fix")):
            t = s[tier]
            if fix["files"] <= t["max_files"] and fix["changes"] <= t["max_changes"]:
                score += t["points"]
                reasons.append(f"{label} ({fix['files']} files, {fix['changes']} lines) +{t['points']}")
                break

    if history and history.get("same_cwe"):
        n = history["same_cwe"]
        pts = s["repeat_many_points"] if n >= 2 else s["repeat_one_points"]
        score += pts
        reasons.append(f"repeat: {n} earlier {history['cwe']} advisor{'y' if n == 1 else 'ies'} "
                       f"in this package +{pts}")

    if markers:
        large = stars is not None and stars >= s["ai_marker_full_below_stars"]
        pts = s["ai_marker_points_large_repo"] if large else s["ai_marker_points"]
        score += pts
        reasons.append(f"AI config in repo ({', '.join(markers)}) +{pts}")

    return {**item, "score": score, "reasons": reasons, "fix_stats": fix,
            "ai_markers": markers or [], "repo_info": info, "history": history}


def group_by_package(items: list[dict], cap: int) -> list[dict]:
    """Keep the top `cap` items per package. The rest are counted in
    `more_in_package` on each kept item of that package, so one busy project (Istio, say)
    can't flood the list. Items must be sorted best-first."""
    kept, counts, dropped = [], {}, {}
    for it in items:
        key = it["packages"][0]["name"] if it.get("packages") else it["id"]
        counts[key] = counts.get(key, 0) + 1
        if counts[key] <= cap:
            kept.append(it)
            it["_pkg_key"] = key
        else:
            dropped[key] = dropped.get(key, 0) + 1
    for it in kept:
        it["more_in_package"] = dropped.get(it.pop("_pkg_key"), 0)
    return kept
