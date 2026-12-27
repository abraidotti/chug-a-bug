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
  - partial fix      : the advisory says the fix was incomplete or a bypass
  - leftover check   : the shape of code the fix removed still appears at HEAD
                       (src/leftover.py); a clean scan lowers the score
  - repeat / crowded : older same-weakness advisories in the package raise the
                       score; a burst of advisories or one researcher sweeping
                       the project lowers it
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
    "CWE-400": 35, "CWE-770": 35,  # DoS: crowded, often out of scope (method review 2026-12-27)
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
    # Older advisories (beyond the burst window) in the same package with the
    # same weakness class: the mistake may be fixed in one place only.
    "repeat_one_points": 10,
    "repeat_many_points": 15,
    # A burst of advisories around this one means the project is being swept.
    "crowded_two_points": -10, "crowded_many_points": -20,
    "swept_by_points": -10,
    # The advisory text itself says the fix was incomplete or got bypassed.
    "partial_fix_points": 20,
    # Leftover check: lines at HEAD with the shape of what the fix removed.
    "leftover_few_points": 20, "leftover_many_points": 30, "leftover_none_points": -10,
    "ai_marker_full_below_stars": 5000,
    "ai_marker_points_large_repo": 5,
    # Repo size (stars): small = less picked over, huge = heavily audited.
    "small_repo": {"max_stars": 500, "points": 15},
    "mid_repo": {"max_stars": 5000, "points": 8},
    "huge_repo": {"min_stars": 20000, "points": -10},
    "small_fix": {"max_files": 2, "max_changes": 40, "points": 15},
    "medium_fix": {"max_files": 5, "max_changes": 100, "points": 8},
    # Fix shape (see enrich.shape_facts). Independent of fix size: it asks what
    # KIND of fix it was. A narrow in-place check suggests the maintainer did
    # not look around (leftover plausible, bonus); a fix that adds or reroutes
    # through a guard was itself the sweep (leftover unlikely, penalty).
    # Weights are a starting guess -- let `outcomes` calibrate them once some
    # GO/MAYBE verdicts exist to contrast against.
    # local_check_points_dos: a reduced bonus for resource-exhaustion CWEs. A
    # DoS fix almost always "adds a bound", so `adds_check` fires trivially and
    # local_check barely discriminates there -- so it earns far less than a
    # local check on, say, an SSRF or path-traversal fix.
    "fix_shape": {"local_check_points": 15, "local_check_points_dos": 5,
                  "centralized_points": -20,
                  "dos_cwes": ["CWE-400", "CWE-770", "CWE-1333"],
                  "max_src_files_local": 2, "many_src_files": 4},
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


_PARTIAL_FIX = re.compile(
    r"incomplete (?:fix|patch|mitigation)|insufficient (?:fix|patch)|"
    r"(?:fix|patch)(?: for [^.;]{1,40}?)? (?:was |is )?(?:incomplete|insufficient|bypassable|bypassed)|"
    r"bypass(?:es|ed)? (?:of |for )?(?:the )?(?:fix|patch|mitigation|CVE-|GHSA-)|"
    r"(?:fix|patch) bypass|variant of (?:CVE-|GHSA-)|"
    r"(?:previous|earlier|prior) (?:fix|patch)|incorrectly fixed|"
    r"follow-?up (?:to|fix for) (?:CVE-|GHSA-)",
    re.IGNORECASE)


def partial_fix_hit(item: dict) -> str | None:
    m = _PARTIAL_FIX.search(f"{item.get('title', '')} {item.get('summary', '')}")
    return m.group(0) if m else None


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

    pf = partial_fix_hit(item)
    if pf:
        score += s["partial_fix_points"]
        reasons.append(f"possible incomplete fix ('{pf}') +{s['partial_fix_points']}")

    return {**item, "score": score, "reasons": reasons}


def classify_fix_shape(fix: dict | None, s: dict) -> str | None:
    """'local_check' (narrow in-place fix, leftover plausible), 'centralized'
    (a guard added or rerouted through, leftover unlikely), 'neutral', or None
    when the fix commit carried no shape facts.

    'centralized' wins over 'local_check': a fix that reroutes into a guard
    often also adds an `if`, but the reroute is what makes it a sweep."""
    if not fix or "src_files" not in fix:
        return None
    c = s["fix_shape"]
    if fix.get("new_guard_file") or fix.get("routes_to_guard") or fix["src_files"] >= c["many_src_files"]:
        return "centralized"
    if (0 < fix["src_files"] <= c["max_src_files_local"]
            and not fix.get("added_src_files") and fix.get("adds_check")):
        return "local_check"
    return "neutral"


def apply_enrichment(item: dict, cfg, fix: dict | None, markers: list[str] | None,
                     info: dict | None = None, history: dict | None = None,
                     leftover: dict | None = None) -> dict:
    """Add repo-size, fix-size, AI-marker, repeat/crowded and leftover points."""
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

    # When the linked fix commit is for a DIFFERENT advisory, every fix-derived
    # signal (fix size, fix shape, leftover scan) was computed from an unrelated
    # diff, so skip all three rather than score off noise.
    mislinked = bool(fix and fix.get("fix_commit_mismatch"))
    if mislinked:
        others = ", ".join(fix.get("commit_other_ids") or []) or "another advisory"
        reasons.append(f"fix commit may be mislinked (cites {others}); "
                       f"fix-size/shape/leftover signals skipped")

    if fix and not mislinked:
        for tier, label in (("small_fix", "small fix"), ("medium_fix", "modest fix")):
            t = s[tier]
            if fix["files"] <= t["max_files"] and fix["changes"] <= t["max_changes"]:
                score += t["points"]
                reasons.append(f"{label} ({fix['files']} files, {fix['changes']} lines) +{t['points']}")
                break

    shape = None if mislinked else classify_fix_shape(fix, s)
    if shape == "local_check":
        # A DoS/resource-exhaustion fix nearly always adds a bound, so a local
        # check fires trivially and is worth less. Distinct wording keeps the
        # two cases as separate signals in the `outcomes` tally.
        dos = bool(set(item.get("cwes") or []) & set(s["fix_shape"]["dos_cwes"]))
        if dos:
            pts = s["fix_shape"]["local_check_points_dos"]
            reasons.append(f"local in-place DoS-bound check, no new guard file +{pts}")
        else:
            pts = s["fix_shape"]["local_check_points"]
            reasons.append(f"local in-place check, no new guard file +{pts}")
        score += pts
    elif shape == "centralized":
        pts = s["fix_shape"]["centralized_points"]
        score += pts
        reasons.append(f"centralized fix (guard added or rerouted through) {pts:+d}")

    if history and history.get("same_cwe"):
        n = history["same_cwe"]
        pts = s["repeat_many_points"] if n >= 2 else s["repeat_one_points"]
        score += pts
        reasons.append(f"repeat: {n} earlier {history['cwe']} advisor{'y' if n == 1 else 'ies'} "
                       f"in this package +{pts}")

    if history:
        n = history.get("recent", 0)
        if n >= 2:
            pts = s["crowded_many_points"] if n >= 3 else s["crowded_two_points"]
            score += pts
            reasons.append(f"crowded: {n} other advisories within 30 days {pts:+d}")
        if history.get("swept_count", 0) >= 2:
            score += s["swept_by_points"]
            reasons.append(f"already swept by {history['swept_by']} "
                           f"({history['swept_count']} others) {s['swept_by_points']:+d}")

    if leftover and not mislinked:
        n = leftover["hits"]
        if n >= 3:
            pts, label = s["leftover_many_points"], f"{n} lines at HEAD match what the fix removed"
        elif n >= 1:
            pts, label = s["leftover_few_points"], f"{n} line{'s' if n > 1 else ''} at HEAD match what the fix removed"
        else:
            pts, label = s["leftover_none_points"], "no line at HEAD matches what the fix removed"
        score += pts
        reasons.append(f"leftover check: {label} {pts:+d}")

    if markers:
        large = stars is not None and stars >= s["ai_marker_full_below_stars"]
        pts = s["ai_marker_points_large_repo"] if large else s["ai_marker_points"]
        score += pts
        reasons.append(f"AI config in repo ({', '.join(markers)}) +{pts}")

    return {**item, "score": score, "reasons": reasons, "fix_stats": fix,
            "fix_shape": shape, "ai_markers": markers or [], "repo_info": info,
            "history": history, "leftover": leftover}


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
