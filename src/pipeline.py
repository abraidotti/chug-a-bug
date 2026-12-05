"""The shared advisory pipeline: fetch -> score -> group per package -> enrich -> rank.

Used by both the `advisories` (print) and `digest` (write to the research
repo) commands so they always agree.
"""
from . import advisories, enrich, leftover, score


def _enrich_one(item: dict, cfg) -> dict:
    """Enrich one lead. The fix commit is fetched first: if it is mislinked
    (for a different advisory), the leftover scan would clone and grep against
    an unrelated diff, so skip it -- saving a clone and the noise."""
    repo = enrich.owner_repo(item)
    fix = enrich.fix_stats(item, cfg.github_token)
    mislinked = bool(fix and fix.get("fix_commit_mismatch"))
    lo = None if mislinked else leftover.leftover_check(item, cfg.github_token, repo)
    return score.apply_enrichment(
        item, cfg, fix,
        enrich.repo_ai_markers(repo, cfg.github_token),
        enrich.repo_info(repo, cfg.github_token),
        enrich.package_history(item, cfg.github_token),
        lo,
    )


def run(cfg, days: int | None = None, enrich_on: bool = True) -> dict:
    """Run the pipeline. Raises advisories.AdvisoryError if the fetch fails.

    Returns:
      days     look-back window used
      total    advisories that matched the API filters
      all      every matched advisory, pre-scored, best first (for snapshots)
      kept     top leads per package, enriched when a token is available
      enriched whether the enrichment lookups ran
    """
    days = days or cfg.adv_lookback_days
    items = advisories.fetch_recent(
        ecosystems=cfg.adv_ecosystems,
        cwes=cfg.adv_cwe_allowlist,
        days=days,
        severities=cfg.adv_severities or None,
        token=cfg.github_token,
    )

    all_scored = sorted((score.pre_score(i, cfg) for i in items),
                        key=lambda i: i["score"], reverse=True)
    cap = score.settings(cfg)["per_package_cap"]
    # group_by_package annotates items, so give it copies.
    kept = score.group_by_package([dict(i) for i in all_scored], cap)

    enriched = bool(cfg.github_token) and enrich_on
    if enriched:
        kept = [_enrich_one(i, cfg) for i in kept]
        kept.sort(key=lambda i: i["score"], reverse=True)

    return {"days": days, "total": len(items), "all": all_scored,
            "kept": kept, "enriched": enriched}
