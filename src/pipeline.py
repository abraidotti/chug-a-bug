"""The shared advisory pipeline: fetch -> score -> group per package -> enrich -> rank.

Used by both the `advisories` (print) and `digest` (write to the research
repo) commands so they always agree.
"""
from . import advisories, enrich, leftover, score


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
        kept = [
            score.apply_enrichment(
                i, cfg,
                enrich.fix_stats(i, cfg.github_token),
                enrich.repo_ai_markers(enrich.owner_repo(i), cfg.github_token),
                enrich.repo_info(enrich.owner_repo(i), cfg.github_token),
                enrich.package_history(i, cfg.github_token),
                leftover.leftover_check(i, cfg.github_token, enrich.owner_repo(i)),
            )
            for i in kept
        ]
        kept.sort(key=lambda i: i["score"], reverse=True)

    return {"days": days, "total": len(items), "all": all_scored,
            "kept": kept, "enriched": enriched}
