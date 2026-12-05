"""chug-a-bug CLI: `pull` fetches+triages+stubs, `backlog` shows open leads."""
import argparse
import sys

from . import advisories, enrich, hacktivity, score, stub
from .backlog import print_backlog
from .config import load_config


def cmd_advisories(args):
    """Fetch and print recent advisories. Needs no Anthropic key or research repo."""
    cfg = load_config(require_key=False, require_research_repo=False)
    days = args.days or cfg.adv_lookback_days
    try:
        items = advisories.fetch_recent(
            ecosystems=cfg.adv_ecosystems,
            cwes=cfg.adv_cwe_allowlist,
            days=days,
            severities=cfg.adv_severities or None,
            token=cfg.github_token,
        )
    except advisories.AdvisoryError as e:
        print(f"Fetch failed: {e}", file=sys.stderr)
        sys.exit(1)

    total = len(items)

    # 1. Score from advisory data alone, then keep the top few per package so
    #    one busy project can't flood the list.
    scored = sorted((score.pre_score(i, cfg) for i in items),
                    key=lambda i: i["score"], reverse=True)
    cap = score.settings(cfg)["per_package_cap"]
    kept = score.group_by_package(scored, cap)

    # 2. Enrich only the survivors (extra API calls), and only with a token.
    enriched_note = ""
    if cfg.github_token and not args.no_enrich:
        kept = [
            score.apply_enrichment(
                i, cfg,
                enrich.fix_stats(i, cfg.github_token),
                enrich.repo_ai_markers(enrich.owner_repo(i), cfg.github_token),
                enrich.repo_info(enrich.owner_repo(i), cfg.github_token),
            )
            for i in kept
        ]
        kept.sort(key=lambda i: i["score"], reverse=True)
    else:
        enriched_note = " (not enriched: no GITHUB_TOKEN or --no-enrich)"

    print(f"{total} advisories in the last {days} days matched; "
          f"{len(kept)} shown after grouping{enriched_note}.")
    for rank, i in enumerate(kept[: args.top], 1):
        pkg = i["packages"][0] if i["packages"] else {}
        more = f"  (+{i['more_in_package']} more in this package)" if i.get("more_in_package") else ""
        ai = " [AI/MCP]" if i.get("ai_related") else ""
        print(
            f"{rank:>3}. score={i['score']:<4} {i['id']:<18} {i['severity']:<8} "
            f"{pkg.get('ecosystem', '?')}/{pkg.get('name', '?')}{ai}{more}\n"
            f"     {i['title']}\n"
            f"     why: {'; '.join(i['reasons'])}"
        )


def cmd_pull(args):
    # Imported here so commands that don't use the Anthropic API (advisories,
    # backlog) still run without the `anthropic` package or an API key.
    from anthropic import Anthropic
    from .classify import triage

    cfg = load_config()
    client = Anthropic(api_key=cfg.anthropic_api_key)

    print("Fetching recent disclosed reports...")
    try:
        items = hacktivity.fetch_recent(size=args.size)
    except hacktivity.HacktivityError as e:
        print(f"Fetch failed: {e}", file=sys.stderr)
        sys.exit(1)

    new_items = [
        i for i in items
        if not stub.already_exists(cfg, i.get("program_handle", "unknown-program"), i["id"])
    ]
    print(f"{len(items)} fetched, {len(new_items)} not already stubbed.")

    if not new_items:
        return

    print("Gating and scoring...")
    results = triage(new_items, cfg, client)
    print(f"{len(results)} passed the weakness/severity gate.")

    for item in results:
        path = stub.write_stub(item, cfg)
        tag = " [AI/MCP]" if item["ai_related"] else ""
        print(f"  + score={item['score']:<4} {item['title']}{tag}\n    -> {path}")


def cmd_backlog(args):
    cfg = load_config()
    print_backlog(cfg, include_stale=args.include_stale)


def main():
    parser = argparse.ArgumentParser(prog="chug-a-bug")
    sub = parser.add_subparsers(dest="command", required=True)

    pull_p = sub.add_parser("pull", help="Fetch, triage, and stub new leads")
    pull_p.add_argument("--size", type=int, default=50, help="How many recent items to fetch")
    pull_p.set_defaults(func=cmd_pull)

    adv_p = sub.add_parser("advisories", help="Fetch recent GitHub advisories matching the filters")
    adv_p.add_argument("--days", type=int, default=None, help="Look-back window (default: config)")
    adv_p.add_argument("--top", type=int, default=25, help="How many ranked leads to print")
    adv_p.add_argument("--no-enrich", action="store_true", help="Skip fix-size and AI-marker lookups")
    adv_p.set_defaults(func=cmd_advisories)

    backlog_p = sub.add_parser("backlog", help="Show ranked open leads")
    backlog_p.add_argument("--include-stale", action="store_true")
    backlog_p.set_defaults(func=cmd_backlog)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
