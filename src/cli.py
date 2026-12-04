"""chug-a-bug CLI: `pull` fetches+triages+stubs, `backlog` shows open leads."""
import argparse
import sys

from . import advisories, hacktivity, stub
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

    print(f"{len(items)} advisories in the last {days} days matching the filters.")
    for i in items:
        pkg = i["packages"][0] if i["packages"] else {}
        commits = f" fix-commits={len(i['fix_commits'])}" if i["fix_commits"] else ""
        print(
            f"  {i['id']:<18} {i['severity']:<8} {','.join(i['cwes']):<22} "
            f"{pkg.get('ecosystem', '?')}/{pkg.get('name', '?')}{commits}\n"
            f"    {i['title']}"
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
    adv_p.set_defaults(func=cmd_advisories)

    backlog_p = sub.add_parser("backlog", help="Show ranked open leads")
    backlog_p.add_argument("--include-stale", action="store_true")
    backlog_p.set_defaults(func=cmd_backlog)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
