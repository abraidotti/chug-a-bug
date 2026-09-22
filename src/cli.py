"""chug-a-bug CLI: `pull` fetches+triages+stubs, `backlog` shows open leads."""
import argparse
import sys

from anthropic import Anthropic

from . import hacktivity, stub
from .backlog import print_backlog
from .classify import triage
from .config import load_config


def cmd_pull(args):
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

    backlog_p = sub.add_parser("backlog", help="Show ranked open leads")
    backlog_p.add_argument("--include-stale", action="store_true")
    backlog_p.set_defaults(func=cmd_backlog)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
