"""chug-a-bug CLI.

  advisories  rank this week's GitHub advisories (prints; writes nothing)
  digest      same ranking, then write lead stubs + snapshot into the research
              repo and produce the weekly digest and per-lead issue texts
  set-status  set a lead's status (used when you label an issue)
  sync-verdicts  drop NO-GO leads and plan the issues for GO / MAYBE ones
  pull        (older) HackerOne Hacktivity triage with the Anthropic API
  backlog     show ranked open leads
  watch       rank new commits in watched repos for review before others sweep them
  backtest    check the watch ranking against commits that introduced known bugs
  homes       is anyone home? rank repos by whether a private report would be answered
  probe       scan small MCP-server repos for the SSRF idiom (primary discovery)
"""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import advisories, hacktivity, leads, pipeline, stub
from .backlog import print_backlog
from .config import load_config


def _run_pipeline(cfg, args):
    try:
        return pipeline.run(cfg, days=args.days, enrich_on=not args.no_enrich)
    except advisories.AdvisoryError as e:
        print(f"Fetch failed: {e}", file=sys.stderr)
        sys.exit(1)


def cmd_advisories(args):
    """Fetch and print ranked advisories. Needs no Anthropic key or research repo."""
    cfg = load_config(require_key=False, require_research_repo=False)
    result = _run_pipeline(cfg, args)
    kept = result["kept"]
    note = "" if result["enriched"] else " (not enriched: no GITHUB_TOKEN or --no-enrich)"
    print(f"{result['total']} advisories in the last {result['days']} days matched; "
          f"{len(kept)} shown after grouping{note}.")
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


def cmd_digest(args):
    """Write new lead stubs and a snapshot into the research repo, and emit the
    digest + per-lead issue texts into --out. With --dry-run, the research repo
    is not touched."""
    cfg = load_config(require_key=False, require_research_repo=False)
    root = Path(args.research_path or cfg.research_repo_path or "")
    if not str(root) or not root.exists():
        print("Research repo not found: pass --research-path or set RESEARCH_REPO_PATH.",
              file=sys.stderr)
        sys.exit(1)

    result = _run_pipeline(cfg, args)
    date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    dg = cfg.digest

    new_leads = [i for i in result["kept"] if not leads.already_exists(root, i)][: dg["top_n"]]
    issue_leads = new_leads[: dg["issue_leads"]]

    rel_paths = {}
    for i in new_leads:
        rel_paths[i["id"]] = (leads.rel_lead_path(root, i) if args.dry_run
                              else leads.write_lead(root, i))
    if not args.dry_run:
        leads.write_snapshot(root, result["all"], date)

    prev = leads.previous_snapshot(root, date)
    stale = leads.stale_watch_leads(root, dg["stale_watch_days"])
    digest_md = leads.build_digest(date, result, new_leads, prev, stale)
    issues = [leads.build_issue(i, rel_paths[i["id"]], args.repo_url) for i in issue_leads]

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "digest.md").write_text(digest_md, encoding="utf-8")
    (out / "issues.json").write_text(json.dumps(issues, indent=1), encoding="utf-8")
    print(digest_md)
    print(f"{'DRY RUN: ' if args.dry_run else ''}{len(new_leads)} new leads, "
          f"{len(issues)} issues prepared, output in {out}/")


def cmd_set_status(args):
    cfg = load_config(require_key=False, require_research_repo=False)
    root = Path(args.research_path or cfg.research_repo_path or "")
    try:
        old = leads.set_status(root, args.lead_path, args.status)
    except (ValueError, FileNotFoundError) as e:
        print(f"set-status failed: {e}", file=sys.stderr)
        sys.exit(1)
    print(f"{args.lead_path}: {old} -> {args.status}")


def cmd_sync_verdicts(args):
    """Drop NO-GO leads and write the issue changes (open/edit/close) to --out."""
    from . import verdicts
    cfg = load_config(require_key=False, require_research_repo=False)
    root = Path(args.research_path or cfg.research_repo_path or "")
    if not (root / "targets").is_dir():
        print("Research repo not found: pass --research-path or set RESEARCH_REPO_PATH.", file=sys.stderr)
        sys.exit(1)
    issues = json.loads(Path(args.issues).read_text(encoding="utf-8"))
    plan = verdicts.sync(root, issues, args.repo_url, dry_run=args.dry_run)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "verdicts.json").write_text(json.dumps(plan, indent=1), encoding="utf-8")
    print(verdicts.render(plan))


def cmd_outcomes(args):
    """Tally researched-lead verdicts per scoring signal."""
    from . import outcomes
    cfg = load_config(require_key=False, require_research_repo=False)
    root = Path(args.research_path or cfg.research_repo_path or "")
    if not str(root) or not root.exists():
        print("Research repo not found: pass --research-path or set RESEARCH_REPO_PATH.", file=sys.stderr)
        sys.exit(1)
    print(outcomes.render(outcomes.tally(root)))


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
        if not stub.already_exists(cfg, i.get("program_handle") or "unknown-program", i["id"])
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


def cmd_homes(args):
    """Rank repos (from recent advisories, or --repo) by maintainer responsiveness."""
    from . import homes
    cfg = load_config(require_key=False, require_research_repo=False)
    if not cfg.github_token:
        print("homes needs GITHUB_TOKEN (several API calls per repo).", file=sys.stderr)
        sys.exit(1)
    try:
        results = homes.run(cfg, repos=args.repo, days=args.days, ai_only=args.ai,
                            limit=args.limit, source=args.source, max_advisories=args.max_advisories)
    except advisories.AdvisoryError as e:
        print(f"Fetch failed: {e}", file=sys.stderr)
        sys.exit(1)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "homes.md").write_text(homes.render(results), encoding="utf-8")
    (out / "homes.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
    n = {v: sum(1 for r in results if r["verdict"] == v) for v in ("home", "maybe", "away")}
    print(f"{len(results)} repos: {n['home']} home, {n['maybe']} maybe, {n['away']} away. "
          f"Report: {out / 'homes.md'}")


def cmd_watch(args):
    """Rank new commits in watched repos. Writes leads only without --dry-run."""
    from . import watch
    cfg = load_config(require_key=False, require_research_repo=False)
    root = Path(args.research_path or cfg.research_repo_path or "")
    if not str(root) or not root.exists():
        print("Research repo not found: pass --research-path or set RESEARCH_REPO_PATH.", file=sys.stderr)
        sys.exit(1)
    try:
        repos = watch.load_watchlist(Path(args.watchlist or root / "watchlist.yaml"))
    except (OSError, ValueError) as e:
        print(f"Watchlist problem: {e}", file=sys.stderr)
        sys.exit(1)
    result = watch.run(root, repos, days=args.days, top=args.top, per_repo=args.per_repo, dry_run=args.dry_run)
    md = watch.render(result, args.days)
    issues = [watch.build_issue(c, args.repo_url) for c in result["picked"]]
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "watch.md").write_text(md, encoding="utf-8")
    (out / "issues.json").write_text(json.dumps(issues, indent=1), encoding="utf-8")
    print(md)


def cmd_backtest(args):
    """Trace new cases if there are any, then score watch against the traced ones."""
    from . import backtest
    cfg = load_config(require_key=False, require_research_repo=False)
    root = Path(args.research_path or cfg.research_repo_path or "")
    if not (root / "snapshots").is_dir():
        print("Research repo not found: pass --research-path or set RESEARCH_REPO_PATH.", file=sys.stderr)
        sys.exit(1)
    before = json.loads(Path(args.compare).read_text(encoding="utf-8")) if args.compare else None
    cases_file = root / "benchmark" / "cases.json"
    cases = json.loads(cases_file.read_text(encoding="utf-8")) if cases_file.exists() else []
    todo = [] if args.no_trace else backtest.new_cases(root / "snapshots", {c["id"] for c in cases})
    cases += todo
    if args.retrace:
        todo = cases
    if todo:
        if not cfg.github_token:
            print("Tracing needs GITHUB_TOKEN (one API call per repo). Use --no-trace to skip it.", file=sys.stderr)
            sys.exit(1)
        print(f"Tracing {len(todo)} case(s); this clones their repos and takes minutes...", file=sys.stderr)
        backtest.trace_all(todo, Path(args.cache), cfg.github_token, max_mb=args.max_mb)
        cases_file.parent.mkdir(exist_ok=True)
        cases_file.write_text(json.dumps(cases, indent=1) + "\n", encoding="utf-8")
    split = "holdout" if args.holdout else "tune"
    rows = backtest.replay([c for c in cases if c["split"] == split], Path(args.cache))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / f"backtest-{split}.json").write_text(json.dumps(rows, indent=1), encoding="utf-8")
    print(backtest.render(rows, cases, split, before))


def cmd_probe(args):
    """Clone ~N small MCP servers read-only and list SSRF-shaped lines to read."""
    from . import probe
    cfg = load_config(require_key=False, require_research_repo=False)
    semgrep = None if args.regex_only else probe.find_semgrep()
    if not semgrep and not args.regex_only:
        print("semgrep not found (pip install semgrep, or set SEMGREP_BIN); "
              "falling back to the regex scan.", file=sys.stderr)
    results = probe.run(cfg.github_token, n=args.n, semgrep=semgrep, min_stars=args.min_stars,
                        max_stars=args.max_stars, pushed_days=args.pushed_days)
    md = probe.render(results)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "probe.md").write_text(md, encoding="utf-8")
    (out / "probe.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
    hit = sum(1 for r in results if r["hits"])
    print(f"{len(results)} repos scanned, {hit} with candidate lines. Report: {out / 'probe.md'}")


def cmd_backlog(args):
    # Reads lead.md files only; no Anthropic key needed.
    cfg = load_config(require_key=False)
    print_backlog(cfg, include_stale=args.include_stale)


def _add_pipeline_args(p):
    p.add_argument("--days", type=int, default=None, help="Look-back window (default: config)")
    p.add_argument("--no-enrich", action="store_true", help="Skip fix-size, repo-size, AI-marker, history and leftover lookups")


def main():
    # A Windows console (cp1252) can't encode emoji such as the backlog's 🟢;
    # print a replacement character instead of crashing.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(prog="chug-a-bug")
    sub = parser.add_subparsers(dest="command", required=True)

    pull_p = sub.add_parser("pull", help="Fetch, triage, and stub new leads (HackerOne, needs API key)")
    pull_p.add_argument("--size", type=int, default=50, help="How many recent items to fetch")
    pull_p.set_defaults(func=cmd_pull)

    adv_p = sub.add_parser("advisories", help="Rank recent GitHub advisories (prints only)")
    _add_pipeline_args(adv_p)
    adv_p.add_argument("--top", type=int, default=25, help="How many ranked leads to print")
    adv_p.set_defaults(func=cmd_advisories)

    dg_p = sub.add_parser("digest", help="Write lead stubs + snapshot and build the weekly digest")
    _add_pipeline_args(dg_p)
    dg_p.add_argument("--research-path", default=None, help="Path to the research repo checkout")
    dg_p.add_argument("--out", default="out", help="Directory for digest.md and issues.json")
    dg_p.add_argument("--repo-url", default=None, help="Research repo URL, for links in issues")
    dg_p.add_argument("--dry-run", action="store_true", help="Don't write into the research repo")
    dg_p.set_defaults(func=cmd_digest)

    st_p = sub.add_parser("set-status", help="Set a lead's status (new/watch/pursue/dropped/reported/stale)")
    st_p.add_argument("--research-path", default=None)
    st_p.add_argument("--lead-path", required=True, help="e.g. targets/pip__foo/CVE-2026-1")
    st_p.add_argument("--status", required=True)
    st_p.set_defaults(func=cmd_set_status)

    sv_p = sub.add_parser("sync-verdicts", help="Drop NO-GO leads; plan issues for GO / MAYBE leads")
    sv_p.add_argument("--research-path", default=None)
    sv_p.add_argument("--issues", required=True,
                      help="JSON from: gh issue list --label lead --state all --json number,state,title,body")
    sv_p.add_argument("--repo-url", default=None, help="Research repo URL, for links in issues")
    sv_p.add_argument("--out", default="out", help="Directory for verdicts.json")
    sv_p.add_argument("--dry-run", action="store_true", help="Don't change any lead.md")
    sv_p.set_defaults(func=cmd_sync_verdicts)

    oc_p = sub.add_parser("outcomes", help="Which scoring signals, lanes and bug patterns predicted GO / NO-GO verdicts")
    oc_p.add_argument("--research-path", default=None)
    oc_p.set_defaults(func=cmd_outcomes)

    ho_p = sub.add_parser("homes", help="Is anyone home? Rank repos by maintainer responsiveness")
    ho_p.add_argument("--repo", action="append", help="owner/name to check (repeatable); default: repos behind recent advisories")
    ho_p.add_argument("--days", type=int, default=30, help="Advisory look-back for candidates")
    ho_p.add_argument("--ai", action="store_true", help="Only AI/MCP-related candidates (advisory source)")
    ho_p.add_argument("--source", choices=["advisories", "topic"], default="advisories",
                      help="Candidate source: repos behind recent advisories, or the MCP topic search")
    ho_p.add_argument("--max-advisories", type=int, default=None,
                      help="Drop repos with more than this many published advisories (e.g. 0 for never-reported)")
    ho_p.add_argument("--limit", type=int, default=60, help="Max repos to check")
    ho_p.add_argument("--out", default="out")
    ho_p.set_defaults(func=cmd_homes)
    wa_p = sub.add_parser("watch", help="Rank new commits in watched repos")
    wa_p.add_argument("--research-path", default=None)
    wa_p.add_argument("--watchlist", default=None, help="Default: watchlist.yaml in the research repo")
    wa_p.add_argument("--days", type=int, default=7)
    wa_p.add_argument("--top", type=int, default=5)
    wa_p.add_argument("--per-repo", type=int, default=2)
    wa_p.add_argument("--repo-url", default=None, help="Research repo URL, for links in issues")
    wa_p.add_argument("--out", default="out")
    wa_p.add_argument("--dry-run", action="store_true", help="Don't write leads or state")
    wa_p.set_defaults(func=cmd_watch)

    bt_p = sub.add_parser("backtest", help="Check the watch ranking against commits that introduced known bugs")
    bt_p.add_argument("--research-path", default=None)
    bt_p.add_argument("--cache", default=str(Path.home() / ".cache" / "chug-a-bug" / "backtest"),
                      help="Where each week's commits are kept (other projects' code: keep it out of git)")
    bt_p.add_argument("--compare", default=None, help="An earlier backtest-*.json, to list cases gained and lost")
    bt_p.add_argument("--holdout", action="store_true", help="Score the held-out cases. Final checks only")
    bt_p.add_argument("--no-trace", action="store_true", help="Skip advisories that aren't cases yet")
    bt_p.add_argument("--retrace", action="store_true", help="Trace every case again (e.g. after losing the cache)")
    bt_p.add_argument("--max-mb", type=int, default=80, help="Skip repos bigger than this")
    bt_p.add_argument("--out", default="out")
    bt_p.set_defaults(func=cmd_backtest)

    pr_p = sub.add_parser("probe", help="Scan small MCP-server repos for the SSRF idiom")
    pr_p.add_argument("-n", type=int, default=30, help="How many repos to scan")
    pr_p.add_argument("--min-stars", type=int, default=10)
    pr_p.add_argument("--max-stars", type=int, default=800)
    pr_p.add_argument("--pushed-days", type=int, default=60, help="Pushed within this many days")
    pr_p.add_argument("--regex-only", action="store_true",
                      help="Skip Semgrep taint tracking; use the line regex")
    pr_p.add_argument("--out", default="out")
    pr_p.set_defaults(func=cmd_probe)

    backlog_p = sub.add_parser("backlog", help="Show ranked open leads")
    backlog_p.add_argument("--include-stale", action="store_true")
    backlog_p.set_defaults(func=cmd_backlog)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
