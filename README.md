# chug-a-bug

A small toolkit for finding real, reportable security bugs in lower-profile
open-source projects — and an honest log of what has and hasn't worked.

It doesn't find bugs on its own. It narrows down **where to look** and
**who will listen**, then hands a short list to a human (plus Claude) for a
careful read. Every report is verified and submitted by hand, privately.

Findings, notes and verdicts live in a separate private research repo. This
repo only ever holds the tool: no findings, no target-specific notes.

---

## The path so far

Each phase started from a reasonable bet, ran into a wall, and taught us
something the next phase is built on. Totals so far: **16 leads researched,
15 NO-GO, 1 MAYBE** (a new-code lead that reproduced locally once; not yet reported). All 11 advisory leads were NO-GO.

### 1. Rank fresh advisories for leftover variants (`advisories`, `digest`)

**The bet:** when a project fixes a bug, the same mistake often survives
elsewhere in its code. So pull fresh GitHub advisories, rank them, and hunt
for the unfixed sibling.

**What we built:** a ranked weekly digest with explainable scores: CWE
weights, freshness, AI/MCP keywords, repo size, a **leftover check** (shallow
clone, then look for the shape of the code the fix removed), **fix shape**
(narrow in-place check vs. a new central guard), a **mislinked-commit guard**,
and penalties for packages that are already crowded with reports.

**What happened:** 8 advisory leads researched, 8 NO-GO.

**The lesson — adverse selection.** A published advisory usually means the
maintainer has already swept the bug class. When the fix routes everything
through a new guard, *the fix is the sweep*. The scoring work taught the
ranker what *not* to trust, but it can't produce a GO from a feed that is
already picked over.

### 2. Scan for a bug idiom directly (`probe`)

**The bet:** skip advisories and look for bugs nobody has reported yet. Take
one high-value idiom in MCP servers — a tool argument reaching a server-side
HTTP request (SSRF) — and scan many small repos for it.

**What we built:** read-only shallow clones plus **Semgrep taint tracking**
(tool arguments as sources, HTTP request URLs as sinks), with a line-regex
fallback. Fixture-tested: it catches planted flows and ignores guarded ones.

**What happened:** ~120 MCP repos scanned, zero bugs worth reporting. The
scanner works; the pool is wrong. In MCP servers, "fetch this URL" is often
the tool's whole purpose, and pattern scanning is the most crowded lane
there is — anything a generic rule finds, someone else's rule found first.

### 3. Detour: bounties

We checked whether this could pay. It mostly can't any more: in 2026, most
open-source code bounties ended or paused under floods of AI-generated
reports (the Internet Bug Bounty, curl, huntr's open-source program, Google's
OSS VRP). The one public log we found of mass AI scanning spent about $2,000
and earned $0. **The goal reset to credit, not cash:** private reports that
end in a fixed bug and a credited CVE.

### 4. Find maintainers who will answer (`homes`)

**The bet:** for credit-only disclosure, the real risk is silence. A valid
report sent to an inactive maintainer goes nowhere.

**What we built:** an "is anyone home?" filter. For each repo it checks
public signals only: advisories crediting outside reporters, whether private
vulnerability reporting is on, distinct outside people whose issues or PRs
were recently closed, and recent pushes. Repos come out as `home` / `maybe` /
`away`, with crowded and large repos ranked lower. It can draw candidates
from recent advisories or from the MCP topic search, and with
`--max-advisories 0` it keeps only repos that have never had a report.

**What happened:** 3 deep reviews of top-ranked repos, 3 NO-GO. Each
maintainer had fixed whole bug classes, not just the reported input.

**The lesson — the filter selects the hardest targets.** Responsiveness goes
hand in hand with security care. The maintainers most likely to answer a
report are the ones least likely to have left a bug to report. That tension
is the open problem.

---

## Where it could go

The most promising next idea, and a few alternatives:

- **Review new code while it's new (most promising).** Even careful
  maintainers are briefly exposed right after a feature lands, before anyone
  has swept it. Watch chosen `home` repos for fresh releases and large new
  modules, and review them in the first few days. This changes the unit of
  search from *repo* to *recent change*, and fits the responsive-maintainer
  filter instead of fighting it.
- **Invert the pick.** Choose active but less polished repos from the
  `maybe` list. The code is softer, but the odds of a reply are lower.
- **Use advisories as recon, not leads.** Who is reporting what, where, and
  how fast — a map of which corners are already being swept, instead of a
  list of bugs to re-find.
- **Feed outcomes back into scoring.** `outcomes` tallies which signals
  predicted which verdicts. It needs a few GO/MAYBE results before the
  weights can be tuned against anything.

---

## Commands

```bash
# Phase 1: advisory ranking
python -m src.cli advisories                    # rank recent advisories (prints only)
python -m src.cli digest --dry-run              # build the weekly digest, write nothing
python -m src.cli digest --research-path PATH   # write lead stubs + snapshot
python -m src.cli set-status --lead-path targets/<pkg>/<id> --status dropped
python -m src.cli sync-verdicts --research-path PATH --issues issues.json  # NO-GO: dropped; GO/MAYBE: plan an issue
python -m src.cli outcomes --research-path PATH # which signals predicted which verdicts

# Phase 2: idiom scan (Semgrep if found on PATH or via SEMGREP_BIN; else regex)
python -m src.cli probe -n 30
python -m src.cli probe -n 30 --regex-only

# Phase 4: is anyone home?
python -m src.cli homes --ai                                   # repos behind recent AI/MCP advisories
python -m src.cli homes --source topic --max-advisories 0      # never-reported MCP repos
python -m src.cli homes --repo owner/name --repo owner/other   # specific repos

# New code in watched repos (watchlist.yaml in the research repo)
python -m src.cli watch --research-path PATH --days 30 --dry-run

# Does the watch ranking find commits that introduced known bugs?
python -m src.cli backtest --research-path PATH                    # the first run traces cases: minutes
python -m src.cli backtest --research-path PATH --compare OLD.json # after a scoring change: gained / lost

# Research backlog
python -m src.cli backlog
```

`digest`, `probe` and `homes` write a Markdown report plus JSON to `--out`
(default `out/`). The others print to the terminal.

## Setup

```bash
pip install -r requirements.txt
cp .env.example .env      # fill in GITHUB_TOKEN and RESEARCH_REPO_PATH
pip install semgrep       # optional, for `probe` taint tracking
```

`GITHUB_TOKEN` is needed for anything that does more than a handful of API
calls (`digest` enrichment, `probe`, `homes`). A token with no scopes is
enough: everything reads public data.

The research repo runs `digest` and `watch` weekly via GitHub Actions. They only
write lead folders; `sync-verdicts` opens an issue once triage says GO or MAYBE.
Lead status syncs from issue labels, using the built-in `GITHUB_TOKEN`.

## Ground rules

These hold for the tool and for any research done with it:

- **Read-only.** Clones are shallow and never executed, imported or
  installed. API calls are public reads.
- **Never probe live systems.** Reproduce only against a local copy in your
  own sandbox.
- **Never report on someone's behalf.** The tool never files, emails, posts
  or opens issues. A human verifies and submits every report, privately.
- **Don't overclaim.** A hit is a candidate. Nothing is "vulnerable" until it
  has been reproduced. Each verdict's first line is GO / MAYBE / NO-GO.

## Config

Scoring and filter knobs live in `config/filters.yaml`: ecosystems, CWE
allowlist, look-back window, per-signal weights (all optional; defaults live
in `src/score.py`), and digest sizes. Each lead lists the reasons behind its
score, so you can see why it ranks where it does.

## Legacy: HackerOne `pull`

The original version triaged HackerOne's Hacktivity feed with Claude
(`python -m src.cli pull`, needs `ANTHROPIC_API_KEY`). It uses HackerOne's
undocumented web GraphQL endpoint, which can change without notice. It is
kept for reference, but the GitHub Advisory Database (an official, documented
API) replaced it as the main source.
