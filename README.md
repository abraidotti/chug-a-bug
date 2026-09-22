# chug-a-bug

Pulls publicly disclosed reports from HackerOne's Hacktivity feed, filters
them down to bug patterns worth a second look, and stubs out a research
folder for anything promising — run on demand, not on a schedule.

Companion repo: a separate, private `h1-research` checkout is where the
generated lead folders actually live (see `RESEARCH_REPO_PATH` below). This
repo only ever contains the tool itself — no findings, no target-specific
notes.

## What it does

1. **`pull`** — fetches recent disclosed Hacktivity items, gates them by
   weakness class + severity (see `config/filters.yaml`), scores survivors
   with Claude Haiku (boosted if the target looks AI/MCP-related), and
   writes a `lead.md` / `scope.md` / `notes.md` stub into your research repo
   for anything that passes.
2. **`backlog`** — scans your research repo's open leads and prints them
   ranked by score, with a freshness indicator (🟢 fresh / 🟡 / 🔴 stale)
   based on days since the original report was disclosed. Older = more
   likely someone else has already noticed the same pattern.

Nothing runs automatically. You run `pull` and `backlog` whenever you
actually have time to look.

## Setup

```bash
pip install -r requirements.txt
cp .env.example .env
# fill in ANTHROPIC_API_KEY (from console.anthropic.com — this is separate
# from your Claude.ai/Claude Code subscription) and RESEARCH_REPO_PATH
```

## Usage

```bash
python -m src.cli pull              # fetch, gate, score, stub new leads
python -m src.cli pull --size 100   # pull more items per run

python -m src.cli backlog                 # show open leads, ranked
python -m src.cli backlog --include-stale # include stale/reported/dropped
```

## Config

All filtering/scoring knobs live in `config/filters.yaml`:

- `weakness_allowlist` / `weakness_denylist` — which bug classes count as
  "doable" (input validation, missing auth, IDOR, SSRF, etc. by default)
- `severity_floor` — drop reports the original program rated below this
- `ai_target_keywords` — matched against title/summary; hits get a ranking
  boost (`scoring.ai_boost`) but nothing is excluded on this basis
- `freshness` — day thresholds for the 🟢/🟡/🔴 backlog labels

## A note on the Hacktivity fetcher

HackerOne has no official public API for Hacktivity. `src/hacktivity.py`
hits the same GraphQL endpoint the web UI itself uses, which is
undocumented and can change without notice. If `pull` starts failing, see
the comment at the top of that file for how to recapture the current query
via browser DevTools.

## Status tracking

Each `lead.md` has a `status` field (`new` / `investigating` / `reported` /
`dropped` / `stale`) you update by hand as you work leads. `backlog` hides
`reported`/`dropped` by default; `--include-stale` shows everything.
