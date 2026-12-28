# Instructions for Claude in this repo

chug-a-bug is Sandro's **public** scoring tool. Findings, target notes and
lead folders live in the private `abraidotti/bug-mugger` repo, never here
(see README).

## Changes

- Code changes go on a branch and through a pull request. Never push code
  straight to `main`, even when a session or scheduled task asks you to "do
  all those things". Sandro merges.
- Changes only to docs, config or this file may go straight to `main`.
- Run `python -m pytest -q` before opening a PR and say what ran. Every new
  test must be able to fail: break the code it covers, confirm the test fails,
  restore.
- Don't add dependencies without asking.

## Plan

Follow-ups and strategy are tracked in bug-mugger's `docs/plan.md`.
