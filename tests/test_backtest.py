import json
import os
import subprocess
from datetime import datetime, timedelta, timezone

import pytest

from src import backtest

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


class Repo:
    def __init__(self, path):
        self.path = path
        path.mkdir()
        self.git("init", "-q", "-b", "main")

    def git(self, *args, day=0):
        when = (T0 + timedelta(days=day)).isoformat()
        env = {**os.environ, "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when,
               "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        r = subprocess.run(["git", "-c", "user.name=Ann", "-c", "user.email=a@example.com",
                            "-c", "core.autocrlf=false", *args],
                           cwd=self.path, env=env, capture_output=True, text=True, check=True)
        return r.stdout.strip()

    def commit(self, subject, day, **files):
        for name, text in files.items():
            (self.path / f"{name}.py").write_bytes(text.encode())
        self.git("add", "-A")
        self.git("commit", "-q", "-m", subject, day=day)
        return self.git("rev-parse", "HEAD")


BUG = "def show(name):\n    target = os.path.join(root, name)\n    return open(target).read()\n"
FIXED = BUG.replace("os.path.join(root, name)", "safe_join(root, name)")


@pytest.fixture
def repo(tmp_path):
    return Repo(tmp_path / "r")


def test_trace_finds_the_commit_that_wrote_the_fixed_line(repo):
    repo.commit("init", 0, other="value = 1\n")
    old = repo.commit("far away", 10, other="value = 2\n")
    bug = repo.commit("add show", 30, app=BUG)
    near = repo.commit("tweak", 32, other="value = 3\n")
    late = repo.commit("later", 40, other="value = 4\n")
    fix = repo.commit("fix traversal", 50, app=FIXED)
    info, week = backtest.trace({"fix": fix}, str(repo.path))
    assert info["intro"] == info["landed"] == bug and info["share"] == 1.0 and info["how"] == "changed lines"
    shas = [c["sha"] for c in week]
    assert shas == [bug, near] and old not in shas and late not in shas


def test_trace_follows_code_moved_to_another_file(repo):
    long_bug = BUG + "".join(f"\n\ndef helper_{n}(value):\n    return transform_{n}(value, {n})\n" for n in range(5))
    repo.commit("init", 0, other="value = 1\n")
    bug = repo.commit("add show", 10, app=long_bug)
    repo.commit("move show", 20, app="value = 0\n", views=long_bug)
    fix = repo.commit("fix traversal", 30, views=long_bug.replace("os.path.join(root, name)", "safe_join(root, name)"))
    assert backtest.trace({"fix": fix}, str(repo.path))[0]["intro"] == bug


def test_only_the_fixed_lines_count_not_their_neighbours(repo):
    repo.commit("init", 0, other="value = 1\n")
    around = "".join(f"setting_{n} = {n}\n" for n in range(8))
    repo.commit("settings", 5, app=around + around.upper())
    bug = repo.commit("add bug", 10, app=around + "allowed = check_nothing(user)\n" + around.upper())
    fix = repo.commit("fix", 20, app=around + "allowed = check_owner(user)\n" + around.upper())
    info, _ = backtest.trace({"fix": fix}, str(repo.path))
    assert (info["intro"], info["share"]) == (bug, 1.0)


def test_trace_maps_a_branch_commit_to_its_merge(repo):
    repo.commit("init", 0, other="value = 1\n")
    repo.git("switch", "-q", "-c", "feature")
    bug = repo.commit("add show", 5, app=BUG)
    repo.git("switch", "-q", "main")
    repo.commit("on main", 6, other="value = 2\n")
    repo.git("merge", "-q", "--no-ff", "-m", "Merge feature", "feature", day=7)
    merge = repo.git("rev-parse", "HEAD")
    fix = repo.commit("fix", 20, app=FIXED)
    info, week = backtest.trace({"fix": fix}, str(repo.path))
    assert (info["intro"], info["landed"]) == (bug, merge)
    assert bug not in [c["sha"] for c in week]


def test_fix_that_only_adds_lines_uses_the_lines_around(repo):
    repo.commit("init", 0, other="value = 1\n")
    bug = repo.commit("add show", 5, app=BUG)
    fix = repo.commit("fix", 20, app=BUG.replace("    return", "    check_inside(root, target)\n    return"))
    info, _ = backtest.trace({"fix": fix}, str(repo.path))
    assert info["intro"] == bug and info["how"] == "lines around additions"


def test_unusable_cases_say_why(repo):
    repo.commit("init", 0, app=BUG)
    fix = repo.commit("fix", 5, app=FIXED)
    new_only = repo.commit("add guard", 6, guard="def guard(value):\n    return value\n")
    fail = lambda sha: backtest.trace({"fix": sha}, str(repo.path))[0]["fail"]
    assert fail(fix) == "introduced in the first commit"
    assert fail(new_only) == "no existing source line to trace"
    assert fail("f" * 40) == "fix commit not found"


def test_rank_averages_ties_and_keeps_unscored():
    assert backtest.rank_of(0, [50, 70, None, 10]) == 2
    assert backtest.rank_of(0, [50, 50, 50, 70]) == 3
    assert backtest.rank_of(0, [None, 1]) is None


def _snap(root, items):
    d = root / "snapshots"
    d.mkdir()
    rows = [{"id": i, "published_at": f"2026-01-{day:02}", "fix_commits": [f"https://github.com/{repo}/commit/{sha * 7}"]}
            for i, day, repo, sha in items]
    (d / "2026-01-31.json").write_text(json.dumps({"items": rows}), encoding="utf-8")
    return d


def test_new_cases_hold_out_the_newest_third_and_cap_repos(tmp_path):
    d = _snap(tmp_path, [("A6", 6, "o/f", "6"), ("A1", 1, "o/a", "1"), ("A2", 2, "o/a", "2"), ("A3", 3, "O/a", "3"),
                         ("A4", 4, "o/d", "4"), ("A5", 5, "o/e", "5"), ("A7", 7, "o/g", "7"), ("A8", 8, "o/h", "7")])
    cases = backtest.new_cases(d, set())
    assert [c["id"] for c in cases] == ["A1", "A2", "A4", "A5", "A6", "A7"]    # A3: third for a repo; A8: same fix
    assert [c["id"] for c in cases if c["split"] == "holdout"] == ["A6", "A7"]
    assert [c["id"] for c in backtest.new_cases(d, {"A1", "A7"})] == ["A2", "A4", "A5", "A6"]


def test_replay_ranks_the_introducing_commit_against_its_week(tmp_path):
    def commit(sha, *lines):
        return {"sha": sha, "author": "Ann", "subject": "add x", "files": {"a.py": {"new": False, "added": [[1, x] for x in lines]}}}
    week = [commit("bug", "p = os.path.join(root, name)"), commit("big", *["x = 1"] * 50),
            commit("cmd", "subprocess.run(c)", "y = 2")]
    with backtest.gzip.open(backtest._week_file(tmp_path, "A1"), "wt", encoding="utf-8") as f:
        json.dump(week, f)
    cases = [{"id": "A1", "repo": "o/a", "split": "tune", "landed": "bug", "cwes": ["CWE-400"]},
             {"id": "A2", "repo": "o/b", "split": "tune", "fail": "clone failed"}]
    rows = backtest.replay(cases, tmp_path)
    assert [(r["id"], r["commits"], r["rank"], r["size_rank"], r["dos"]) for r in rows] == [("A1", 3, 2, 3, True)]
    assert backtest.summarize(rows) == {"cases": 1, "watch": 1, "biggest": 0, "random": 0.7, "no_score": 0}


def test_random_baseline_cannot_exceed_one_hit_per_case():
    row = {"rank": None, "size_rank": 1}
    s = backtest.summarize([{**row, "commits": 1}, {**row, "commits": 8}])
    assert (s["random"], s["no_score"], s["biggest"]) == (1.2, 2, 2)


def test_compare_lists_gained_and_lost():
    now = [{"id": "a", "rank": 1}, {"id": "b", "rank": None}, {"id": "c", "rank": 2}, {"id": "d", "rank": 5},
           {"id": "new", "rank": 1}]
    before = [{"id": "a", "rank": 3}, {"id": "b", "rank": 2}, {"id": "c", "rank": 1}, {"id": "d", "rank": 4}]
    assert backtest.compare(now, before) == (["a"], ["b"])


@pytest.mark.parametrize("cwes, expected", [
    (["CWE-400", "CWE-1333"], True),
    (["CWE-400", "CWE-22"], False),     # a mix still includes a bug worth hunting
    (["CWE-862"], False),
    ([], False),
])
def test_dos_only_needs_every_cwe_to_be_dos(cwes, expected):
    assert backtest.dos_only(cwes) is expected


def test_report_leads_with_busy_weeks_and_separates_dos():
    def row(i, commits, dos, rank, size_rank):
        return {"id": i, "commits": commits, "dos": dos, "rank": rank, "size_rank": size_rank}
    rows = [row("path", 5, False, 1, 9), row("authz", 20, False, None, 9), row("sqli", 20, False, 2, 1),
            row("redos", 5, True, 7, 1), row("tiny", 4, False, 1, 1), row("tinydos", 1, True, None, 1)]
    before = [{**r, "rank": {"path": 3, "redos": 1, "tiny": 4}.get(r["id"], r["rank"])} for r in rows]
    lines = backtest.render(rows, [], "tune", before).splitlines()
    table = [line.rsplit(maxsplit=5) for line in lines if line.startswith(("busy weeks", "all weeks"))]
    assert table == [["busy weeks, not DoS", "3", "2", "1", "0.6", "1"],
                     ["busy weeks, DoS only", "1", "0", "1", "0.4", "0"],
                     ["busy weeks, all", "4", "2", "2", "1.0", "1"],
                     ["all weeks", "6", "3", "4", "2.5", "2"]]
    assert [line for line in lines if line.startswith("  ")][-3:] == [
        "  + path (busy week, not DoS)", "  + tiny (quiet week, not DoS)", "  - redos (busy week, DoS)"]
