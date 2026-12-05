from src import leftover, outcomes


def test_skeleton_blanks_variables_but_keeps_called_names():
    a = leftover.skeleton('ts_query = func.websearch_to_tsquery(text("\'simple\'"), text(f"\'{value}\'"))')
    b = leftover.skeleton('q = func.websearch_to_tsquery(text("\'simple\'"), text(f"\'{term}\'"))')
    assert a and a == b
    assert "websearch_to_tsquery" in a and "ts_query" not in a and "value" not in a


def test_skeleton_rejects_generic_or_short_lines():
    assert leftover.skeleton("x = y") is None
    assert leftover.skeleton("# call helper(a) and other(b) here for later use") is None
    assert leftover.skeleton("result = compute_all_the_things_in_order_now") is None  # no calls


def test_scan_tree_counts_matches_and_skips_tests(tmp_path):
    pat = leftover.skeleton('cur.execute(f"SELECT * FROM t WHERE id = {uid}")')
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "db.py").write_text('def f(uid):\n    cur.execute(f"SELECT * FROM t WHERE id = {other}")\n')
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "t.py").write_text('cur.execute(f"SELECT * FROM t WHERE id = {x}")\n')
    res = leftover.scan_tree(str(tmp_path), [pat])
    assert res["hits"] == 1 and res["where"] == ["app/db.py:2"]


def test_leftover_check_not_applicable_without_removed_lines(monkeypatch):
    monkeypatch.setattr(leftover, "removed_patterns", lambda *a, **k: [])
    assert leftover.leftover_check({"fix_commits": ["x"]}, None, "o/r") is None
    assert leftover.leftover_check({"fix_commits": []}, None, "o/r") is None


def test_outcomes_tally(tmp_path):
    for name, verdict in (("a", "NO-GO"), ("b", "MAYBE")):
        d = tmp_path / "targets" / "pip__p" / name
        d.mkdir(parents=True)
        (d / "lead.md").write_text("---\nreasons:\n  - small repo (120 stars) +15\n  - CWE-89 +70\n---\nbody\n")
        (d / "summary.md").write_text(f"{verdict}\n\ntext\n")
    t = outcomes.tally(tmp_path)
    assert t["leads"] == 2 and t["verdicts"]["NO-GO"] == 1 and t["verdicts"]["MAYBE"] == 1
    assert t["signals"]["small repo"]["NO-GO"] == 1 and t["signals"]["CWE-N"]["MAYBE"] == 1
    assert outcomes.verdict_of(tmp_path / "targets" / "pip__p" / "a") == "NO-GO"
