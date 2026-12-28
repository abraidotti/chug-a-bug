from src import outcomes


def _lead(root, folder, lead_fm, summary):
    d = root / "targets" / "pip__p" / folder
    d.mkdir(parents=True)
    (d / "lead.md").write_text(f"---\n{lead_fm}---\nbody\n", encoding="utf-8")
    (d / "summary.md").write_text(summary, encoding="utf-8")
    return d


def test_frontmatter_summary_groups_by_lane_and_pattern(tmp_path):
    _lead(tmp_path, "change-aaa", "kind: change\n",
          "---\nlane: access-path-audit\npattern: [authz-alt-route, versioning]\n"
          "depth: reproduced\nhours: 3\n---\nMAYBE (reproduced once)\n\ntext\n")
    _lead(tmp_path, "change-bbb", "kind: change\n",
          "---\npattern: authz-alt-route\ndepth: code-read\nhours: 1.5\n---\nNO-GO\n")
    t = outcomes.tally(tmp_path)
    assert t["verdicts"]["MAYBE"] == 1 and t["verdicts"]["NO-GO"] == 1
    assert t["lanes"]["access-path-audit"]["MAYBE"] == 1          # explicit lane wins over kind
    assert t["lanes"]["change"]["NO-GO"] == 1                      # falls back to lead.md kind
    p = t["patterns"]["authz-alt-route"]
    assert (p["MAYBE"], p["NO-GO"], p["reproduced"], p["hours"]) == (1, 1, 1, 4.5)
    assert t["patterns"]["versioning"]["reproduced"] == 1 and t["untagged"] == 0


def test_default_lanes_and_untagged_count(tmp_path):
    _lead(tmp_path, "CVE-1", "reasons: []\n", "NO-GO\n")
    _lead(tmp_path, "review-x", "reasons: []\n", "NO-GO (surface-map review)\n")
    t = outcomes.tally(tmp_path)
    assert t["lanes"]["advisory"]["NO-GO"] == 1 and t["lanes"]["review"]["NO-GO"] == 1
    assert t["untagged"] == 2 and not t["patterns"]
    out = outcomes.render(t)
    assert "advisory" in out and "2 researched leads have no `pattern`" in out


def test_render_lane_row_shows_reproduced_and_hours(tmp_path):
    _lead(tmp_path, "change-aaa", "kind: change\n",
          "---\npattern: authz-alt-route\ndepth: reproduced\nhours: 2\n---\nGO\n")
    row = next(l for l in outcomes.render(outcomes.tally(tmp_path)).splitlines() if l.startswith("change "))
    assert row.split()[1:] == ["1", "0", "0", "1", "2"]
