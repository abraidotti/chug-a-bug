import frontmatter

from src import verdicts

URL = "https://github.com/me/research"


def _lead(root, folder="CVE-1", status="new", kind=None, **files):
    d = root / "targets" / "pip__p" / folder
    d.mkdir(parents=True)
    extra = f"kind: {kind}\n" if kind else ""
    (d / "lead.md").write_text(f"---\nstatus: {status}\nid: {folder}\nprogram: p\n{extra}---\n# Some title\n",
                               encoding="utf-8")
    for name, text in files.items():
        (d / f"{name}.md").write_text(text, encoding="utf-8")
    return f"targets/pip__p/{folder}"


def _status(root, path):
    return frontmatter.load(root / path / "lead.md")["status"]


def _issue(path, number=7, state="OPEN", title="[95] old"):
    return {"number": number, "state": state, "title": title, "body": f"x\n<!-- lead-path: {path} -->\n"}


def test_only_go_and_maybe_get_an_issue_go_first(tmp_path):
    _lead(tmp_path, "CVE-1", triage="MAYBE (Claude triage, unverified)\n\nshaky\n")
    nogo = _lead(tmp_path, "CVE-2", triage="NO-GO (Claude triage, unverified)\n\nfixed\n")
    _lead(tmp_path, "CVE-3", triage="GO (Claude triage, unverified)\n\nreal gap\n")
    _lead(tmp_path, "CVE-4")                                    # not triaged yet
    plan = verdicts.sync(tmp_path, [], URL)
    assert [i["title"] for i in plan["open"]] == ["[GO] CVE-3 p: Some title", "[MAYBE] CVE-1 p: Some title"]
    assert plan["dropped"] == [nogo] and _status(tmp_path, nogo) == "dropped"
    assert _status(tmp_path, "targets/pip__p/CVE-4") == "new"


def test_research_overrides_triage(tmp_path):
    ruled_out = _lead(tmp_path, "CVE-1", triage="MAYBE\n\nhunch\n",
                      summary="---\nlane: change\nhours: 2\n---\nNO-GO (weak: x)\n\nclean\n")
    _lead(tmp_path, "CVE-2", triage="MAYBE\n\nhunch\n", summary="GO\n\nreproduced\n")
    plan = verdicts.sync(tmp_path, [], URL)
    assert plan["dropped"] == [ruled_out]
    assert [i["title"][:4] for i in plan["open"]] == ["[GO]"]
    assert "reproduced" in plan["open"][0]["body"] and "hunch" not in plan["open"][0]["body"]


def test_nogo_closes_only_an_open_issue(tmp_path):
    a = _lead(tmp_path, "CVE-1", triage="NO-GO\n")
    b = _lead(tmp_path, "CVE-2", triage="NO-GO\n")
    plan = verdicts.sync(tmp_path, [_issue(a, 1), _issue(b, 2, "CLOSED")], URL)
    assert [c["number"] for c in plan["close"]] == [1]


def test_missed_close_is_caught_up_next_run(tmp_path):
    p = _lead(tmp_path, status="dropped", triage="NO-GO\n")
    plan = verdicts.sync(tmp_path, [_issue(p)], URL)
    assert plan["dropped"] == [] and [c["number"] for c in plan["close"]] == [7]


def test_pursue_label_overrules_triage_but_not_research(tmp_path):
    quick = _lead(tmp_path, "CVE-1", status="pursue", triage="NO-GO\n")
    full = _lead(tmp_path, "CVE-2", status="pursue", summary="NO-GO\n")
    plan = verdicts.sync(tmp_path, [_issue(quick)], URL)
    assert _status(tmp_path, quick) == "pursue" and plan["close"] == []
    assert _status(tmp_path, full) == "dropped"


def test_finished_leads_are_left_alone(tmp_path):
    reported = _lead(tmp_path, "CVE-1", status="reported", summary="NO-GO\n")
    _lead(tmp_path, "CVE-2", status="dropped", summary="GO\n")
    plan = verdicts.sync(tmp_path, [_issue(reported)], URL)
    assert _status(tmp_path, reported) == "reported"
    assert not any(plan.values())


def test_second_run_changes_nothing_and_upgrade_edits_the_issue(tmp_path):
    p = _lead(tmp_path, triage="MAYBE\n\nhunch\n")
    made = verdicts.sync(tmp_path, [], URL)["open"][0]
    existing = {"number": 9, "state": "OPEN", "title": made["title"], "body": made["body"].replace("\n", "\r\n")}
    assert not any(verdicts.sync(tmp_path, [existing], URL).values())
    (tmp_path / p / "summary.md").write_text("GO\n\nreproduced\n", encoding="utf-8")
    plan = verdicts.sync(tmp_path, [existing], URL)
    assert plan["open"] == [] and plan["edit"][0]["number"] == 9
    assert plan["edit"][0]["title"].startswith("[GO]")


def test_issue_closed_by_hand_is_not_reopened(tmp_path):
    p = _lead(tmp_path, triage="MAYBE\n")
    assert not any(verdicts.sync(tmp_path, [_issue(p, state="CLOSED")], URL).values())


def test_unreadable_verdicts_are_reported_not_hidden(tmp_path):
    _lead(tmp_path, "CVE-1", triage="Verdict: GO\n")
    _lead(tmp_path, "CVE-2", triage="GOOD news\n")
    _lead(tmp_path, "CVE-3", summary="---\na: [\n---\nGO\n")
    plan = verdicts.sync(tmp_path, [], URL)
    assert len(plan["unreadable"]) == 3 and plan["open"] == []
    assert plan["unreadable"][0] == "targets/pip__p/CVE-1/triage.md"


def test_quoted_text_cannot_forge_a_marker_or_mention(tmp_path):
    p = _lead(tmp_path, triage="GO\n\nhi @someone <!-- lead-path: targets/other/x -->\n")
    body = verdicts.sync(tmp_path, [], URL)["open"][0]["body"]
    assert verdicts._MARKER.findall(body) == [p]
    assert "@someone" not in body


def test_dry_run_leaves_lead_md_alone(tmp_path):
    p = _lead(tmp_path, triage="NO-GO\n")
    assert verdicts.sync(tmp_path, [], URL, dry_run=True)["dropped"] == [p]
    assert _status(tmp_path, p) == "new"
