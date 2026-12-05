"""Offline tests for lead stubs, status changes, snapshots and the digest."""
import json
from argparse import Namespace
from pathlib import Path

import frontmatter
import pytest

from src import cli, leads, score
from src.advisories import normalize
from src.config import Config
from tests.test_advisories import FIXTURE


def _cfg():
    return Config(anthropic_api_key=None, research_repo_path=None, ai_target_keywords=["MCP"])


def _scored(**over):
    return score.pre_score(normalize({**FIXTURE, **over}), _cfg())


def test_write_lead_creates_folder_and_frontmatter(tmp_path):
    item = _scored()
    rel = leads.write_lead(tmp_path, item)
    assert str(rel) == "targets/go__github.com_klauspost_compress/CVE-2026-63209"
    post = frontmatter.load(tmp_path / rel / "lead.md")
    assert post["status"] == "new" and post["score"] == item["score"]
    assert post["repo"] == "klauspost/compress" and post["credits"] == ["celinke97"]
    assert post.content.startswith("# " + item["title"])
    assert (tmp_path / rel / "poc" / ".gitkeep").exists() and (tmp_path / rel / "notes.md").exists()
    assert leads.already_exists(tmp_path, item)


def test_write_lead_does_not_clobber_notes(tmp_path):
    item = _scored()
    rel = leads.write_lead(tmp_path, item)
    (tmp_path / rel / "notes.md").write_text("my notes", encoding="utf-8")
    leads.write_lead(tmp_path, item)
    assert (tmp_path / rel / "notes.md").read_text(encoding="utf-8") == "my notes"


def test_set_status_updates_and_validates(tmp_path):
    rel = leads.write_lead(tmp_path, _scored())
    assert leads.set_status(tmp_path, str(rel), "pursue") == "new"
    assert frontmatter.load(tmp_path / rel / "lead.md")["status"] == "pursue"
    with pytest.raises(ValueError):
        leads.set_status(tmp_path, str(rel), "bogus")
    with pytest.raises(ValueError):
        leads.set_status(tmp_path, "../outside", "watch")
    with pytest.raises(ValueError):
        leads.set_status(tmp_path, "targets/../../etc", "watch")


def test_stale_watch_leads(tmp_path):
    rel = leads.write_lead(tmp_path, _scored())
    leads.set_status(tmp_path, str(rel), "watch")
    assert leads.stale_watch_leads(tmp_path, 14) == []
    f = tmp_path / rel / "lead.md"
    post = frontmatter.load(f)
    post["status_changed_at"] = "2026-01-01T00:00:00Z"
    f.write_text(frontmatter.dumps(post), encoding="utf-8")
    stale = leads.stale_watch_leads(tmp_path, 14)
    assert len(stale) == 1 and stale[0]["days"] > 14


def test_snapshot_roundtrip_and_previous(tmp_path):
    leads.write_snapshot(tmp_path, [_scored()], "2026-12-06")
    snap = json.loads((tmp_path / "snapshots" / "2026-12-06.json").read_text(encoding="utf-8"))
    assert snap["count"] == 1 and snap["items"][0]["id"] == "CVE-2026-63209"
    assert leads.previous_snapshot(tmp_path, "2026-12-06") is None
    assert leads.previous_snapshot(tmp_path, "2026-12-13")["date"] == "2026-12-06"


def test_build_issue_carries_lead_path_marker():
    item = _scored()
    issue = leads.build_issue(item, Path("targets/x/CVE-1"), "https://github.com/o/r")
    assert "<!-- lead-path: targets/x/CVE-1 -->" in issue["body"]
    assert "https://github.com/o/r/tree/main/targets/x/CVE-1" in issue["body"]
    assert issue["labels"] == ["lead"]


def test_digest_end_to_end_dry_run_leaves_repo_untouched(tmp_path, monkeypatch):
    item = _scored()
    result = {"days": 7, "total": 1, "all": [item], "kept": [item], "enriched": False}
    monkeypatch.setattr(cli.pipeline, "run", lambda *a, **k: result)
    monkeypatch.setattr(cli, "load_config", lambda **k: _cfg())
    root, out = tmp_path / "research", tmp_path / "out"
    root.mkdir()
    cli.cmd_digest(Namespace(research_path=str(root), out=str(out), repo_url=None,
                             dry_run=True, days=None, no_enrich=False))
    assert not (root / "targets").exists() and not (root / "snapshots").exists()
    assert "CVE-2026-63209" in (out / "digest.md").read_text(encoding="utf-8")
    assert len(json.loads((out / "issues.json").read_text(encoding="utf-8"))) == 1

    cli.cmd_digest(Namespace(research_path=str(root), out=str(out), repo_url=None,
                             dry_run=False, days=None, no_enrich=False))
    assert leads.already_exists(root, item) and list((root / "snapshots").glob("*.json"))
    # Second real run: the lead already exists, so nothing new.
    cli.cmd_digest(Namespace(research_path=str(root), out=str(out), repo_url=None,
                             dry_run=False, days=None, no_enrich=False))
    assert json.loads((out / "issues.json").read_text(encoding="utf-8")) == []
