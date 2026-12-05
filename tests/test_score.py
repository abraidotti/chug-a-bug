"""Offline tests for scoring, grouping and enrichment helpers."""
from datetime import datetime, timedelta, timezone

from src import enrich, score
from src.advisories import normalize
from src.config import Config
from tests.test_advisories import FIXTURE


def _cfg():
    return Config(anthropic_api_key=None, research_repo_path=None,
                  ai_target_keywords=["MCP", "LLM", "AI agent"])


def _item(**over):
    iso = (datetime.now(timezone.utc) - timedelta(days=over.pop("age", 1))).strftime("%Y-%m-%dT%H:%M:%SZ")
    return normalize({**FIXTURE, "published_at": iso, **over})


def test_pre_score_explains_itself():
    s = score.pre_score(_item(), _cfg())
    assert s["score"] == 65 + 15            # CWE-190 + fresh
    assert any("CWE-190" in r for r in s["reasons"]) and any("fresh" in r for r in s["reasons"])
    assert s["ai_related"] is False


def test_ai_keyword_matches_package_name_on_word_boundary():
    mcp = _item(vulnerabilities=[{"package": {"ecosystem": "pip", "name": "kicad-mcp-pro"}}])
    assert score.pre_score(mcp, _cfg())["ai_related"] is True
    other = _item(vulnerabilities=[{"package": {"ecosystem": "pip", "name": "mcpherson-utils"}}])
    assert score.pre_score(other, _cfg())["ai_related"] is False


def test_older_advisories_score_lower():
    assert score.pre_score(_item(age=1), _cfg())["score"] > score.pre_score(_item(age=60), _cfg())["score"]


def test_enrichment_adds_fix_size_and_markers():
    base = score.pre_score(_item(), _cfg())
    out = score.apply_enrichment(base, _cfg(), {"files": 1, "changes": 12}, ["CLAUDE.md"])
    assert out["score"] == base["score"] + 15 + 15
    assert score.apply_enrichment(base, _cfg(), None, None)["score"] == base["score"]


def test_group_by_package_caps_and_counts_overflow():
    items = [{"id": f"CVE-{n}", "packages": [{"name": "istio"}], "score": 100 - n} for n in range(5)]
    items.append({"id": "CVE-x", "packages": [{"name": "other"}], "score": 1})
    kept = score.group_by_package(items, cap=2)
    assert [i["id"] for i in kept] == ["CVE-0", "CVE-1", "CVE-x"]
    assert kept[1]["more_in_package"] == 3 and kept[0]["more_in_package"] == 3


def test_owner_repo_from_fix_commit():
    assert enrich.owner_repo(normalize(FIXTURE)) == "klauspost/compress"
    assert enrich.owner_repo({"fix_commits": [], "source_code_location": "https://github.com/a/b"}) == "a/b"
    assert enrich.owner_repo({"fix_commits": []}) is None


def test_repo_size_changes_score_and_scales_ai_marker():
    base = score.pre_score(_item(), _cfg())
    small = score.apply_enrichment(base, _cfg(), None, ["CLAUDE.md"], {"stars": 120})
    huge = score.apply_enrichment(base, _cfg(), None, ["CLAUDE.md"], {"stars": 40000})
    assert small["score"] == base["score"] + 15 + 15      # small repo + full AI marker
    assert huge["score"] == base["score"] - 10 + 5        # huge repo, reduced marker
    assert any("small repo" in r for r in small["reasons"])
    assert any("very large repo" in r for r in huge["reasons"])
    assert score.apply_enrichment(base, _cfg(), None, None, None)["score"] == base["score"]


def test_repeat_advisory_points_and_reason():
    base = score.pre_score(_item(), _cfg())
    one = score.apply_enrichment(base, _cfg(), None, None, None, {"same_cwe": 1, "cwe": "CWE-190", "ids": ["CVE-1"]})
    many = score.apply_enrichment(base, _cfg(), None, None, None, {"same_cwe": 3, "cwe": "CWE-190", "ids": []})
    none = score.apply_enrichment(base, _cfg(), None, None, None, {"same_cwe": 0, "cwe": None, "ids": []})
    assert one["score"] == base["score"] + 10 and many["score"] == base["score"] + 15
    assert none["score"] == base["score"]
    assert any("repeat: 1 earlier CWE-190 advisory" in r for r in one["reasons"])


def test_package_history_counts_shared_cwes_and_excludes_self(monkeypatch):
    item = normalize(FIXTURE)  # CWE-190, CWE-787

    class R:
        status_code = 200
        def json(self):
            return [
                {"ghsa_id": FIXTURE["ghsa_id"], "cve_id": FIXTURE["cve_id"], "cwes": [{"cwe_id": "CWE-190"}]},
                {"ghsa_id": "GHSA-a", "cve_id": "CVE-A", "cwes": [{"cwe_id": "CWE-190"}]},
                {"ghsa_id": "GHSA-b", "cve_id": None, "cwes": [{"cwe_id": "CWE-22"}]},
            ]

    monkeypatch.setattr(enrich.requests, "get", lambda *a, **k: R())
    h = enrich.package_history(item, None)
    assert h == {"same_cwe": 1, "cwe": "CWE-190", "ids": ["CVE-A"]}
    assert enrich.package_history({"packages": [], "cwes": ["CWE-1"]}, None) is None
