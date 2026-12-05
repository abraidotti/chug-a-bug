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


def test_fix_shape_points_and_reasons():
    base = score.pre_score(_item(), _cfg())
    local = {"files": 1, "changes": 12, "src_files": 1, "added_src_files": 0,
             "new_guard_file": False, "routes_to_guard": False, "adds_check": True}
    central = {"files": 3, "changes": 80, "src_files": 2, "added_src_files": 0,
               "new_guard_file": False, "routes_to_guard": True, "adds_check": True}
    # small_fix still applies to both (1-2 files, <=40/<=100 changes handled by its own tiers);
    # isolate the fix-shape delta by comparing against the same fix minus shape facts.
    def shape_only_for(item, fix):
        bare = {"files": fix["files"], "changes": fix["changes"]}
        with_shape = score.apply_enrichment(item, _cfg(), fix, None)["score"]
        return with_shape - score.apply_enrichment(item, _cfg(), bare, None)["score"]

    def shape_only(fix):
        return shape_only_for(base, fix)

    assert shape_only(local) == 15
    assert shape_only(central) == -20
    out = score.apply_enrichment(base, _cfg(), local, None)
    assert out["fix_shape"] == "local_check"
    assert any("local in-place check" in r for r in out["reasons"])
    assert score.apply_enrichment(base, _cfg(), central, None)["fix_shape"] == "centralized"

    # A DoS/resource-exhaustion CWE earns the reduced local_check bonus, because
    # "adds a bound" fires `adds_check` trivially there.
    dos_base = {**base, "cwes": ["CWE-400"]}
    dos_out = score.apply_enrichment(dos_base, _cfg(), local, None)
    assert shape_only_for(dos_base, local) == 5
    assert dos_out["fix_shape"] == "local_check"
    assert any("DoS-bound check" in r for r in dos_out["reasons"])
    # Same fix on a non-DoS CWE still earns the full 15.
    assert shape_only_for({**base, "cwes": ["CWE-918"]}, local) == 15
    # A pre-shape fix dict (no facts) adds nothing and leaves fix_shape None.
    assert score.apply_enrichment(base, _cfg(), {"files": 1, "changes": 12}, None)["fix_shape"] is None


def test_mislinked_fix_commit_skips_fix_derived_signals():
    base = score.pre_score(_item(), _cfg())
    # A small, local-shaped fix AND leftover hits -- but the commit is mislinked,
    # so none of fix-size / fix-shape / leftover should count (the ots case).
    fix = {"files": 2, "changes": 10, "src_files": 1, "added_src_files": 0,
           "new_guard_file": False, "routes_to_guard": False, "adds_check": True,
           "fix_commit_mismatch": True, "commit_other_ids": ["GHSA-92R4-RPW3-7CWM"]}
    leftover = {"hits": 11, "where": ["a:1", "b:2"]}
    out = score.apply_enrichment(base, _cfg(), fix, None, None, None, leftover)
    assert out["score"] == base["score"]          # +15 +15 +30 all suppressed
    assert out["fix_shape"] is None
    assert any("mislinked" in r for r in out["reasons"])
    assert not any(r.startswith("leftover check:") for r in out["reasons"])
    # Sanity: the same fix WITHOUT the mismatch flag would have scored those points.
    ok = {**fix, "fix_commit_mismatch": False, "commit_other_ids": []}
    assert score.apply_enrichment(base, _cfg(), ok, None, None, None, leftover)["score"] \
        == base["score"] + 15 + 15 + 30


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
    assert h["same_cwe"] == 1 and h["cwe"] == "CWE-190" and h["ids"] == ["CVE-A"]
    assert h["recent"] == 0       # no published_at on the fixtures: treated as older
    assert enrich.package_history({"packages": [], "cwes": ["CWE-1"]}, None) is None


def test_package_history_splits_burst_from_older_repeats(monkeypatch):
    item = {**normalize(FIXTURE), "disclosed_at": "2026-12-01T00:00:00Z",
            "credits": [{"login": "alice", "type": "finder"}]}
    mk = lambda gid, day, cwe, who: {"ghsa_id": gid, "cve_id": None, "published_at": day,
                                     "cwes": [{"cwe_id": cwe}],
                                     "credits": [{"user": {"login": who}}]}

    class R:
        status_code = 200
        def json(self):
            return [mk("GHSA-1", "2026-11-25T00:00:00Z", "CWE-22", "alice"),   # burst
                    mk("GHSA-2", "2026-11-28T00:00:00Z", "CWE-79", "alice"),   # burst
                    mk("GHSA-3", "2026-12-02T00:00:00Z", "CWE-1", "bob"),      # burst
                    mk("GHSA-4", "2026-03-01T00:00:00Z", "CWE-190", "carol")]  # older repeat

    monkeypatch.setattr(enrich.requests, "get", lambda *a, **k: R())
    h = enrich.package_history(item, None)
    assert h["recent"] == 3 and h["same_cwe"] == 1 and h["ids"] == ["GHSA-4"]
    assert h["swept_by"] == "alice" and h["swept_count"] == 2


def test_crowded_and_swept_penalties_replace_the_repeat_bonus():
    base = score.pre_score(_item(), _cfg())
    two = score.apply_enrichment(base, _cfg(), None, None, None, {"recent": 2, "same_cwe": 0})
    many = score.apply_enrichment(base, _cfg(), None, None, None,
                                  {"recent": 4, "same_cwe": 0, "swept_by": "alice", "swept_count": 2})
    assert two["score"] == base["score"] - 10
    assert many["score"] == base["score"] - 20 - 10
    assert any("crowded: 4" in r for r in many["reasons"])
    assert any("already swept by alice" in r for r in many["reasons"])


def test_partial_fix_keywords():
    plain = score.pre_score(_item(), _cfg())
    inc = score.pre_score({**_item(), "summary": "The fix for CVE-2026-1 was incomplete; a bypass remains."}, _cfg())
    assert inc["score"] == plain["score"] + 20
    assert any("possible incomplete fix" in r for r in inc["reasons"])
    assert score.partial_fix_hit({"title": "Variant of CVE-2025-9 in parser", "summary": ""})
    assert not score.partial_fix_hit({"title": "Regression tests added", "summary": "nothing"})


def test_leftover_points():
    base = score.pre_score(_item(), _cfg())
    f = lambda n: score.apply_enrichment(base, _cfg(), None, None, None, None,
                                         {"patterns": 2, "hits": n, "where": ["a.py:1"]})
    assert f(0)["score"] == base["score"] - 10
    assert f(2)["score"] == base["score"] + 20
    assert f(5)["score"] == base["score"] + 30
    assert score.apply_enrichment(base, _cfg(), None, None, None, None, None)["score"] == base["score"]
