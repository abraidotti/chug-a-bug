"""Offline tests for enrich.shape_facts / fix_stats fix-shape detection.

Fixtures mirror the real fix commits for three leads already researched as
NO-GO, so the classifier is checked against diffs it will meet in practice:

- Potato  (GHSA-hh7f-fmp2-c679): reroutes web_proxy through the EXISTING
  url_guard -> centralized, via routes_to_guard (no new file added).
- PinePaper (GHSA-r32g-3hfv-h4jj): adds src/utils/safe-fetch.ts and routes
  through it -> centralized, via new_guard_file.
- pymonocypher (GHSA-q7gf-2v9f-xq2p): one `if ... raise` added in one .pyx
  file -> local_check (narrow in-place fix).
"""
from src import enrich


def _f(filename, status="modified", patch=None):
    return {"filename": filename, "status": status, "patch": patch}


# --- real-shaped fixtures (patches trimmed to the lines that matter) ---

POTATO = [
    _f("CHANGELOG.md"),
    _f("potato/server_utils/url_guard.py", patch="+    _parsers_agree(url, parsed)\n+    if '\\\\' in parsed.netloc:"),
    _f("potato/web_proxy.py", patch="+    from potato.server_utils import url_guard\n+        resp = url_guard.fetch(target_url, timeout=15)"),
    _f("tests/unit/test_web_proxy_sandbox.py"),
    _f("tests/unit/test_web_proxy_ssrf.py", status="added"),
]

PINEPAPER = [
    _f("README.md"),
    _f("bun.lock"),
    _f("package.json"),
    _f("src/__tests__/unit/media-source.test.ts", patch="+ expect(x)"),
    _f("src/__tests__/unit/safe-fetch.test.ts", status="added", patch="+ test('safeFetch')"),
    _f("src/tools/handlers.ts", patch="+    res = await safeFetch(url);"),
    _f("src/tools/handlers/brand-intake.ts", patch="+    const res = await safeFetch(src);"),
    _f("src/utils/asset-paths.ts", status="added", patch="+export function assetPath() {}"),
    _f("src/utils/safe-fetch.ts", status="added", patch="+export async function safeFetch() {}"),
]

PYMONOCYPHER = [
    _f("CHANGELOG.md"),
    _f("c_monocypher.pyx", patch=(
        "+    if config.nb_blocks > SIZE_MAX // 1024:\n"
        "+        raise MemoryError(f'argon2i_32 work_area too large')")),
    _f("debian/changelog"),
    _f("test/test_monocypher.py", status="added", patch="+    def test_overflow(self):"),
]


def test_potato_reroute_into_existing_guard_is_centralized():
    facts = enrich.shape_facts(POTATO)
    assert facts["src_files"] == 2            # url_guard.py + web_proxy.py; tests/CHANGELOG skipped
    assert facts["added_src_files"] == 0      # the guard was modified, not added
    assert facts["new_guard_file"] is False
    assert facts["routes_to_guard"] is True   # 'url_guard.fetch(' in the added lines
    from src import score
    assert score.classify_fix_shape(facts, score.settings(_cfg())) == "centralized"


def test_pinepaper_new_guard_file_is_centralized():
    facts = enrich.shape_facts(PINEPAPER)
    # handlers.ts, brand-intake.ts, asset-paths.ts, safe-fetch.ts; manifests + __tests__ skipped
    assert facts["src_files"] == 4
    assert facts["new_guard_file"] is True    # src/utils/safe-fetch.ts added
    assert facts["routes_to_guard"] is True
    from src import score
    assert score.classify_fix_shape(facts, score.settings(_cfg())) == "centralized"


def test_pymonocypher_local_check():
    facts = enrich.shape_facts(PYMONOCYPHER)
    assert facts["src_files"] == 1            # only c_monocypher.pyx; changelogs + test skipped
    assert facts["added_src_files"] == 0
    assert facts["new_guard_file"] is False
    assert facts["routes_to_guard"] is False
    assert facts["adds_check"] is True        # 'if ... > ...: raise'
    from src import score
    assert score.classify_fix_shape(facts, score.settings(_cfg())) == "local_check"


def test_neutral_when_three_files_and_no_guard_no_check():
    files = [_f("a/one.py", patch="+x = 1"), _f("a/two.py", patch="+y = 2"),
             _f("a/three.py", patch="+z = 3")]
    facts = enrich.shape_facts(files)
    assert facts["src_files"] == 3            # between local (<=2) and many (>=4)
    from src import score
    assert score.classify_fix_shape(facts, score.settings(_cfg())) == "neutral"


def test_missing_patch_contributes_no_lines():
    # GitHub omits `patch` for very large files; such a file adds no check.
    facts = enrich.shape_facts([_f("big.py", patch=None)])
    assert facts["adds_check"] is False and facts["routes_to_guard"] is False


def test_classify_returns_none_without_shape_facts():
    from src import score
    s = score.settings(_cfg())
    assert score.classify_fix_shape(None, s) is None
    assert score.classify_fix_shape({"files": 1, "changes": 10}, s) is None  # pre-shape fix dict


def test_fix_stats_includes_shape_and_picks_smallest(monkeypatch):
    # Two fix commits (a backport repeats the change); the smaller wins, and its
    # shape rides along. Patch here is a local check -> local_check facts.
    commits = {
        "aaaaaaa": {"stats": {"total": 120},
                    "files": [_f("src/x.py", patch="+if n > 0: raise ValueError()"),
                              _f("src/y.py", patch="+pad"), _f("src/z.py"), _f("src/w.py")]},
        "bbbbbbb": {"stats": {"total": 12},
                    "files": [_f("src/x.py", patch="+if n > 0: raise ValueError()")]},
    }

    class R:
        def __init__(self, data): self.status_code = 200; self._d = data
        def json(self): return self._d

    def fake_get(url, **kw):
        sha = url.rsplit("/", 1)[-1]
        return R(commits[sha])

    monkeypatch.setattr(enrich.requests, "get", fake_get)
    item = {"fix_commits": ["https://github.com/o/r/commit/aaaaaaa",
                            "https://github.com/o/r/commit/bbbbbbb"]}
    fix = enrich.fix_stats(item, token="t")
    assert fix["changes"] == 12 and fix["src_files"] == 1      # the smaller commit
    assert fix["adds_check"] is True


def test_commit_mismatch_detection():
    own = {"GHSA-6PPQ-9X26-5R92"}
    # cites a DIFFERENT advisory -> mismatch (the real ots case)
    mism, others = enrich._commit_mismatch("fix(sec): race ...\n\nresolves GHSA-92r4-rpw3-7cwm", own)
    assert mism is True and others == ["GHSA-92R4-RPW3-7CWM"]
    # cites THIS advisory -> not a mismatch
    assert enrich._commit_mismatch("fix ... resolves GHSA-6ppq-9x26-5r92", own) == (False, [])
    # cites no advisory id (the common case) -> not a mismatch
    assert enrich._commit_mismatch("fix: clamp expire to the configured max", own) == (False, [])
    # no own ids to compare against -> cannot judge
    assert enrich._commit_mismatch("resolves GHSA-92r4-rpw3-7cwm", set()) == (False, [])


def test_fix_stats_flags_mislinked_commit(monkeypatch):
    class R:
        status_code = 200
        def __init__(self, msg): self._msg = msg
        def json(self):
            return {"stats": {"total": 10}, "commit": {"message": self._msg},
                    "files": [_f("pkg/storage/redis/redis.go", patch="+ pipeline exec")]}

    monkeypatch.setattr(enrich.requests, "get",
                        lambda url, **kw: R("fix(sec): race\n\nresolves GHSA-92r4-rpw3-7cwm"))
    item = {"ghsa_id": "GHSA-6ppq-9x26-5r92", "cve_id": None,
            "fix_commits": ["https://github.com/Luzifer/ots/commit/035019e4438199"]}
    fix = enrich.fix_stats(item, token="t")
    assert fix["fix_commit_mismatch"] is True
    assert fix["commit_other_ids"] == ["GHSA-92R4-RPW3-7CWM"]


def _cfg():
    from src.config import Config
    return Config(anthropic_api_key=None, research_repo_path=None, ai_target_keywords=["MCP"])
