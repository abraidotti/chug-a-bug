"""Offline tests for the `homes` responsiveness filter."""
from datetime import datetime, timezone

from src import homes

NOW = datetime(2026, 12, 5, tzinfo=timezone.utc)


def _fake_api(repo_json, pvr, advisories, issues):
    routes = {"": repo_json, "/private-vulnerability-reporting": pvr,
              "/security-advisories": advisories, "/issues": issues}

    class R:
        def __init__(self, data):
            self.status_code = 200 if data is not None else 404
            self._d = data

        def json(self):
            return self._d

    def get(url, **kw):
        tail = url.split("/repos/o/r", 1)[1]
        return R(routes[tail])
    return get


def _facts(monkeypatch, **over):
    base = dict(
        repo_json={"owner": {"login": "o"}, "stargazers_count": 40, "archived": False,
                   "pushed_at": "2026-11-30T00:00:00Z"},
        pvr={"enabled": True},
        advisories=[
            {"published_at": "2026-07-04T00:00:00Z",
             "credits_detailed": [{"user": {"login": "alice"}, "state": "accepted"}]},
            {"published_at": "2026-06-01T00:00:00Z",                       # self-credit only
             "credits_detailed": [{"user": {"login": "o"}, "state": "accepted"}]},
            {"published_at": "2024-01-01T00:00:00Z",                       # too old
             "credits_detailed": [{"user": {"login": "bob"}, "state": "accepted"}]},
        ],
        issues=[
            {"user": {"login": "carol"}, "closed_at": "2026-11-20T00:00:00Z"},
            {"user": {"login": "o"}, "closed_at": "2026-11-21T00:00:00Z"},              # owner
            {"user": {"login": "dependabot[bot]"}, "closed_at": "2026-11-22T00:00:00Z"},  # bot
            {"user": {"login": "mem"}, "author_association": "MEMBER",                  # org member
             "closed_at": "2026-11-23T00:00:00Z"},
        ],
    )
    base.update(over)
    monkeypatch.setattr(homes.requests, "get", _fake_api(**base))
    return homes.check_repo("o/r", "t", now=NOW)


def test_check_repo_counts_only_outside_signals(monkeypatch):
    f = _facts(monkeypatch)
    assert f["credited_advisories"] == 1 and f["reporters"] == ["alice"]
    assert f["closed_recent"] == 1 and f["pvr"] is True and f["pushed_days"] == 5
    assert homes.verdict(f)[0] == "home"


def test_credited_advisory_counts_as_channel_without_pvr(monkeypatch):
    # The real ots case: private reporting off, but outside reports credited.
    f = _facts(monkeypatch, pvr={"enabled": False})
    v, why = homes.verdict(f)
    assert v == "home" and "private reporting off" in why


def test_maybe_and_away(monkeypatch):
    no_channel = _facts(monkeypatch, pvr={"enabled": False}, advisories=[])
    assert homes.verdict(no_channel)[0] == "maybe"           # active + answers issues, no channel
    stale = _facts(monkeypatch, repo_json={"owner": {"login": "o"}, "stargazers_count": 3,
                                           "archived": False, "pushed_at": "2025-01-01T00:00:00Z"})
    assert homes.verdict(stale)[0] == "away"
    arch = _facts(monkeypatch, repo_json={"owner": {"login": "o"}, "stargazers_count": 3,
                                          "archived": True, "pushed_at": "2026-12-01T00:00:00Z"})
    assert homes.verdict(arch) == ("away", ["archived"])


def test_unreadable_repo_and_unknown_pvr(monkeypatch):
    assert _facts(monkeypatch, repo_json=None) is None
    f = _facts(monkeypatch, pvr=None)
    assert f["pvr"] is None and "private reporting unknown" in homes.verdict(f)[1]


def test_rank_puts_home_small_first():
    rows = [
        {"verdict": "maybe", "stars": 10, "credited_advisories": 0, "pvr": True, "closed_recent": 3, "pushed_days": 1},
        {"verdict": "home", "stars": 90000, "credited_advisories": 5, "pvr": True, "closed_recent": 9, "pushed_days": 1},
        {"verdict": "home", "stars": 50, "credited_advisories": 1, "pvr": False, "closed_recent": 1, "pushed_days": 9},
    ]
    ranked = sorted(rows, key=homes.rank_key)
    assert [r["stars"] for r in ranked] == [50, 90000, 10]


def test_crowded_repos_rank_after_lightly_reported_ones():
    row = lambda n: {"verdict": "home", "stars": 50, "credited_advisories": n, "pvr": True,
                     "closed_recent": 5, "pushed_days": 1}
    ranked = sorted([row(42), row(0), row(2)], key=homes.rank_key)
    assert [r["credited_advisories"] for r in ranked] == [2, 0, 42]
    f = {**row(12), "archived": False, "reporters": ["x"]}
    assert any("crowded" in w for w in homes.verdict(f)[1])


def test_dominant_author_is_treated_as_hidden_maintainer(monkeypatch):
    # The real pinepaper case: one CONTRIBUTOR filed 90 of 91 closed items.
    issues = [{"user": {"login": "maint"}, "author_association": "CONTRIBUTOR",
               "closed_at": "2026-11-20T00:00:00Z"}] * 9
    issues += [{"user": {"login": "carol"}, "closed_at": "2026-11-20T00:00:00Z"}]
    assert _facts(monkeypatch, issues=issues)["closed_recent"] == 1        # carol only
    two = [{"user": {"login": "dave"}, "closed_at": "2026-11-20T00:00:00Z"}] * 2
    assert _facts(monkeypatch, issues=two)["closed_recent"] == 1           # too few to call dominant
