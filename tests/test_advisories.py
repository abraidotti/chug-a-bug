"""Offline tests for src/advisories.py, using a fixture shaped like the real
GitHub Advisory Database response (fields confirmed against the live API)."""
from src import advisories

FIXTURE = {
    "ghsa_id": "GHSA-259r-337f-4rfw",
    "cve_id": "CVE-2026-63209",
    "html_url": "https://github.com/advisories/GHSA-259r-337f-4rfw",
    "summary": "Compress/s2: Integer Overflow or Wraparound and Out-of-bounds Write",
    "description": "s2.NewDict() converts an unsigned varint to a signed int without a range check.",
    "severity": "high",
    "published_at": "2026-10-20T12:00:00Z",
    "source_code_location": "https://github.com/klauspost/compress",
    "cwes": [
        {"cwe_id": "CWE-190", "name": "Integer Overflow or Wraparound"},
        {"cwe_id": "CWE-787", "name": "Out-of-bounds Write"},
    ],
    "vulnerabilities": [{
        "package": {"ecosystem": "go", "name": "github.com/klauspost/compress"},
        "vulnerable_version_range": "< 1.18.7",
        "first_patched_version": "1.18.7",
    }],
    "references": [
        "https://github.com/klauspost/compress/security/advisories/GHSA-259r-337f-4rfw",
        "https://github.com/klauspost/compress/commit/539243b8823ee8f03e49969823d57c348c917536",
        "https://github.com/klauspost/compress/releases/tag/v1.18.7",
    ],
    "credits": [{"user": {"login": "celinke97"}, "type": "reporter"}],
}


def test_normalize_keys_on_cve_and_extracts_fix_commit():
    item = advisories.normalize(FIXTURE)
    assert item["id"] == "CVE-2026-63209"
    assert item["ghsa_id"] == "GHSA-259r-337f-4rfw"
    assert item["cwes"] == ["CWE-190", "CWE-787"]
    assert item["fix_commits"] == [
        "https://github.com/klauspost/compress/commit/539243b8823ee8f03e49969823d57c348c917536"
    ]
    assert item["packages"][0]["patched"] == "1.18.7"
    assert item["credits"] == [{"login": "celinke97", "type": "reporter"}]


def test_normalize_falls_back_to_ghsa_when_no_cve():
    raw = {**FIXTURE, "cve_id": None}
    assert advisories.normalize(raw)["id"] == "GHSA-259r-337f-4rfw"


def test_normalize_handles_sparse_records():
    item = advisories.normalize({"ghsa_id": "GHSA-xxxx-xxxx-xxxx"})
    assert item["id"] == "GHSA-xxxx-xxxx-xxxx"
    assert item["packages"] == [] and item["fix_commits"] == [] and item["cwes"] == []


def test_cwe_ids_strips_prefix():
    assert advisories._cwe_ids(["CWE-20", "cwe-22", "190"]) == "20,22,190"


class _Resp:
    def __init__(self, data, nxt=None):
        self.status_code, self._data = 200, data
        self.links = {"next": {"url": nxt}} if nxt else {}
        self.text = ""

    def json(self):
        return self._data


def test_fetch_recent_paginates_dedupes_and_sends_filters(monkeypatch):
    calls = []

    def fake_get(url, params=None, headers=None, timeout=None):
        calls.append((url, params))
        if len(calls) == 1:
            return _Resp([FIXTURE], nxt="https://api.github.com/advisories?page=2")
        return _Resp([FIXTURE])  # duplicate of page 1 -> must be de-duplicated

    monkeypatch.setattr(advisories.requests, "get", fake_get)
    items = advisories.fetch_recent(["go"], ["CWE-20", "CWE-190"], days=7, severities=["low", "high"])
    assert len(items) == 1
    first_params = calls[0][1]
    assert first_params["ecosystem"] == "go" and first_params["type"] == "reviewed"
    assert first_params["cwes"] == "20,190"
    assert "severity" not in first_params  # API takes one value; filtered client-side
    assert first_params["published"].startswith(">=")
    assert calls[1][1] is None  # follow-up pages use the Link URL as-is


def test_severity_filtered_client_side(monkeypatch):
    low = {**FIXTURE, "ghsa_id": "GHSA-aaaa-bbbb-cccc", "cve_id": "CVE-2026-1", "severity": "low"}
    monkeypatch.setattr(advisories.requests, "get", lambda *a, **k: _Resp([FIXTURE, low]))
    items = advisories.fetch_recent(["go"], [], severities=["high", "critical"])
    assert [i["id"] for i in items] == ["CVE-2026-63209"]
