"""Offline tests for the SSRF probe's line matching and repo scan."""
from src import probe


def sink(line):
    return bool(probe._SINK.search(line))


def test_sink_matches_variable_urls():
    assert sink("resp = requests.get(url, timeout=10)")
    assert sink("r = await client.get(target_url)")
    assert sink("const res = await fetch(args.url);")
    assert sink("const res = await fetch(`${base}/v1/x`);")      # host itself variable
    assert sink("await axios.get(endpoint, { headers })")
    assert sink("data = urlopen(req.url).read()")
    assert sink("r = httpx.get(f\"{host}/api\")")


def test_sink_ignores_literal_and_non_http_calls():
    assert not sink('requests.get("https://api.example.com/v1")')
    assert not sink("await fetch(`https://api.example.com/${id}`)")  # fixed host
    assert not sink("cache.get(key)")
    assert not sink("const x = prefetch(url)")
    assert not sink("this.fetch(url)")                              # method on an object, not global fetch


def test_tool_url_param_and_constant_arg():
    p = probe._TOOL_URL_PARAM.search
    assert p("def get(url: str):") and p("  target_url: z.string().url(),")
    assert p('"url": {"type": "string"}') and not p("name: str")
    c = probe._CONST_ARG.search
    assert c("(MCP_ENDPOINT, {") and c("(`${API_URL}/x`)") and not c("(url)") and not c("(Config.url)")


def test_scan_repo_ranks_tool_file_urlish_hits_and_spots_guards(tmp_path):
    (tmp_path / "server.py").write_text(
        "mcp = FastMCP('x')\n@mcp.tool()\ndef get(url: str):\n    return requests.get(url).text\n")
    (tmp_path / "util.py").write_text("def f(a):\n    return requests.post(a, json={})\n")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "t.py").write_text("requests.get(url)\n")    # skipped dir
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "bench.py").write_text("requests.get(url)\n")  # tooling dir, skipped
    (tmp_path / "cfg.py").write_text("requests.get(BASE_URL + p)\n")      # constant URL, skipped
    res = probe.scan_repo(str(tmp_path))
    assert [h["where"] for h in res["hits"]] == ["server.py:4", "util.py:2"]
    assert res["hits"][0]["rank"] == 5 and res["hits"][0]["url_param"] is True
    assert res["hits"][1]["rank"] == 0
    assert res["guard"] == []
    assert probe.repo_score(res) == 10 + 2

    (tmp_path / "guard.py").write_text("import ipaddress\n")
    guarded = probe.scan_repo(str(tmp_path))
    assert guarded["guard"] and probe.repo_score(guarded) == (10 + 2) // 2


def test_render_lists_hits_and_clean_repos():
    results = [
        {"repo": "a/b", "stars": 20, "language": "Python", "description": "d", "score": 12,
         "guard": [], "hits": [{"where": "s.py:4", "line": "requests.get(url)",
                                "tool_file": True, "urlish": True, "rank": 3}]},
        {"repo": "c/d", "stars": 5, "language": "TypeScript", "score": 0, "guard": [], "hits": []},
    ]
    md = probe.render(results)
    assert "## a/b" in md and "`s.py:4` [tool url]" in md
    assert "## No hits" in md and "c/d" in md
