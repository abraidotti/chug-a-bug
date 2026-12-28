import frontmatter

from src import watch

DIFF = """diff --git a/pkg/files.go b/pkg/files.go
new file mode 100644
--- /dev/null
+++ b/pkg/files.go
@@ -0,0 +1,2 @@
+p := filepath.Join(root, name)
+++counter
diff --git a/pkg/files_test.go b/pkg/files_test.go
--- a/pkg/files_test.go
+++ b/pkg/files_test.go
@@ -1,0 +2 @@
+exec.Command("sh")
"""


def _change(repo="o/r", sha="a" * 40, score=40):
    return {"repo": repo, "sha": sha, "date": "2026-12-20T00:00:00Z", "subject": "add upload", "score": score,
            "reasons": ["file path handling +20"], "added": 2, "where": ["pkg/files.go:1"], "files": ["pkg/files.go"]}


def test_parse_diff_keeps_source_skips_tests():
    files = watch.parse_diff(DIFF)
    assert list(files) == ["pkg/files.go"]
    assert files["pkg/files.go"]["new"]
    assert files["pkg/files.go"]["added"] == [(1, "p := filepath.Join(root, name)"), (2, "++counter")]


def test_score_change():
    s = watch.score_change("add upload", "Ann", watch.parse_diff(DIFF))
    assert s["score"] == 40 and s["where"] == ["pkg/files.go:1"]
    assert watch.score_change("chore(deps): bump x", "Ann", watch.parse_diff(DIFF)) is None
    assert watch.score_change("add upload", "dependabot[bot]", watch.parse_diff(DIFF)) is None


def test_run_dry_then_real(tmp_path):
    def scan(repo, days, last):
        return {"repo": repo, "head": "h1", "error": None, "truncated": False,
                "changes": [_change(sha=c * 40) for c in "abc"]}

    r = watch.run(tmp_path, ["o/r"], scan=scan)
    assert len(r["picked"]) == 2 and not list(tmp_path.iterdir())
    watch.run(tmp_path, ["o/r"], dry_run=False, scan=scan)
    leads = sorted(tmp_path.glob("targets/repo__o_r/*/lead.md"))
    assert len(leads) == 2 and frontmatter.load(leads[0])["kind"] == "change"
    assert '"o/r": "h1"' in (tmp_path / "watch-state.json").read_text()


def test_cli_only_commit_is_penalized():
    diff = (
        "diff --git a/libs/cli/src/commands/check.ts b/libs/cli/src/commands/check.ts\n"
        "new file mode 100644\n--- /dev/null\n+++ b/libs/cli/src/commands/check.ts\n"
        "@@ -0,0 +1,1 @@\n+jwt.verify(token, key)\n"
    )
    s = watch.score_change("feat(cli): add check command", "Ann", watch.parse_diff(diff))
    assert any("local CLI/dev tool" in r for r in s["reasons"])
    assert s["score"] == 20 + 20 - 35  # auth check + new file - CLI penalty


def test_server_go_cmd_not_penalized():
    diff = (
        "diff --git a/cmd/server/main.go b/cmd/server/main.go\n"
        "--- a/cmd/server/main.go\n+++ b/cmd/server/main.go\n"
        "@@ -1,0 +2 @@\n+http.HandleFunc(\"/\", h)\n"
    )
    s = watch.score_change("add route", "Ann", watch.parse_diff(diff))
    assert not any("local CLI/dev tool" in r for r in s["reasons"])


def test_run_adds_lead_path_and_build_issue(tmp_path):
    def scan(repo, days, last):
        return {"repo": repo, "head": "h1", "error": None, "truncated": False, "changes": [_change()]}

    r = watch.run(tmp_path, ["o/r"], scan=scan)
    c = r["picked"][0]
    assert c["path"] == "targets/repo__o_r/change-aaaaaaaaaa"
    issue = watch.build_issue(c, repo_url="https://github.com/abraidotti/bug-mugger")
    assert issue["labels"] == ["lead"] and "<!-- lead-path: targets/repo__o_r/change-aaaaaaaaaa -->" in issue["body"]


def test_entry_point_with_sink_gets_reachability_bonus():
    diff = """diff --git a/srv/api.go b/srv/api.go
--- a/srv/api.go
+++ b/srv/api.go
@@ -1,0 +1,2 @@
+mux.HandleFunc("/get", h)
+p := filepath.Join(root, name)
"""
    s = watch.score_change("add handler", "Ann", watch.parse_diff(diff))
    assert "network-facing entry point with a risky sink +15" in s["reasons"]
    only_sink = watch.score_change("x", "Ann", watch.parse_diff(diff.replace('mux.HandleFunc("/get", h)', 'x := 1')))
    assert not any("entry point" in r for r in only_sink["reasons"])


def test_auth_check_alone_is_not_an_entry_point():
    # "auth check" matches api_key/bearer/permission; a local tool that reads a
    # key and calls out must not score as network-facing.
    diff = """diff --git a/cli/main.go b/cli/main.go
--- a/cli/main.go
+++ b/cli/main.go
@@ -1,0 +1,2 @@
+apiKey := os.Getenv("API_KEY")
+resp, _ := http.Get(url)
"""
    s = watch.score_change("add sync", "Ann", watch.parse_diff(diff))
    labels = {r.rsplit(" ", 1)[0] for r in s["reasons"]}
    assert "auth check" in labels and "outbound request" in labels
    assert not any("entry point" in r for r in s["reasons"])
