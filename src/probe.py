"""Primary-discovery probe: one idiom, many small MCP servers.

Unlike the advisory pipeline, this looks for bugs nobody has reported yet. It
enumerates small, recently active MCP-server repos on GitHub, shallow-clones
each one, and flags lines where a server-side HTTP call is made with a
non-literal URL (the SSRF shape) in files that define MCP tools.

Read-only, like the leftover check: files are read as text and never executed,
imported or installed. The only network traffic is the GitHub search call and
a normal public `git clone`.

A hit is a candidate for a human/Claude read, not a finding. The scanner can't
tell whether the URL really comes from a tool argument, whether fetching any
URL is the tool's whole (intended) purpose, or whether a guard elsewhere
covers it. It only narrows ~30 repos to a short list of lines worth reading.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone

import requests

from .advisories import _headers
from .enrich import API
from .leftover import _SKIP_DIRS, _clone

_SRC_EXT = {".py", ".ts", ".js", ".mjs", ".cjs", ".mts"}
_MAX_FILE = 512 * 1024

# The file defines MCP tools (Python SDK / FastMCP, TS SDK).
_TOOL_MARKER = re.compile(
    r"@\w+\.tool\b|FastMCP\(|\.tool\(\s*['\"`]|registerTool\(|CallToolRequestSchema"
    r"|@server\.call_tool")

# A tool in the file takes a URL-ish string parameter (Python annotation, zod,
# or JSON-schema property). Strongest hint the URL really is caller-chosen.
_TOOL_URL_PARAM = re.compile(
    r"\b\w*(?:url|uri|link|endpoint|href)\w*['\"]?\s*:\s*(?:str\b|string\b|z\.string"
    r"|Optional\[str|Annotated\[str|\{\s*['\"]?type['\"]?\s*:\s*['\"]string)", re.I)

# Directories that are tooling, not the shipped server.
_SKIP_EXTRA = {"scripts", "script", "examples", "example", "bench", "benchmarks", "e2e",
               "fixtures", "public", "website", "landing", "tools", "demo", "demos", "spec"}

# First argument is an ALL_CAPS constant: configured, not caller-chosen.
_CONST_ARG = re.compile(r"^\(\s*`?\$?\{?[A-Z][A-Z0-9_]{2,}\b")

# Server-side HTTP call whose first argument is not a plain string literal.
# A template literal that STARTS with `${...}` counts as non-literal (the host
# itself is variable); one starting with fixed text (`https://api.x/${id}`) does not.
_NONLIT = r"\(\s*(?:`\$\{|[A-Za-z_][\w.\[\]'\"]*\s*[,)+]|f['\"]\{)"
_SINK = re.compile(
    r"(?:\brequests\.(?:get|post|put|head|request|delete|patch)"
    r"|\bhttpx\.(?:get|post|put|head|request|stream)"
    r"|\b(?:session|client|http_client|async_client)\.(?:get|post|request|stream)"
    r"|\burlopen|\burllib\.request\.urlopen"
    r"|(?<![\w.])fetch|\baxios(?:\.(?:get|post|request|head))?|(?<![\w.])got"
    r"|\bundici\.request|\bhttps?\.get)" + _NONLIT)

# Words in the sink line that suggest the URL is caller-chosen.
_URLISH = re.compile(r"\b\w*(?:url|uri|link|href|endpoint|src|target|address)\w*\b", re.I)

# Anything that looks like an SSRF guard anywhere in the repo.
_GUARD = re.compile(
    r"\bipaddress\b|is_private|is_loopback|is_link_local|169\.254|isPrivate|private_?ip"
    r"|\bssrf\b|allowed_?hosts|safe_?fetch|getaddrinfo", re.I)

_SKIP_NAME = re.compile(r"(\.min\.|^test_|_test\.|\.test\.|\.spec\.|\.d\.ts$)")


def search_repos(token: str | None, n: int = 30, min_stars: int = 10,
                 max_stars: int = 800, pushed_days: int = 60) -> list[dict]:
    """Small, recently active, non-fork MCP-server repos in Python/TS/JS."""
    since = (datetime.now(timezone.utc) - timedelta(days=pushed_days)).strftime("%Y-%m-%d")
    out, seen = [], set()
    for lang in ("Python", "TypeScript", "JavaScript"):
        q = (f"topic:mcp-server language:{lang} stars:{min_stars}..{max_stars} "
             f"pushed:>{since} fork:false archived:false")
        try:
            r = requests.get(f"{API}/search/repositories", headers=_headers(token),
                             params={"q": q, "sort": "updated", "per_page": n}, timeout=30)
            items = r.json().get("items", []) if r.status_code == 200 else []
        except (requests.RequestException, ValueError):
            items = []
        for it in items:
            if it["full_name"] not in seen:
                seen.add(it["full_name"])
                out.append({"repo": it["full_name"], "stars": it.get("stargazers_count", 0),
                            "language": it.get("language"), "pushed_at": it.get("pushed_at"),
                            "description": (it.get("description") or "")[:140]})
    # Interleave languages so a short run still covers all three.
    return out[:n] if len(out) <= n else _interleave(out, n)


def _interleave(repos: list[dict], n: int) -> list[dict]:
    by: dict[str, list] = {}
    for r in repos:
        by.setdefault(r["language"], []).append(r)
    out = []
    while len(out) < n and any(by.values()):
        for lst in by.values():
            if lst and len(out) < n:
                out.append(lst.pop(0))
    return out


def _source_files(root: str):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and d not in _SKIP_EXTRA
                       and not d.startswith(".")]
        for fn in filenames:
            if os.path.splitext(fn)[1] not in _SRC_EXT or _SKIP_NAME.search(fn):
                continue
            path = os.path.join(dirpath, fn)
            try:
                if os.path.islink(path) or os.path.getsize(path) > _MAX_FILE:
                    continue
                with open(path, "rb") as fh:
                    raw = fh.read()
            except OSError:
                continue
            if b"\0" in raw[:1024]:
                continue
            yield os.path.relpath(path, root).replace(os.sep, "/"), raw.decode("utf-8", "ignore")


def scan_repo(root: str) -> dict:
    """Sink hits, ranked: in a tool file and URL-ish first. Also whether any
    SSRF-guard vocabulary appears anywhere in the repo."""
    hits, guard_where = [], []
    for rel, text in _source_files(root):
        if len(guard_where) < 3:
            m = _GUARD.search(text)
            if m:
                guard_where.append(f"{rel} ({m.group(0)})")
        tool_file = bool(_TOOL_MARKER.search(text))
        url_param = tool_file and bool(_TOOL_URL_PARAM.search(text))
        for n, ln in enumerate(text.splitlines(), 1):
            s = ln.strip()
            if len(s) > 300 or s.startswith(("#", "//", "*")):
                continue
            m = _SINK.search(s)
            if m and not _CONST_ARG.search(s[m.start() + m.group(0).index("("):]):
                urlish = bool(_URLISH.search(s))
                hits.append({"where": f"{rel}:{n}", "line": s[:200],
                             "tool_file": tool_file, "url_param": url_param, "urlish": urlish,
                             "rank": 2 * tool_file + 2 * url_param + urlish})
    hits.sort(key=lambda h: -h["rank"])
    return {"hits": hits, "guard": guard_where}


def repo_score(res: dict) -> int:
    """Rough triage order: strong hits count most; a repo-wide guard halves it."""
    strong = sum(1 for h in res["hits"] if h["rank"] >= 4)     # a tool takes a URL param
    medium = sum(1 for h in res["hits"] if 2 <= h["rank"] < 4)  # in a tool file
    s = 10 * min(strong, 3) + 3 * min(medium, 3) + min(len(res["hits"]), 5)
    return s // 2 if res["guard"] else s


RULES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "rules", "mcp-ssrf.yaml")


def find_semgrep() -> str | None:
    """SEMGREP_BIN if set, else `semgrep` on PATH."""
    return os.environ.get("SEMGREP_BIN") or shutil.which("semgrep")


def _line_at(path: str, n: int) -> str:
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            for i, ln in enumerate(fh, 1):
                if i == n:
                    return ln
    except OSError:
        pass
    return ""


def parse_semgrep(data: dict, root: str) -> list[dict]:
    """Semgrep JSON results -> hit dicts (taint findings are the strongest rank)."""
    hits, seen = [], set()
    for r in data.get("results", []):
        rel = os.path.relpath(r["path"], root).replace(os.sep, "/") if os.path.isabs(r["path"]) \
            else r["path"].replace(os.sep, "/")
        where = f"{rel}:{r['start']['line']}"
        if where in seen:
            continue
        seen.add(where)
        line = r.get("extra", {}).get("lines") or ""
        if line.strip() in ("", "requires login"):   # Semgrep OSS redacts it when logged out
            line = _line_at(os.path.join(root, rel), r["start"]["line"])
        line = " ".join(line.split())[:200]
        hits.append({"where": where, "line": line, "tool_file": True, "url_param": True,
                     "urlish": True, "taint": True, "rank": 6})
    return hits


def semgrep_scan(root: str, semgrep: str, timeout: int = 300) -> list[dict] | None:
    """Run the taint rules over `root` (static analysis only; nothing executes).
    None if semgrep failed, so the caller can fall back to the regex scan."""
    excl = []
    for d in sorted(_SKIP_DIRS | _SKIP_EXTRA):
        excl += ["--exclude", d]
    try:
        r = subprocess.run([semgrep, "scan", "--config", RULES, "--json", "--quiet",
                            "--metrics=off", "--disable-version-check", *excl, "."],
                           cwd=root, capture_output=True, timeout=timeout)
        data = json.loads(r.stdout.decode("utf-8", "ignore"))
        # A broken rule file yields zero results plus a config error; that is a
        # failure, not a clean repo.
        if any("invalid configuration" in (e.get("message") or "") for e in data.get("errors", [])):
            return None
        return parse_semgrep(data, root)
    except (subprocess.SubprocessError, OSError, ValueError):
        return None


def run(token: str | None, n: int = 30, semgrep: str | None = None, **search_kw) -> list[dict]:
    """Regex scan always (it also finds guard vocabulary); with `semgrep`, its
    taint findings replace the regex hits as the ranked list."""
    results = []
    for meta in search_repos(token, n=n, **search_kw):
        with tempfile.TemporaryDirectory(prefix="chug-probe-") as tmp:
            dest = os.path.join(tmp, "repo")
            if not _clone(meta["repo"], dest):
                results.append({**meta, "error": "clone failed", "hits": [], "guard": [], "score": 0})
                continue
            res = scan_repo(dest)
            if semgrep:
                taint = semgrep_scan(dest, semgrep)
                if taint is None:
                    res["engine"] = "regex (semgrep failed)"
                else:
                    res["hits"], res["engine"] = taint, "semgrep"
        results.append({**meta, **res, "score": repo_score(res)})
    results.sort(key=lambda r: -r["score"])
    return results


def render(results: list[dict], max_hits: int = 4) -> str:
    date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    with_hits = [r for r in results if r["hits"]]
    lines = [f"# SSRF probe — {date}", "",
             f"{len(results)} MCP-server repos scanned; {len(with_hits)} with candidate "
             "lines. Candidates only: nothing here is "
             "verified. `taint` = Semgrep traced a tool argument into the request URL; "
             "`tool` = in a file that defines MCP tools; `param` = a tool there takes a "
             "URL-ish string; `url` = URL-ish "
             "name in the line; `guard` = SSRF-guard vocabulary somewhere in the repo.", ""]
    for r in results:
        if not r["hits"]:
            continue
        guard = f"guard: {', '.join(r['guard'][:2])}" if r["guard"] else "no guard vocabulary"
        lines.append(f"## {r['repo']}  (score {r['score']}, {r["stars"]} stars, {r['language']})")
        if r.get("description"):
            lines.append(f"_{r['description']}_  ")
        eng = f" via {r['engine']}" if r.get("engine") else ""
        lines.append(f"{len(r['hits'])} hit(s){eng}; {guard}")
        lines.append("")
        for h in r["hits"][:max_hits]:
            tags = "taint" if h.get("taint") else " ".join(
                t for t, on in (("tool", h["tool_file"]), ("param", h.get("url_param")),
                                ("url", h["urlish"])) if on)
            lines.append(f"- `{h['where']}` [{tags or '-'}]  `{h['line']}`")
        lines.append("")
    clean = [r["repo"] for r in results if not r["hits"]]
    if clean:
        lines += ["## No hits", "", ", ".join(clean), ""]
    return "\n".join(lines)
