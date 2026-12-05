"""Leftover check: does the shape of code a fix removed still appear elsewhere?

A fixed advisory is only worth a human's time if the same mistake may still
exist somewhere else in the project. This takes the lines the fix commit
removed, reduces each to a "skeleton" (variable names blanked, function and
attribute names kept), shallow-clones the project, and counts lines at HEAD
with the same skeleton.

Read-only: files are read as text and never executed or imported. Nothing is
sent to the project beyond a normal public `git clone`.

Limits, stated plainly so the score isn't over-trusted:
  - It only sees line-shaped mistakes (a string built into a query, a missing
    escape). Fixes that only ADD a check (missing authorization) have no
    removed lines, so the check reports "not applicable" and changes nothing.
  - A hit is a candidate, not a finding. A human or Claude has to read it.
  - If the fix is not on the default branch yet, the unfixed code itself will
    show up as a hit.
"""
import os
import re
import subprocess
import tempfile

import requests

from .advisories import _headers
from .enrich import API, _COMMIT

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_NUM = re.compile(r"\b\d+(?:\.\d+)?\b")
# Words that carry no signal about the mistake, so they never count as specific.
_KW = {
    "if", "else", "elif", "for", "while", "return", "def", "class", "import", "from",
    "await", "async", "const", "let", "var", "function", "new", "this", "self", "true",
    "false", "none", "null", "nil", "range", "in", "is", "not", "and", "or", "with",
    "as", "try", "except", "catch", "throw", "raise", "func", "type", "string", "int",
}
_SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", "__pycache__",
              "tests", "test", "__tests__", "testdata", "migrations", "docs", "doc"}
_SKIP_NAME = re.compile(r"(\.min\.|^test_|_test\.|\.test\.|\.spec\.|\.lock$|-lock\.|\.md$|\.svg$|\.json$)")
_MAX_FILE = 512 * 1024
_MAX_PATTERNS = 5


def skeleton(line: str) -> str | None:
    """Blank out variable names and numbers; keep called and dotted names.
    Returns None if too little is left to be a meaningful pattern."""
    s = " ".join(line.split())
    if len(s) < 25 or s.startswith(("#", "//", "*", "/*")):
        return None
    specific = 0

    def repl(m):
        nonlocal specific
        tok = m.group(0)
        before = s[m.start() - 1] if m.start() else ""
        after = s[m.end()] if m.end() < len(s) else ""
        if tok.lower() in _KW:
            return tok
        if after == "(" or before == ".":
            specific += 1
            return tok
        return "ID"

    out = _NUM.sub("N", _IDENT.sub(repl, s))
    # Two distinct called/dotted names, or one plus enough surrounding shape.
    return out if (specific >= 2 or (specific >= 1 and len(out) >= 35)) else None


def removed_patterns(item: dict, token: str | None, max_commits: int = 2) -> list[str]:
    """Distinct skeletons of lines removed by the fix, outside tests and docs."""
    found: list[str] = []
    for url in item.get("fix_commits", [])[:max_commits]:
        m = _COMMIT.match(url)
        if not m:
            continue
        try:
            r = requests.get(f"{API}/repos/{m.group(1)}/commits/{m.group(2)}",
                             headers=_headers(token), timeout=30)
            if r.status_code != 200:
                continue
            files = r.json().get("files", [])
        except (requests.RequestException, ValueError):
            continue
        for f in files:
            name = f.get("filename", "")
            parts = set(name.split("/"))
            if parts & _SKIP_DIRS or _SKIP_NAME.search(os.path.basename(name)):
                continue
            for ln in (f.get("patch") or "").splitlines():
                if ln.startswith("-") and not ln.startswith("---"):
                    sk = skeleton(ln[1:])
                    if sk and sk not in found:
                        found.append(sk)
    return found[:_MAX_PATTERNS]


def _clone(repo: str, dest: str, timeout: int = 120) -> bool:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
    try:
        r = subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never",
             "clone", "--depth", "1", "--no-tags", "--quiet",
             f"https://github.com/{repo}.git", dest],
            env=env, timeout=timeout, capture_output=True)
        return r.returncode == 0
    except (subprocess.SubprocessError, OSError):
        return False


def scan_tree(root: str, patterns: list[str], max_where: int = 3) -> dict:
    """Count lines under `root` whose skeleton matches a pattern."""
    want = set(patterns)
    count, where = 0, []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for fn in filenames:
            if _SKIP_NAME.search(fn):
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
            for n, ln in enumerate(raw.decode("utf-8", "ignore").splitlines(), 1):
                if len(ln) > 400:
                    continue
                sk = skeleton(ln)
                if sk and sk in want:
                    count += 1
                    if len(where) < max_where:
                        where.append(f"{os.path.relpath(path, root).replace(os.sep, '/')}:{n}")
    return {"hits": count, "where": where}


def leftover_check(item: dict, token: str | None, owner_repo: str | None) -> dict | None:
    """{'patterns': k, 'hits': n, 'where': [...]} or None when not applicable
    (no removed lines to learn a pattern from) or when the clone failed."""
    if not owner_repo or not item.get("fix_commits"):
        return None
    patterns = removed_patterns(item, token)
    if not patterns:
        return None
    with tempfile.TemporaryDirectory(prefix="chug-leftover-") as tmp:
        dest = os.path.join(tmp, "repo")
        if not _clone(owner_repo, dest):
            return None
        res = scan_tree(dest, patterns)
    return {"patterns": len(patterns), **res}
