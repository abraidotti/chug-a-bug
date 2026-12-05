"""Gates reports by weakness/severity, then scores survivors with Haiku."""
import json
import re
import sys

import anthropic
from anthropic import Anthropic

from .config import Config

TRIAGE_PROMPT = """You are triaging a publicly disclosed HackerOne bug bounty \
report to decide how promising it looks as a starting point for finding a \
SIMILAR bug on a DIFFERENT target. You are not evaluating the original report \
itself, or generating any exploit content.

Report title: {title}
Program: {program_name}
Weakness class: {weakness}
Severity: {severity}
Summary: {summary}

Score 0-100 on how clean and generalizable this bug PATTERN looks — i.e. how \
plausible is it that the same class of mistake shows up elsewhere and would \
be straightforward to spot. Higher = clearer pattern, less target-specific \
tooling/knowledge required to recognize it.

Respond with ONLY a JSON object, no other text:
{{"score": <0-100 int>, "reason": "<one sentence, why this score>"}}
"""


def _weakness_matches(weakness: str, allowlist: list, denylist: list) -> bool:
    if not weakness:
        return False
    w = weakness.lower().replace(" ", "-")
    if any(d in w or w in d for d in denylist):
        return False
    return any(a in w or w in a for a in allowlist)


def _ai_related(text: str, keywords: list) -> bool:
    text = (text or "").lower()
    return any(k.lower() in text for k in keywords)


def gate(item: dict, cfg: Config) -> bool:
    """True if this item clears the weakness + severity gate."""
    if not _weakness_matches(item.get("weakness", ""), cfg.weakness_allowlist, cfg.weakness_denylist):
        return False
    if not cfg.severity_passes(item.get("severity")):
        return False
    return True


def score(item: dict, cfg: Config, client: Anthropic) -> dict:
    """Score a gated item. Returns item with 'score', 'reason', 'ai_related' added."""
    prompt = TRIAGE_PROMPT.format(
        title=item["title"],
        program_name=item.get("program_name", "unknown"),
        weakness=item.get("weakness", "unknown"),
        severity=item.get("severity", "unknown"),
        summary=item.get("summary", "")[:1500],
    )
    resp = client.messages.create(
        model="claude-haiku-4-5-20251001",
        max_tokens=150,
        messages=[{"role": "user", "content": prompt}],
    )
    raw = resp.content[0].text.strip()
    # Be tolerant of accidental code fences.
    raw = re.sub(r"^```(json)?|```$", "", raw, flags=re.MULTILINE).strip()
    try:
        parsed = json.loads(raw)
        base_score = int(parsed.get("score", 0))
        reason = parsed.get("reason", "")
    except (json.JSONDecodeError, ValueError):
        base_score, reason = 0, "classifier returned unparseable output"

    ai_related = _ai_related(item.get("title", "") + " " + item.get("summary", ""), cfg.ai_target_keywords)
    final_score = base_score + (cfg.ai_boost if ai_related else 0)

    return {**item, "score": final_score, "reason": reason, "ai_related": ai_related}


def triage(items: list, cfg: Config, client: Anthropic) -> list:
    """Gate then score a batch of Hacktivity items. Returns only survivors, scored."""
    results = []
    for item in items:
        if not gate(item, cfg):
            continue
        try:
            results.append(score(item, cfg, client))
        except (anthropic.AuthenticationError, anthropic.PermissionDeniedError):
            raise  # every call will fail the same way; stop now
        except anthropic.APIError as e:
            # Skipped items aren't stubbed, so the next pull retries them.
            print(f"  ! scoring failed, skipping {item['id']}: {e}", file=sys.stderr)
    results.sort(key=lambda r: r["score"], reverse=True)
    return results
