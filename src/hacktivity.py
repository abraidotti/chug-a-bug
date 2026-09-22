"""
Pulls disclosed reports from HackerOne's public Hacktivity feed.

IMPORTANT: HackerOne does not publish an official API for Hacktivity. This
hits the same GraphQL endpoint the hackerone.com web UI itself calls
(https://hackerone.com/graphql), which is what community tools like h1grep
and various Apify scrapers do too. That means:

  1. It's undocumented and CAN change without notice — if this starts
     returning errors, the query shape or persisted-query hash has probably
     shifted upstream.
  2. To get the CURRENT query, open hackerone.com/hacktivity in a browser,
     open DevTools -> Network, filter for "graphql", and inspect the POST
     body of the request the page fires when you scroll/filter results.
     Copy the operationName and query text you find there into QUERY below.
  3. Be a good citizen: this only reads PUBLIC disclosed-report data, and
     fetch_recent() below is deliberately unauthenticated, low-rate, and
     paginated in small batches. Don't tighten the poll interval to the
     point of hammering the endpoint.

The QUERY below is a best-effort based on the publicly documented shape of
Hacktivity items as of this writing. Treat it as a starting point to verify
against DevTools before relying on it, not a guaranteed-working call.
"""
import requests

HACKERONE_GRAPHQL_URL = "https://hackerone.com/graphql"

# TODO: verify/replace against current DevTools capture (see module docstring).
QUERY = """
query HacktivityPageQuery($querystring: String, $size: Int) {
  hacktivity_items(first: $size, query_string: $querystring) {
    nodes {
      ... on Disclosed {
        id
        reporter { username }
        report {
          id
          title
          url
          disclosed_at
          severity_rating
          weakness { name }
          team { name handle }
          summary
        }
      }
    }
  }
}
"""


class HacktivityError(RuntimeError):
    pass


def fetch_recent(query_string: str = "disclosed:true", size: int = 50) -> list[dict]:
    """Fetch recent disclosed Hacktivity items.

    Returns a list of dicts with: id, title, url, disclosed_at,
    severity, weakness, program_name, program_handle, summary.
    """
    resp = requests.post(
        HACKERONE_GRAPHQL_URL,
        json={
            "operationName": "HacktivityPageQuery",
            "query": QUERY,
            "variables": {"querystring": query_string, "size": size},
        },
        headers={"Content-Type": "application/json"},
        timeout=30,
    )
    if resp.status_code != 200:
        raise HacktivityError(
            f"HackerOne GraphQL returned {resp.status_code}. "
            "The endpoint or query shape may have changed — see module docstring."
        )

    data = resp.json()
    if "errors" in data:
        raise HacktivityError(f"GraphQL errors: {data['errors']}")

    items = []
    for node in data.get("data", {}).get("hacktivity_items", {}).get("nodes", []):
        report = node.get("report")
        if not report:
            continue
        items.append({
            "id": report["id"],
            "title": report["title"],
            "url": report["url"],
            "disclosed_at": report.get("disclosed_at"),
            "severity": (report.get("severity_rating") or "none"),
            "weakness": (report.get("weakness") or {}).get("name"),
            "program_name": (report.get("team") or {}).get("name"),
            "program_handle": (report.get("team") or {}).get("handle"),
            "summary": report.get("summary") or "",
        })
    return items
