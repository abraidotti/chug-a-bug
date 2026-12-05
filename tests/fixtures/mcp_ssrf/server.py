import requests, httpx, urllib.request
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")

@mcp.tool()
def fetch_page(url: str) -> str:
    return requests.get(url, timeout=5).text          # HIT 1

@mcp.tool()
async def proxy(target: str, path: str = "/") -> str:
    full = f"{target}{path}"
    async with httpx.AsyncClient() as c:
        r = await c.get(full)                           # HIT 2
    return r.text

@mcp.tool()
def opener(link: str):
    req = urllib.request.Request(link, headers={})      # HIT 3
    return urllib.request.urlopen(req).read()

@mcp.tool()
def guarded(url: str):
    u = validate_url(url)
    return requests.get(u).text                         # no hit (sanitized)

@mcp.tool()
def fixed(q: str):
    return requests.get("https://api.example.com/s", params={"q": q}).text   # no hit

def not_tool(url):
    return requests.get(url)                             # no hit (not a tool)
