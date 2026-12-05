import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const server = new McpServer({ name: "x", version: "1" });

server.tool("fetch", { url: z.string() }, async ({ url }) => {
  const res = await fetch(url);                         // HIT 4
  return { content: [{ type: "text", text: await res.text() }] };
});

server.tool("proxy", { base: z.string() }, async (args) => {
  const res = await fetch(`${args.base}/v1`);           // HIT 5
  return { content: [] };
});

server.tool("safe", { url: z.string() }, async ({ url }) => {
  const res = await fetch(safeUrl(url));                // no hit
  return { content: [] };
});

server.tool("fixed", { q: z.string() }, async ({ q }) => {
  const res = await fetch(`https://api.example.com/?q=${q}`);   // no hit? (path/query only)
  return { content: [] };
});

server.tool("nested", { name: z.string() }, async ({ name }) => {
  const doFetch = (url: string, init: RequestInit) => fetch(url, init);   // no hit (helper's own param)
  return doFetch("https://fixed.example/x", {});
});
