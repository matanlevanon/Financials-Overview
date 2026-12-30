// The dashboard with demo data, on your own machine. No accounts needed.
// Binds to 127.0.0.1 only and signs every request in, so worker.js must never
// import it. Needs Node 22.13 or newer.
//
//   node test/serve.mjs [port]
//
// Add ?signed-out to an address to see the sign-in page.
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import worker from "../worker.js";
import { makeApp, sessionCookie } from "./app.mjs";

const port = Number(process.argv[2] || 8799);
const app = makeApp({ now: Date.now(), env: { SLACK_WEBHOOK_URL: "https://hooks.slack.com/services/demo" } });
// Cloudflare serves public/ itself. Only the font names listed here are read from disk.
const FONTS = ["inter-latin.woff2", "inter-latin-ext.woff2"];
function local(path) {
  const name = FONTS.find((f) => path === "/fonts/" + f);
  if (name) return new Response(readFileSync(new URL("../public/fonts/" + name, import.meta.url)), { headers: { "content-type": "font/woff2" } });
  // These would call Plaid or Slack.
  if (["/sync/run", "/api/link/token", "/api/rules/test"].includes(path)) {
    return new Response(JSON.stringify({ error: "Not available in the demo" }), { status: 502, headers: { "content-type": "application/json" } });
  }
  return null;
}

createServer(async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const url = new URL(req.url, `http://127.0.0.1:${port}`);
  const headers = new Headers(Object.entries(req.headers).filter(([k]) => k !== "cookie"));
  if (!url.searchParams.has("signed-out")) headers.set("cookie", sessionCookie());
  const body = ["GET", "HEAD"].includes(req.method) ? undefined : Buffer.concat(chunks);
  const out = local(url.pathname) || await worker.fetch(new Request(url, { method: req.method, headers, body }), app.env, { waitUntil() {} });
  res.writeHead(out.status, Object.fromEntries(out.headers));
  res.end(Buffer.from(await out.arrayBuffer()));
}).listen(port, "127.0.0.1", () => console.log(`http://127.0.0.1:${port}`));
