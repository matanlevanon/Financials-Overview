// Shared by the tests and the demo server: an env, a signed-in session and the Worker.
import { randomBytes, createHmac } from "node:crypto";
import worker from "../worker.js";
import { createD1 } from "./d1.mjs";
import { seed, NOW } from "./demo.mjs";

export const EMAIL = "you@example.com";
const SECRET = randomBytes(32).toString("hex");

export function sessionCookie() {
  const payload = Buffer.from(JSON.stringify({ e: EMAIL, x: Date.now() + 86400000 })).toString("base64url");
  return `fin_sess=${payload}.${createHmac("sha256", SECRET).update(payload).digest("base64url")}`;
}

export function makeApp({ now = NOW, env = {} } = {}) {
  const DB = createD1();
  seed(DB, now);
  const fullEnv = { DB, SESSION_SECRET: SECRET, ALLOWED_EMAILS: EMAIL, PLAID_CLIENT_ID: "test-client", PLAID_SECRET: "test-secret", ...env };
  const call = (path, { method = "GET", body, signedIn = true } = {}) => worker.fetch(
    new Request(`https://fin.example${path}`, {
      method, body: body === undefined ? undefined : JSON.stringify(body),
      headers: { ...(signedIn ? { cookie: sessionCookie() } : {}), ...(body === undefined ? {} : { "content-type": "application/json" }) }
    }), fullEnv, { waitUntil() {} });
  return { DB, env: fullEnv, call, html: async (p = "/") => (await call(p)).text(), json: async (p, o) => (await call(p, o)).json() };
}

// Answers Plaid and everything else in memory. Returns the calls made.
export async function withFetch(handler, run) {
  const real = globalThis.fetch, calls = [];
  globalThis.fetch = async (url, init = {}) => {
    const body = init.body ? JSON.parse(init.body) : null;
    calls.push({ url: String(url), body });
    const r = handler(String(url), body) || { status: 503, body: {} };
    return new Response(JSON.stringify(r.body), { status: r.status || 200, headers: { "content-type": "application/json" } });
  };
  try { return { result: await run(), calls }; } finally { globalThis.fetch = real; }
}
