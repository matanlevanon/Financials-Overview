// Finance Overview — Cloudflare Worker.
// Pulls US accounts from Plaid on a daily cron, stores them in D1, serves the
// dashboard. Bank linking happens in-browser at /link, so no local machine is
// involved at any point.
//
// Bindings / secrets:
//   DB                          -> D1 database bound as "finance-overview"
//   PLAID_CLIENT_ID             -> from dashboard.plaid.com, Team Settings > Keys
//   PLAID_SECRET                -> the Production secret (Trial plan runs in production)
//   SESSION_SECRET              -> long random string, signs the login cookie
//   GOOGLE_LOGIN_CLIENT_ID      -> OAuth 2.0 Web client (same one as the ads dashboard)
//   GOOGLE_LOGIN_CLIENT_SECRET
//   ALLOWED_EMAILS              -> comma/space separated emails allowed to sign in
// Optional:
//   PLAID_ENV                   -> "production" (default) or "sandbox"
//   OPENFINANCE_API_KEY         -> if set, also pulls from OpenFinance
//   SLACK_WEBHOOK_URL           -> default channel for Slack alerts and rules
//   ALERT_LARGE_TX              -> default 1000
//   ALERT_LOW_BALANCE           -> default 500
//   SYNC_DAYS                   -> days of transaction history, default 30

import { withSecurityHeaders, publicError } from "./vendor/worker-security/dist/index.js";
const SESSION_COOKIE = "fin_sess";
const STATE_COOKIE = "fin_oauth_state";
const SESSION_DAYS = 30;
const enc = new TextEncoder();

// Favicon: three ascending bars, drawn once as SVG and served from /favicon.svg.
const FAVICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="32" height="32" role="img" aria-label="Finance Overview">
  <rect width="32" height="32" rx="7" fill="#0f141b"/>
  <rect x="5"  y="16" width="6" height="11" rx="2" fill="#2a78d6"/>
  <rect x="13" y="11" width="6" height="16" rx="2" fill="#3987e5"/>
  <rect x="21" y="5"  width="6" height="22" rx="2" fill="#5598e7"/>
</svg>`;
// 180px PNG for an iOS home-screen pin, where SVG icons are not honoured.
const TOUCH_ICON_B64 = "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";

/* ---------------------------------------------------------------- helpers */

const b64url = (buf) =>
  btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const b64urlDecode = (s) => atob(s.replace(/-/g, "+").replace(/_/g, "/"));
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

async function hmac(secret, msg) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64url(await crypto.subtle.sign("HMAC", key, enc.encode(msg)));
}

function randomHex(bytes = 16) {
  const a = new Uint8Array(bytes);
  crypto.getRandomValues(a);
  return [...a].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function getCookie(request, name) {
  const header = request.headers.get("cookie") || "";
  for (const part of header.split(/;\s*/)) {
    const eq = part.indexOf("=");
    if (eq > 0 && part.slice(0, eq) === name) return part.slice(eq + 1);
  }
  return null;
}

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
  });

// A Plaid error with a Plaid code keeps Plaid's own message, which is written for users.
// Anything else shows an error id, and the detail goes to the log.
const plaidError = (err) =>
  json({ error: publicError(err, undefined, (e) => (e && e.code ? e.message : null)).message }, 502);

const html = (body, status = 200) =>
  new Response(body, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "referrer-policy": "no-referrer"
    }
  });

/* ------------------------------------------------------------------- auth */

async function createSession(env, email) {
  const payload = b64url(enc.encode(JSON.stringify({ e: email, x: Date.now() + SESSION_DAYS * 86400000 })));
  return `${payload}.${await hmac(env.SESSION_SECRET, payload)}`;
}

async function readSession(env, request) {
  const token = getCookie(request, SESSION_COOKIE);
  if (!token || !env.SESSION_SECRET) return null;
  const dot = token.indexOf(".");
  if (dot < 0) return null;
  const payload = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expected = await hmac(env.SESSION_SECRET, payload);
  if (expected.length !== sig.length || expected !== sig) return null;
  try {
    const data = JSON.parse(b64urlDecode(payload));
    return data.x > Date.now() ? data : null;
  } catch {
    return null;
  }
}

const sessionCookie = (value, maxAge) =>
  `${SESSION_COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;

const allowedEmails = (env) =>
  (env.ALLOWED_EMAILS || "").toLowerCase().split(/[,\s]+/).filter(Boolean);

function googleAuthRedirect(env, url) {
  const state = randomHex(16);
  const params = new URLSearchParams({
    client_id: env.GOOGLE_LOGIN_CLIENT_ID,
    redirect_uri: `${url.origin}/auth/callback`,
    response_type: "code",
    scope: "openid email",
    state,
    prompt: "select_account"
  });
  return new Response(null, {
    status: 302,
    headers: {
      location: `https://accounts.google.com/o/oauth2/v2/auth?${params}`,
      "set-cookie": `${STATE_COOKIE}=${state}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600`
    }
  });
}

async function googleAuthCallback(env, request, url) {
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  const expectedState = getCookie(request, STATE_COOKIE);
  const fail = (msg) => new Response(null, { status: 302, headers: { location: `/?error=${encodeURIComponent(msg)}` } });

  if (!code || !state || !expectedState || state !== expectedState) {
    return fail("Sign-in state mismatch. Please try again.");
  }

  const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: env.GOOGLE_LOGIN_CLIENT_ID,
      client_secret: env.GOOGLE_LOGIN_CLIENT_SECRET,
      code,
      grant_type: "authorization_code",
      redirect_uri: `${url.origin}/auth/callback`
    })
  });
  if (!tokenRes.ok) return fail("Google sign-in failed. Please try again.");
  const tokens = await tokenRes.json();
  if (!tokens.id_token) return fail("Google sign-in failed (no identity token).");

  const infoRes = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(tokens.id_token)}`);
  if (!infoRes.ok) return fail("Could not verify Google identity.");
  const info = await infoRes.json();
  const email = String(info.email || "").toLowerCase();

  if (info.aud !== env.GOOGLE_LOGIN_CLIENT_ID) return fail("Identity token audience mismatch.");
  if (String(info.email_verified) !== "true") return fail("Google account email is not verified.");
  if (!allowedEmails(env).includes(email)) return fail(`${email} does not have access to this dashboard.`);

  return new Response(null, {
    status: 302,
    headers: { location: "/", "set-cookie": sessionCookie(await createSession(env, email), SESSION_DAYS * 86400) }
  });
}

/* ------------------------------------------------------------------ plaid */

const plaidBase = (env) =>
  (env.PLAID_ENV || "production") === "sandbox"
    ? "https://sandbox.plaid.com"
    : "https://production.plaid.com";

async function plaid(env, path, body = {}) {
  const res = await fetch(`${plaidBase(env)}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ client_id: env.PLAID_CLIENT_ID, secret: env.PLAID_SECRET, ...body })
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error_message || `Plaid ${path} failed (${res.status})`);
    err.code = data.error_code;
    throw err;
  }
  return data;
}

async function listItems(env) {
  const rows = await env.DB.prepare("SELECT item_id, access_token, institution, last_error FROM plaid_items").all();
  return rows.results || [];
}

// An Item whose bank needs the user to re-authenticate (expired session, a new
// 2FA challenge, changed credentials) reports ITEM_LOGIN_REQUIRED. Record it so
// the link page can offer a Reconnect button, and clear it on a good sync.
async function setItemError(env, itemId, code) {
  await env.DB.prepare("UPDATE plaid_items SET last_error = ? WHERE item_id = ?")
    .bind(code || null, itemId).run();
}

async function fetchItem(env, item, startDate, endDate) {
  const bal = await plaid(env, "/accounts/balance/get", { access_token: item.access_token });

  const accounts = bal.accounts.map((a) => ({
    id: a.account_id,
    item_id: item.item_id,
    source: item.institution || "plaid",
    name: a.name || a.official_name || "Account",
    type: a.subtype || a.type || null,
    currency: a.balances.iso_currency_code || "USD",
    balance: Number(a.balances.current ?? 0),
    available: a.balances.available == null ? null : Number(a.balances.available),
    // Plaid exposes the credit limit directly. Many issuers (Capital One among
    // them) return limit but leave available null, so read both.
    creditLimit: a.balances.limit == null ? null : Number(a.balances.limit)
  }));

  const transactions = [];
  let offset = 0;

  for (let page = 0; page < 10; page++) {
    let tx;
    try {
      tx = await plaid(env, "/transactions/get", {
        access_token: item.access_token,
        start_date: startDate,
        end_date: endDate,
        options: { count: 500, offset }
      });
    } catch (err) {
      // Right after linking, Plaid is still pulling history. Skip this run.
      if (err.code === "PRODUCT_NOT_READY") break;
      throw err;
    }

    for (const t of tx.transactions) {
      transactions.push({
        id: t.transaction_id,
        account_id: t.account_id,
        date: t.date,
        name: t.merchant_name || t.name || "Transaction",
        // Plaid reports positive for money out. Flip so the dashboard shows
        // outflow as negative.
        amount: -Number(t.amount ?? 0),
        currency: t.iso_currency_code || "USD",
        category: (t.personal_finance_category && t.personal_finance_category.primary) || null,
        pending: Boolean(t.pending),
        // When a pending charge posts, Plaid issues it a NEW transaction_id and
        // points pending_transaction_id at the old one. Without acting on this
        // both copies survive the upsert and the purchase is counted twice.
        replaces: t.pending_transaction_id || null
      });
    }

    offset += tx.transactions.length;
    if (!tx.transactions.length || offset >= (tx.total_transactions ?? offset)) break;
  }

  return { accounts, transactions };
}

// Investment holdings. Included on the Plaid Trial plan. Items with no
// investment accounts return PRODUCTS_NOT_SUPPORTED, which is not an error
// worth surfacing.
async function fetchHoldings(env, item) {
  let r;
  try {
    r = await plaid(env, "/investments/holdings/get", { access_token: item.access_token });
  } catch (err) {
    // Consent is granted per product when you link, so an institution linked
    // for transactions alone answers with a code rather than positions. Carry
    // the code back instead of swallowing it, so an empty panel has a reason.
    if (["PRODUCTS_NOT_SUPPORTED", "PRODUCT_NOT_READY", "NO_INVESTMENT_ACCOUNTS",
         "INVALID_PRODUCT", "ADDITIONAL_CONSENT_REQUIRED"].includes(err.code)) {
      const skipped = [];
      skipped.note = err.code;
      return skipped;
    }
    throw err;
  }
  const sec = Object.fromEntries((r.securities || []).map((s) => [s.security_id, s]));
  return (r.holdings || []).map((h) => {
    const s = sec[h.security_id] || {};
    return {
      // one row per account+security, so a re-sync updates rather than duplicates
      id: `${h.account_id}:${h.security_id}`,
      account_id: h.account_id,
      ticker: s.ticker_symbol || null,
      name: s.name || s.ticker_symbol || "Holding",
      type: s.type || null,
      sector: s.sector || null,
      quantity: h.quantity == null ? null : Number(h.quantity),
      cost_basis: h.cost_basis == null ? null : Number(h.cost_basis),
      value: Number(h.institution_value ?? 0),
      currency: h.iso_currency_code || "USD"
    };
  });
}

async function fetchFromPlaid(env) {
  const items = await listItems(env);
  const days = Number(env.SYNC_DAYS || 180);
  const startDate = new Date(Date.now() - days * 86400000).toISOString().slice(0, 10);
  const endDate = new Date().toISOString().slice(0, 10);

  const accounts = [];
  const transactions = [];
  const holdings = [];
  const errors = [];

  for (const item of items) {
    try {
      const r = await fetchItem(env, item, startDate, endDate);
      accounts.push(...r.accounts);
      transactions.push(...r.transactions);
      try {
        const hs = await fetchHoldings(env, item);
        holdings.push(...hs);
        if (hs.note) errors.push(`${item.institution || item.item_id} holdings: ${hs.note}`);
      } catch (err) {
        errors.push(`${item.institution || item.item_id} holdings: ${err.message}`);
      }
      if (item.last_error) await setItemError(env, item.item_id, null);
    } catch (err) {
      // One broken connection must not stop the others syncing.
      errors.push(`${item.institution || item.item_id}: ${err.message}`);
      if (err.code) await setItemError(env, item.item_id, err.code);
    }
  }

  return { accounts, transactions, holdings, errors };
}

/* ------------------------------------------------------------ open finance */

const unwrap = (body, key) => {
  if (Array.isArray(body)) return body;
  for (const k of [key, "data", "results", "items"]) {
    if (body && Array.isArray(body[k])) return body[k];
  }
  return [];
};

async function fetchFromOpenFinance(env) {
  const base = env.OPENFINANCE_URL || "https://api.openfinance.sh";
  const call = async (path, params = {}) => {
    const url = new URL(path, base);
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== null) url.searchParams.set(k, String(v));
    }
    const res = await fetch(url, { headers: { authorization: `Bearer ${env.OPENFINANCE_API_KEY}` } });
    if (!res.ok) throw new Error(`OpenFinance ${path}: ${res.status}`);
    return res.json();
  };

  const accounts = unwrap(await call("/api/accounts"), "accounts").map((a) => ({
    id: String(a.id),
    source: "openfinance",
    name: a.name || a.officialName || "Account",
    type: a.subtype || a.type || null,
    currency: a.isoCurrencyCode || "USD",
    balance: Number(a.currentBalance ?? 0),
    available: a.availableBalance == null ? null : Number(a.availableBalance)
  }));

  const currencyOf = new Map(accounts.map((a) => [a.id, a.currency]));
  const days = Number(env.SYNC_DAYS || 180);
  const startDate = new Date(Date.now() - days * 86400000).toISOString().slice(0, 10);
  const transactions = [];
  let cursor = null;

  for (let page = 0; page < 20; page++) {
    const body = await call("/api/transactions", { startDate, limit: 250, cursor });
    const rows = unwrap(body, "transactions");
    if (!rows.length) break;
    for (const t of rows) {
      const accountId = String(t.accountId);
      transactions.push({
        id: String(t.id),
        account_id: accountId,
        date: String(t.date).slice(0, 10),
        name: t.merchantName || t.name || "Transaction",
        amount: -Number(t.amount ?? 0),
        currency: currencyOf.get(accountId) || "USD",
        category: t.category || null,
        pending: Boolean(t.pending)
      });
    }
    cursor = body && (body.nextCursor || body.cursor);
    if (!cursor) break;
  }

  return { accounts, transactions };
}

/* ------------------------------------------------------------------ store */

// Holdings are a full snapshot each sync: replace rather than merge, so a
// position you sold disappears instead of lingering.
async function storeHoldings(env, holdings) {
  const now = new Date().toISOString();
  const accountIds = [...new Set(holdings.map((h) => h.account_id))];
  for (let i = 0; i < accountIds.length; i += 40) {
    const c = accountIds.slice(i, i + 40);
    await env.DB.prepare(
      `DELETE FROM holdings WHERE account_id IN (${c.map(() => "?").join(",")})`
    ).bind(...c).run();
  }
  const stmts = holdings.map((h) => env.DB.prepare(
    `INSERT INTO holdings (id, account_id, ticker, name, type, sector, quantity, cost_basis, value, currency, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET
       quantity=excluded.quantity, cost_basis=excluded.cost_basis,
       value=excluded.value, updated_at=excluded.updated_at`
  ).bind(h.id, h.account_id, h.ticker, h.name, h.type, h.sector,
         h.quantity, h.cost_basis, h.value, h.currency, now));
  for (let i = 0; i < stmts.length; i += 40) await env.DB.batch(stmts.slice(i, i + 40));
}

async function store(env, accounts, transactions) {
  const now = new Date().toISOString();
  const stmts = [];

  for (const a of accounts) {
    stmts.push(env.DB.prepare(
      `INSERT INTO accounts (id, item_id, source, name, type, currency, balance, available, credit_limit, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         item_id=excluded.item_id, name=excluded.name, source=excluded.source,
         balance=excluded.balance, available=excluded.available,
         credit_limit=excluded.credit_limit, updated_at=excluded.updated_at`
    ).bind(a.id, a.item_id ?? null, a.source, a.name, a.type || null, a.currency, a.balance,
           a.available ?? null, a.creditLimit ?? null, now));
  }

  for (const t of transactions) {
    stmts.push(env.DB.prepare(
      `INSERT INTO transactions (id, account_id, date, name, amount, currency, category, pending, synced_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         amount=excluded.amount, pending=excluded.pending, synced_at=excluded.synced_at`
    ).bind(t.id, t.account_id, t.date, t.name, t.amount, t.currency, t.category || null, t.pending ? 1 : 0, now));
  }

  // Remove pending rows that have since posted under a new id.
  const superseded = transactions.map((t) => t.replaces).filter(Boolean);
  for (let i = 0; i < superseded.length; i += 50) {
    const chunk = superseded.slice(i, i + 50);
    await env.DB.prepare(
      `DELETE FROM transactions WHERE id IN (${chunk.map(() => "?").join(",")})`
    ).bind(...chunk).run();
  }

  // D1 caps how much one batch can carry, so chunk it.
  for (let i = 0; i < stmts.length; i += 50) {
    await env.DB.batch(stmts.slice(i, i + 50));
  }
}

/* ------------------------------------------------------------ alert rules */

// Rules you set in the dashboard's Alerts dialog. Each one is a filter over new
// transactions. Every condition left empty matches anything, so a rule with
// only "money in" and "not USD" fires on every foreign currency deposit.
//
// The table is created on first use, so a deploy needs no manual migration.
// schema.sql carries the same statement for a fresh database.
const RULES_DDL = `CREATE TABLE IF NOT EXISTS alert_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  account_id TEXT,
  currency TEXT,
  direction TEXT,
  min_amount REAL,
  category TEXT,
  match TEXT,
  include_pending INTEGER NOT NULL DEFAULT 0,
  webhook TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
)`;
let rulesTableReady = false;
async function ensureRulesTable(env) {
  if (rulesTableReady) return;
  await env.DB.prepare(RULES_DDL).run();
  rulesTableReady = true;
}

// Shared by the Worker and the dashboard page, which injects this exact source
// so the "would have matched" preview in the dialog cannot drift from what the
// Worker actually sends. Keep it self-contained: no outside names.
//   rule: a row from alert_rules
//   tx:   { amount, currency, category, name, pending, date }
//   acct: { id }
function ruleMatches(rule, tx, acct) {
  if (!rule || !tx) return false;
  if (tx.pending && !rule.include_pending) return false;
  if (rule.account_id && (!acct || rule.account_id !== acct.id)) return false;
  const cur = String(tx.currency || "").toUpperCase();
  if (rule.currency) {
    const c = String(rule.currency).toUpperCase();
    if (c.charAt(0) === "!") { if (cur === c.slice(1)) return false; }
    else if (cur !== c) return false;
  }
  const amt = Number(tx.amount) || 0;
  if (rule.direction === "in" && !(amt > 0)) return false;
  if (rule.direction === "out" && !(amt < 0)) return false;
  if (rule.category && tx.category !== rule.category) return false;
  if (rule.match && String(tx.name || "").toLowerCase().indexOf(String(rule.match).toLowerCase()) === -1) return false;
  if (rule.min_amount != null && rule.min_amount !== "") {
    const min = Number(rule.min_amount);
    if (isFinite(min) && min > 0) {
      // Compared in the transaction's own currency. Plaid accounts are
      // almost always dollars, so there is no conversion here.
      const v = Math.abs(amt);
      if (v < min) return false;
    }
  }
  // Only transactions dated from three days before the rule was created, to
  // allow for bank posting lag. Without the cutoff a new rule would fire on the
  // whole 30-day window the next sync re-sends.
  if (rule.created_at) {
    const d = new Date(String(rule.created_at).slice(0, 10) + "T00:00:00Z");
    d.setUTCDate(d.getUTCDate() - 3);
    if (String(tx.date || "").slice(0, 10) < d.toISOString().slice(0, 10)) return false;
  }
  return true;
}

const RULE_DIRECTIONS = new Set(["", "in", "out"]);

// Turns whatever the dialog posted into a clean row, or throws a message the
// dialog shows as is.
function cleanRule(body) {
  const str = (v, max = 200) => (v == null ? "" : String(v).trim().slice(0, max));
  const name = str(body.name, 80);
  if (!name) throw new Error("Give the rule a name");
  const direction = str(body.direction);
  if (!RULE_DIRECTIONS.has(direction)) throw new Error("Unknown direction");
  const currency = str(body.currency, 4).toUpperCase();
  if (currency && !/^!?[A-Z]{3}$/.test(currency)) throw new Error("Currency must be a 3-letter code");
  let min = null;
  if (body.min_amount !== null && body.min_amount !== undefined && String(body.min_amount).trim() !== "") {
    min = Number(body.min_amount);
    if (!isFinite(min) || min < 0) throw new Error("Minimum amount must be a positive number");
  }
  const webhook = str(body.webhook, 300);
  if (webhook && !/^https:\/\/hooks\.slack\.com\//.test(webhook)) {
    throw new Error("Slack webhook must start with https://hooks.slack.com/");
  }
  return {
    name, account_id: str(body.account_id) || null,
    currency: currency || null, direction: direction || null,
    min_amount: min, category: str(body.category, 40) || null,
    match: str(body.match, 80) || null, include_pending: body.include_pending ? 1 : 0,
    enabled: body.enabled === false || body.enabled === 0 ? 0 : 1, webhook: webhook || null
  };
}

async function listRules(env) {
  await ensureRulesTable(env);
  const r = await env.DB.prepare("SELECT * FROM alert_rules ORDER BY id").all();
  return r.results || [];
}

async function postSlack(url, text) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ text })
  });
  if (!res.ok) throw new Error(`Slack returned ${res.status}`);
}

function ruleMessage(tag, rule, tx, acct) {
  const amt = Number(tx.amount) || 0;
  const verb = amt > 0 ? "Money in" : "Money out";
  const figure = Math.abs(amt).toLocaleString("en-US", { maximumFractionDigits: 2 });
  return `${tag}${rule.name}: ${verb} ${figure} ${tx.currency} · ${acct ? acct.name : tx.account_id} · ${tx.name} · ${tx.date}` +
    (tx.pending ? " (pending)" : "");
}

// Evaluated on every sync and every Israeli push, on the transactions that
// batch carried. Deduped per rule and transaction through alerts_log.
async function runRules(env, transactions, tag) {
  if (!transactions.length) return [];
  const rules = (await listRules(env)).filter((r) => r.enabled);
  if (!rules.length) return [];
  const acctRows = await env.DB.prepare("SELECT id, name, currency FROM accounts").all();
  const accts = new Map((acctRows.results || []).map((a) => [a.id, a]));
  const ovRows = await env.DB.prepare("SELECT merchant, category FROM category_overrides").all();
  const overrides = new Map((ovRows.results || []).map((o) => [o.merchant, o.category]));

  const out = [];
  for (const t of transactions) {
    const tx = { ...t, category: overrides.get(t.name) || t.category || "OTHER" };
    const acct = accts.get(t.account_id);
    for (const r of rules) {
      if (!ruleMatches(r, tx, acct)) continue;
      const webhook = r.webhook || env.SLACK_WEBHOOK_URL;
      if (!webhook) continue;
      out.push({ key: `rule:${r.id}:${t.id}`, message: ruleMessage(tag, r, tx, acct), webhook });
    }
  }
  return out;
}

/* ----------------------------------------------------------------- alerts */

// Moving money between your own accounts is not spending, so it never alerts.
const ALERT_SKIP_CATEGORIES = new Set(["LOAN_PAYMENTS", "TRANSFER_IN", "TRANSFER_OUT"]);
// Only cash accounts can be "low". A credit card at zero is paid off, and a
// brokerage balance is holdings rather than spendable cash.
const DEPOSIT_TYPES = new Set(["checking", "savings", "money market", "cash management", "prepaid"]);

// Deduped through alerts_log, otherwise a daily cron re-sends the same alert
// every run for as long as the condition holds.
async function runAlerts(env, accounts, transactions) {
  const webhook = env.SLACK_WEBHOOK_URL;

  const largeTx = Number(env.ALERT_LARGE_TX || 1000);
  const lowBalance = Number(env.ALERT_LOW_BALANCE || 500);
  // Incoming webhooks cannot override the app name or icon per message, so if
  // this webhook lives on a shared app the text has to say who is speaking.
  const tag = env.ALERT_PREFIX === "" ? "" : (env.ALERT_PREFIX || "*Finance*") + "  ";
  const candidates = [];
  const recovered = [];

  // The two fixed alerts need the default webhook. Rules can carry their own,
  // so they run either way.
  for (const a of webhook ? accounts : []) {
    if (!DEPOSIT_TYPES.has(String(a.type || "").toLowerCase())) continue;
    const key = `low_balance:${a.id}`;
    if (a.balance < lowBalance) {
      candidates.push({
        key,
        message: `${tag}Low balance: ${a.name} at ${a.balance.toLocaleString()} ${a.currency}`
      });
    } else {
      // Back above the line: forget the old alert so the next dip fires again.
      recovered.push(key);
    }
  }
  for (const t of webhook ? transactions : []) {
    if (ALERT_SKIP_CATEGORIES.has(t.category)) continue;
    if (Math.abs(t.amount) >= largeTx) {
      candidates.push({
        key: `large_tx:${t.id}`,
        message: `${tag}Large transaction: ${t.name} for ${t.amount.toLocaleString()} ${t.currency} on ${t.date}`
      });
    }
  }

  for (const c of candidates) c.webhook = webhook;
  // A broken rule must not stop the fixed alerts, so its error is logged and
  // the run carries on.
  try {
    candidates.push(...await runRules(env, transactions, tag));
  } catch (err) {
    console.log("rules failed: " + err.message);
  }

  if (recovered.length) {
    const ph = recovered.map(() => "?").join(",");
    await env.DB.prepare(`DELETE FROM alerts_log WHERE rule IN (${ph})`).bind(...recovered).run();
  }
  if (!candidates.length) return 0;

  // D1 caps bound parameters at 100 per statement, so look keys up in chunks.
  const already = new Set();
  for (let i = 0; i < candidates.length; i += 90) {
    const chunk = candidates.slice(i, i + 90);
    const seen = await env.DB.prepare(
      `SELECT rule FROM alerts_log WHERE rule IN (${chunk.map(() => "?").join(",")})`
    ).bind(...chunk.map((c) => c.key)).all();
    for (const r of seen.results || []) already.add(r.rule);
  }
  const fresh = candidates.filter((c) => !already.has(c.key));
  if (!fresh.length) return 0;

  const sentAt = new Date().toISOString();
  // Capped per run: a Worker gets 50 outbound requests per invocation on the
  // free plan, and the bank fetches already used some. The rest go next run.
  // Only what Slack accepted goes into the log, so a failed post retries.
  const sent = [];
  for (const c of fresh.slice(0, 25)) {
    try { await postSlack(c.webhook, c.message); sent.push(c); }
    catch (err) { console.log("slack post failed: " + err.message); }
  }
  if (!sent.length) return 0;
  await env.DB.batch(sent.map((c) =>
    env.DB.prepare("INSERT INTO alerts_log (rule, message, sent_at) VALUES (?, ?, ?)")
      .bind(c.key, c.message, sentAt)
  ));
  return sent.length;
}

async function syncNow(env) {
  const accounts = [];
  const transactions = [];
  const holdings = [];
  const errors = [];

  if (env.PLAID_CLIENT_ID && env.PLAID_SECRET) {
    const r = await fetchFromPlaid(env);
    accounts.push(...r.accounts);
    transactions.push(...r.transactions);
    holdings.push(...(r.holdings || []));
    errors.push(...r.errors);
  }

  if (env.OPENFINANCE_API_KEY) {
    try {
      const r = await fetchFromOpenFinance(env);
      accounts.push(...r.accounts);
      transactions.push(...r.transactions);
    } catch (err) {
      errors.push(`openfinance: ${err.message}`);
    }
  }

  await store(env, accounts, transactions);
  if (holdings.length) await storeHoldings(env, holdings);
  const alerts = await runAlerts(env, accounts, transactions);

  return { ok: true, accounts: accounts.length, transactions: transactions.length,
           holdings: holdings.length, alerts, errors };
}

/* -------------------------------------------------------------- link page */

function linkPage() {
  return `<!doctype html>
<html><head><meta charset="utf-8"><title>Link a bank — Finance Overview</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml"><link rel="apple-touch-icon" href="/apple-touch-icon.png"><meta name="theme-color" content="#0f141b">
<meta name="viewport" content="width=device-width,initial-scale=1">
<script src="https://cdn.plaid.com/link/v2/stable/link-initialize.js"></script>
<style>
body{font-family:system-ui,sans-serif;background:#0b0f14;color:#e6e6e6;margin:0;padding:32px;max-width:640px}
h1{font-size:18px;font-weight:500;margin:0 0 4px}
.sub{color:#8a8f98;font-size:13px;margin-bottom:24px}
button{background:#2f6fed;color:#fff;border:0;border-radius:8px;padding:11px 20px;font-size:14px;cursor:pointer}
button:hover{background:#265fd0}
button:disabled{opacity:.5;cursor:default}
button.small{background:#1d2630;border:1px solid #2c3743;padding:4px 10px;font-size:12px}
button.small:hover{background:#243040}
button.danger{border-color:#e66767;color:#e66767}
button.danger:hover{background:rgba(230,103,103,.12);color:#fff}
td.act{text-align:right;white-space:nowrap}
.dupe{color:#fab219;font-size:11px}
#status{margin-top:16px;font-size:13px;color:#8a8f98;white-space:pre-wrap}
.warn{color:#e0a45e}.ok{color:#6ac48a}
a{color:#8a8f98;font-size:13px}
table{width:100%;border-collapse:collapse;margin:24px 0;font-size:13px}
th{text-align:left;color:#8a8f98;font-weight:400;font-size:11px;text-transform:uppercase;padding:6px 10px;border-bottom:1px solid #232b34}
td{padding:8px 10px;border-bottom:1px solid #171d24}
html{-webkit-text-size-adjust:100%;text-size-adjust:100%}
@media(max-width:700px){
  body{padding:20px 14px 32px;font-size:15px}
  h1{font-size:21px}
  .sub,a,#status{font-size:14.5px}
  button{width:100%;min-height:48px;font-size:16px}
  button.small{width:auto;min-height:40px;padding:8px 14px;font-size:14px}
  table{font-size:14.5px;display:block;overflow-x:auto}
  th{font-size:12px}
  td{padding:12px 8px}
  .dupe{font-size:13px}
}
</style></head>
<body>
<h1>Link a bank</h1>
<div class="sub">Opens your bank's own login. Credentials go to Plaid, never to this app.</div>

<div id="linked"></div>
<button id="go">Connect an account</button>
<div id="status"></div>
<p style="margin-top:28px"><a href="/">Back to dashboard</a></p>

<script>
const status = document.getElementById('status');

async function loadLinked() {
  const res = await fetch('/api/link/list');
  const body = await res.json();
  const el = document.getElementById('linked');
  if (!body.items || !body.items.length) { el.innerHTML = ''; return; }
  const seen = {};
  body.items.forEach(i => { seen[i.institution] = (seen[i.institution] || 0) + 1; });

  el.innerHTML = '<table><thead><tr><th>Linked</th><th>Added</th><th>Status</th><th></th></tr></thead><tbody>' +
    body.items.map(i => {
      const broken = i.last_error === 'ITEM_LOGIN_REQUIRED';
      const cell = broken
        ? '<span class="warn">Needs reconnect</span> <button class="small" data-item="' + i.item_id + '">Reconnect</button>'
        : (i.last_error ? '<span class="warn">' + i.last_error + '</span>' : '<span class="ok">OK</span>');
      const dupe = seen[i.institution] > 1 ? ' <span class="dupe">linked ' + seen[i.institution] + 'x</span>' : '';
      return '<tr><td>' + i.institution + dupe + '</td><td>' + i.added_at.slice(0,10) + '</td><td>' + cell +
        '</td><td class="act"><button class="small" data-inv="' + i.item_id + '">Add investments</button> ' +
        '<button class="small danger" data-rm="' + i.item_id + '">Remove</button></td></tr>';
    }).join('') + '</tbody></table>' +
    '<p class="sub" style="margin-top:10px">Removing revokes the connection at Plaid and deletes its accounts and ' +
    'transactions from your database. On the Plaid Trial plan this does not free a slot.</p>';

  el.querySelectorAll('button[data-item]').forEach(b => {
    b.onclick = () => openLink(b.getAttribute('data-item'), b);
  });
  // Positions need the investments product, which is consented per institution
  // at link time. Anything linked before that consent existed needs this once.
  el.querySelectorAll('button[data-inv]').forEach(b => {
    b.onclick = () => openLink(b.getAttribute('data-inv'), b, true);
  });
  // Two-step confirm rather than a browser dialog.
  el.querySelectorAll('button[data-rm]').forEach(b => {
    b.onclick = async () => {
      if (b.dataset.armed !== '1') {
        el.querySelectorAll('button[data-rm]').forEach(o => {
          o.dataset.armed = ''; o.textContent = 'Remove';
        });
        b.dataset.armed = '1'; b.textContent = 'Confirm?';
        setTimeout(() => { if (b.dataset.armed === '1') { b.dataset.armed=''; b.textContent='Remove'; } }, 5000);
        return;
      }
      b.disabled = true; b.textContent = 'Removing...';
      status.textContent = '';
      try {
        const res = await fetch('/api/link/remove', {
          method: 'POST', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ item_id: b.getAttribute('data-rm') })
        });
        const r = await res.json();
        if (!res.ok) throw new Error(r.error || res.status);
        status.textContent = 'Removed ' + r.institution + ', ' + r.accounts + ' account(s) deleted' +
          (r.revoked ? '.' : '. Plaid revoke failed, remove it from your Plaid dashboard too.');
        loadLinked();
      } catch (err) {
        status.textContent = 'Failed: ' + err.message;
        b.disabled = false; b.textContent = 'Remove';
      }
    };
  });
}
loadLinked();

// itemId set = update mode, re-authenticating an existing connection.
async function openLink(itemId, btn, investments) {
  btn.disabled = true;
  status.textContent = 'Preparing...';
  try {
    const res = await fetch('/api/link/token', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(itemId ? { item_id: itemId, investments: !!investments } : {})
    });
    const body = await res.json();
    if (!res.ok) throw new Error(body.error || 'could not create link token');
    status.textContent = '';
    Plaid.create({
      token: body.link_token,
      onSuccess: async (public_token) => {
        // In update mode the access_token is unchanged, so there is nothing
        // to exchange. Only a fresh link produces a token worth saving.
        if (body.update) {
          status.textContent = investments
            ? 'Investments added. Press Sync now on the dashboard.'
            : 'Reconnected. Press Sync now on the dashboard.';
          btn.disabled = false;
          loadLinked();
          return;
        }
        status.textContent = 'Saving connection...';
        const ex = await fetch('/api/link/exchange', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ public_token })
        });
        const exBody = await ex.json();
        if (!ex.ok) { status.textContent = 'Failed: ' + (exBody.error || ex.status); btn.disabled = false; return; }
        status.textContent = 'Linked ' + exBody.institution + '. Transactions can take a minute to appear.';
        btn.disabled = false;
        loadLinked();
      },
      onExit: (err) => {
        status.textContent = err ? ('Exited: ' + (err.display_message || err.error_message || '')) : '';
        btn.disabled = false;
      }
    }).open();
  } catch (err) {
    status.textContent = 'Failed: ' + err.message;
    btn.disabled = false;
  }
}

document.getElementById('go').onclick = (e) => openLink(null, e.target);
</script>
</body></html>`;
}

/* -------------------------------------------------------------- dashboard */

async function handleDashboard(env, email) {
  const acctRows = await env.DB.prepare("SELECT * FROM accounts ORDER BY balance DESC").all();
  const txRows = await env.DB.prepare(
    "SELECT date, name, amount, currency, category, account_id, pending FROM transactions ORDER BY date DESC LIMIT 800"
  ).all();
  const holdRows = await env.DB.prepare("SELECT * FROM holdings ORDER BY value DESC").all();
  const ovRows = await env.DB.prepare("SELECT merchant, category FROM category_overrides").all();
  const overrides = Object.fromEntries((ovRows.results || []).map((r) => [r.merchant, r.category]));
  const lastSync = (acctRows.results[0] && acctRows.results[0].updated_at) || null;

  const accounts = (acctRows.results || []).map((a) => ({
    id: a.id,
    src: a.source,
    name: a.name,
    type: a.type || "",
    cur: a.currency,
    bal: Number(a.balance) || 0,
    limit: a.type !== "credit card" ? null
      : a.manual_limit != null ? Number(a.manual_limit)
      : a.credit_limit != null ? Number(a.credit_limit)
      : a.available != null ? Number(a.available) + Number(a.balance)
      : null,
    manual: a.manual_limit != null,
    reported: a.type !== "credit card" ? null
      : a.credit_limit != null ? Number(a.credit_limit)
      : a.available != null ? Number(a.available) + Number(a.balance)
      : null
  }));

  const tx = (txRows.results || []).map((t) => ({
    date: t.date,
    name: t.name,
    amount: Number(t.amount) || 0,
    cur: t.currency || "USD",
    category: overrides[t.name] || t.category || "OTHER",
    account: t.account_id,
    pending: t.pending ? 1 : 0
  }));

  const holdings = (holdRows.results || []).map((h) => ({
    account: h.account_id, ticker: h.ticker, name: h.name, type: h.type,
    qty: h.quantity, cost: h.cost_basis, value: Number(h.value) || 0
  }));

  const payload = JSON.stringify({ accounts, tx, holdings, overrides, email, lastSync })
    .replace(/</g, "\\u003c");

  return html(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Finance Overview</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml"><link rel="apple-touch-icon" href="/apple-touch-icon.png"><meta name="theme-color" content="#0f141b">
<meta name="viewport" content="width=device-width,initial-scale=1">
<script>
// Saved choice wins, otherwise follow the phone or computer setting.
(function(){var t=null;try{t=localStorage.getItem("fin-theme");}catch(e){}
if(t!=="light"&&t!=="dark")t=window.matchMedia&&matchMedia("(prefers-color-scheme: light)").matches?"light":"dark";
document.documentElement.setAttribute("data-theme",t);
var m=document.querySelector('meta[name="theme-color"]');if(m)m.content=t==="light"?"#f4f4f1":"#0f141b";})();
</script>
<style>
:root{color-scheme:dark;
  --plane:#0a0e13;--card:#141a21;--text-primary:#fff;--text-secondary:#c3c2b7;--muted:#898781;
  --grid:#1e252e;--baseline:#2c3540;--border:rgba(255,255,255,.10);
  --assets:#3987e5;--debt:#e66767;--good:#0ca30c;
  --s500:#256abf;--s450:#2a78d6;--s400:#3987e5;--s350:#5598e7;--s300:#6da7ec;
  --sel:rgba(57,135,229,.14);--sel-line:#3987e5}
:root[data-theme="light"]{color-scheme:light;
  --plane:#f4f4f1;--card:#fff;--text-primary:#0b0b0b;--text-secondary:#52514e;--muted:#6f6e69;
  --grid:#e1e0d9;--baseline:#c3c2b7;--border:rgba(11,11,11,.10);
  --assets:#2a78d6;--debt:#e34948;--good:#006300;--sel:rgba(42,120,214,.10);--sel-line:#2a78d6}
*{box-sizing:border-box}
body{margin:0;background:var(--plane);color:var(--text-primary);
  font-family:system-ui,-apple-system,"Segoe UI",sans-serif;padding:14px 16px 20px;font-size:13px}

header{display:flex;justify-content:space-between;align-items:center;gap:14px;flex-wrap:wrap;margin-bottom:10px}
h1{font-size:14px;font-weight:600;margin:0}
.sub{color:var(--muted);font-size:11.5px}
.who{color:var(--muted);font-size:11.5px}
.who a{color:var(--muted)}
button,a.btn{background:var(--card);color:var(--text-secondary);border:1px solid var(--border);
  border-radius:7px;padding:5px 10px;font-size:11.5px;cursor:pointer;font-family:inherit;
  text-decoration:none;display:inline-block}
button:hover,a.btn:hover{border-color:var(--muted);color:var(--text-primary)}
button:disabled{opacity:.5;cursor:default}
.controls{display:flex;gap:6px;flex-wrap:wrap;align-items:center}

.filterbar{display:flex;align-items:center;gap:7px;flex-wrap:wrap;margin-bottom:10px;min-height:26px;
  font-size:11.5px;color:var(--muted)}
.chip{display:inline-flex;align-items:center;gap:6px;background:var(--sel);border:1px solid var(--sel-line);
  border-radius:999px;padding:3px 7px 3px 10px;color:var(--text-primary);font-size:11.5px}
.chip button{background:none;border:0;color:var(--text-secondary);padding:0 2px;font-size:13px;line-height:1}

/* tiles take two thirds, transactions the right third */
.page{display:grid;grid-template-columns:2fr 1fr;gap:12px;align-items:start}
@media(max-width:1150px){.page{grid-template-columns:1fr}}
.colL{display:flex;flex-direction:column;gap:9px;min-width:0}
.colR{min-width:0}

.card{background:var(--card);border:1px solid var(--border);border-radius:11px;padding:10px 12px;min-width:0;overflow:hidden}
.card-head{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:2px}
.card h2{font-size:11.5px;font-weight:600;margin:0;letter-spacing:.01em}
.card .cap{font-size:10.5px;color:var(--muted);margin-bottom:9px;line-height:1.45}
.btn-clear{font-size:10px;padding:2px 7px;border-radius:5px;flex:none;visibility:hidden}
.btn-clear.on{visibility:visible}

.hero{display:flex;justify-content:space-between;align-items:flex-end;gap:16px;flex-wrap:wrap}
.hero-label{font-size:10px;color:var(--muted);text-transform:uppercase;letter-spacing:.07em;margin-bottom:4px}
.hero-figure{font-size:29px;font-weight:600;line-height:1;letter-spacing:-.02em}
.split{min-width:180px;flex:1;max-width:260px}
.split-bar{display:flex;height:20px;gap:2px;margin-bottom:6px}
.split-seg{border-radius:3px}
.split-seg.a{background:var(--assets)}.split-seg.d{background:var(--debt)}
.split-legend{display:flex;gap:12px;font-size:11px;flex-wrap:wrap}
.split-legend span{display:flex;align-items:center;gap:5px;color:var(--text-secondary)}
.dot{width:8px;height:8px;border-radius:2px}
.dot.a{background:var(--assets)}.dot.d{background:var(--debt)}

.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:8px}
@media(max-width:560px){.kpis{grid-template-columns:1fr 1fr}}
.kpi{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:9px 10px}
.kpi .k{font-size:10px;color:var(--muted);margin-bottom:3px}
.kpi .v{font-size:16px;font-weight:600;letter-spacing:-.01em}
.kpi .d{font-size:10px;color:var(--text-secondary);margin-top:2px;line-height:1.35}
.kpi .d.good{color:var(--good)}

/* Three independent stacks rather than a grid. Grid would align row heights
   and leave a gap under every short tile. Each column packs its own cards. */
.panels{display:flex;gap:9px;align-items:flex-start}
.pcol{flex:1 1 0;min-width:0;display:flex;flex-direction:column;gap:9px}
@media(max-width:1150px){.panels{flex-wrap:wrap}.pcol{flex:1 1 300px}}
@media(max-width:700px){.panels{flex-direction:column;align-items:stretch}.pcol{flex:1 1 auto}}

.row{margin:0 -6px 2px;padding:5px 6px 6px;border-radius:6px;cursor:pointer;border:1px solid transparent}
.row:hover{background:var(--sel)}
.row.sel{background:var(--sel);border-color:var(--sel-line)}
.row.dim{opacity:.32}
.row-top{display:flex;justify-content:space-between;font-size:11.5px;margin-bottom:4px;gap:8px;min-width:0}
.row-name{color:var(--text-secondary);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0;flex:1 1 auto}
.row.sel .row-name{color:var(--text-primary)}
.row-val{color:var(--text-primary);font-weight:500;flex:none;font-variant-numeric:tabular-nums}
.track{height:6px;background:var(--grid);border-radius:3px;overflow:hidden}
.fill{height:100%;border-radius:3px}
.meta{font-size:9.5px;color:var(--muted);margin-top:3px;display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.badge{font-size:9px;border:1px solid var(--border);border-radius:3px;padding:0 4px;color:var(--muted)}
.row.grp{cursor:default}
.subs{margin-top:6px;display:flex;flex-direction:column;gap:1px}
.sub{display:flex;justify-content:space-between;align-items:baseline;gap:8px;font-size:10.5px;
  padding:3px 6px;border-radius:4px;cursor:pointer;border:1px solid transparent}
.sub:hover{background:var(--sel)}
.sub.nolink{cursor:default}.sub.nolink:hover{background:none}
.sub.sel{background:var(--sel);border-color:var(--sel-line)}
.sub-cur{color:var(--muted);font-weight:600;letter-spacing:.04em}
.sub-val{color:var(--text-primary);font-variant-numeric:tabular-nums}
@media(max-width:700px){.sub{font-size:13px;padding:7px 8px}}

/* category pills, colour is redundant: the label is always present */
.pill{display:inline-flex;align-items:center;gap:4px;font-size:9.5px;padding:1px 6px;border-radius:4px;
  white-space:nowrap;color:var(--text-primary);background:color-mix(in srgb, var(--c) 22%, transparent);
  border:1px solid color-mix(in srgb, var(--c) 55%, transparent)}
.pill i{width:5px;height:5px;border-radius:50%;background:var(--c);flex:none}

/* transactions, Copilot-style grouped list */
.txcard{display:flex;flex-direction:column;position:sticky;top:14px;max-height:calc(100vh - 32px)}
@media(max-width:1150px){.txcard{position:static;max-height:none}}
#txwrap{overflow-y:auto;flex:1;margin:0 -4px;padding:0 4px}
.tx-day{font-size:9.5px;color:var(--muted);text-transform:uppercase;letter-spacing:.07em;
  padding:9px 2px 4px;position:sticky;top:0;background:var(--card);z-index:1}
.tx-row{display:flex;align-items:center;gap:9px;padding:6px 6px;border-radius:7px;
  border-bottom:1px solid var(--grid);cursor:default}
.tx-row:hover{background:var(--sel)}
.tx-main{flex:1;min-width:0}
.tx-name{font-size:12px;color:var(--text-primary);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tx-sub{font-size:10px;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tx-amt{font-variant-numeric:tabular-nums;font-size:12px;font-weight:500;flex:none;text-align:right}
.tx-row.xfer{opacity:.45}
.neg{color:var(--debt)}.pos{color:var(--good)}
.tag{font-size:9px;border:1px solid var(--border);border-radius:3px;padding:0 4px;color:var(--muted);margin-left:5px}
.tag.pend{border-color:#fab219;color:#fab219}
.empty{color:var(--muted);font-size:11.5px;padding:14px 4px;text-align:center;font-style:italic}
#status{font-size:11px;color:var(--muted)}
.hold-t{font-size:9.5px;color:var(--muted);margin-left:5px}
.gain{color:var(--good)}.loss{color:var(--debt)}

/* modals */
.modal{position:fixed;inset:0;background:rgba(0,0,0,.6);display:flex;align-items:center;
  justify-content:center;padding:20px;z-index:100}
.modal[hidden]{display:none}
.modal-card{background:var(--card);border:1px solid var(--border);border-radius:13px;
  width:100%;max-width:560px;max-height:86vh;display:flex;flex-direction:column;overflow:hidden}
.modal-head{padding:18px 20px 0}
.modal-head h2{font-size:13px;font-weight:600;margin:0 0 3px}
.modal-body{padding:12px 20px;overflow-y:auto}
.modal-foot{display:flex;justify-content:flex-end;gap:8px;padding:12px 20px 18px;
  border-top:1px solid var(--grid);margin-top:auto}
.modal-foot .primary{background:var(--assets);border-color:var(--assets);color:#fff}
.modal .note{font-size:11px;color:var(--muted);line-height:1.5;margin:0 0 4px}
.limrow{display:flex;align-items:center;gap:10px;padding:9px 0;border-bottom:1px solid var(--grid)}
.limrow:last-child{border-bottom:0}
.limrow .who{flex:1;min-width:0}
.limrow .nm{font-size:12px;color:var(--text-primary);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.limrow .sb{font-size:10.5px;color:var(--muted);margin-top:1px}
.limrow input,.limrow select{background:var(--plane);border:1px solid var(--border);border-radius:6px;
  color:var(--text-primary);font-size:12px;padding:6px 8px;font-family:inherit}
.limrow input{width:110px;text-align:right;font-variant-numeric:tabular-nums}
.limrow select{width:180px}
.limrow input:focus,.limrow select:focus{outline:none;border-color:var(--assets)}
.rule-row .acts{display:flex;gap:6px;flex-shrink:0;align-items:center}
.rule-row .acts button{font-size:11px;padding:5px 9px}
.rule-row .acts button.danger{color:var(--debt);border-color:var(--debt)}
.rule-row.off .nm,.rule-row.off .sb{opacity:.5}
.rule-row .sw{display:flex;align-items:center;gap:6px;font-size:11px;color:var(--muted);cursor:pointer}
.rule-row .sw input{width:auto;margin:0}
.rform{display:grid;grid-template-columns:1fr 1fr;gap:10px 12px;padding:4px 0}
.rform label{display:flex;flex-direction:column;gap:4px;font-size:10.5px;color:var(--muted)}
.rform label.full{grid-column:1 / -1}
.rform label.chk{flex-direction:row;align-items:center;gap:8px;font-size:12px;color:var(--text-primary)}
.rform input:not([type=checkbox]),.rform select{background:var(--plane);border:1px solid var(--border);border-radius:6px;
  color:var(--text-primary);font-size:12px;padding:7px 8px;font-family:inherit;width:100%;box-sizing:border-box}
.rform input:focus,.rform select:focus{outline:none;border-color:var(--assets)}
.rform .pair{display:flex;gap:6px}
.rform .pair select{width:84px;flex-shrink:0}
.rprev{grid-column:1 / -1;font-size:11px;color:var(--muted);line-height:1.6;border-top:1px solid var(--grid);padding-top:8px}
.rprev .ex{color:var(--text-primary);font-variant-numeric:tabular-nums}
.rwarn{font-size:11px;color:var(--debt);margin:6px 0 0}
#rulestatus{font-size:11px;color:var(--muted);margin-right:auto;align-self:center}
@media(max-width:700px){
  .rform{grid-template-columns:1fr}
  .rform label{font-size:13px}
  .rform label.chk{font-size:14px}
  .rform input:not([type=checkbox]),.rform select{font-size:16px;padding:11px 12px;min-height:46px;border-radius:9px}
  .rule-row{flex-wrap:wrap}
  .rule-row .acts{width:100%}
  .rule-row .acts button{flex:1 1 0;min-height:40px}
  #rulestatus{flex:1 1 100%;font-size:13px}
}
#limstatus,#catstatus{font-size:11px;color:var(--muted);margin-right:auto;align-self:center}
html{-webkit-text-size-adjust:100%;text-size-adjust:100%}
.appbar-actions,.status-m,.controls svg{display:none}

/* Phone layout. Desktop stays dense; under 700px every tap target is at least
   44px tall and body text sits at 14-15px so it reads without zooming. */
@media(max-width:700px){
  body{font-size:15px;padding:12px max(12px,env(safe-area-inset-right)) 28px max(12px,env(safe-area-inset-left))}
  body{padding-top:0}
  button,a.btn{font-size:15px;padding:11px 14px;min-height:46px;border-radius:10px;text-align:center}
  a.btn{display:flex;align-items:center;justify-content:center}

  /* app bar: title left, round icon buttons right, sticks to the top */
  header{position:sticky;top:0;z-index:60;flex-wrap:nowrap;gap:10px;
    margin:0 calc(-1 * max(12px,env(safe-area-inset-right))) 12px calc(-1 * max(12px,env(safe-area-inset-left)));
    padding:max(10px,env(safe-area-inset-top)) max(12px,env(safe-area-inset-right)) 10px max(12px,env(safe-area-inset-left));
    background:color-mix(in srgb, var(--plane) 88%, transparent);
    -webkit-backdrop-filter:saturate(1.4) blur(14px);backdrop-filter:saturate(1.4) blur(14px);
    border-bottom:1px solid var(--grid)}
  .titles{flex:1;min-width:0}
  h1{font-size:18px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .sub{font-size:12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:2px}
  .appbar-actions{display:flex;gap:8px;flex:none}
  .icon-btn{width:42px;height:42px;min-height:42px;padding:0;border-radius:50%;
    display:grid;place-items:center;color:var(--text-primary)}
  .icon-btn svg{width:20px;height:20px}
  .icon-btn[aria-expanded="true"]{background:var(--sel);border-color:var(--sel-line)}

  /* overflow menu */
  .controls{display:none;position:absolute;top:calc(100% + 6px);right:max(12px,env(safe-area-inset-right));
    width:min(290px,calc(100vw - 24px));flex-direction:column;align-items:stretch;gap:2px;padding:6px;
    background:var(--card);border:1px solid var(--border);border-radius:16px;
    box-shadow:0 12px 32px rgba(0,0,0,.35),0 2px 8px rgba(0,0,0,.2);
    transform-origin:top right;animation:menu-in .14s ease-out}
  header.open .controls{display:flex}
  @keyframes menu-in{from{opacity:0;transform:scale(.96) translateY(-4px)}to{opacity:1;transform:none}}
  .controls button,.controls a.btn{display:flex;align-items:center;gap:14px;justify-content:flex-start;
    text-align:left;background:transparent;border:0;border-radius:11px;color:var(--text-primary);
    font-size:16px;min-height:50px;padding:12px 14px}
  .controls button:active,.controls a.btn:active{background:var(--sel)}
  .controls svg{display:block;width:20px;height:20px;flex:none;color:var(--text-secondary)}
  .controls #theme,.controls #status{display:none}
  .controls .who{order:10;display:flex;justify-content:space-between;align-items:center;gap:10px;
    margin-top:4px;padding:10px 14px 6px;border-top:1px solid var(--grid);font-size:13px;min-width:0}
  .controls .who .em{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .controls .who a{flex:none;font-size:14px;padding:8px 0;color:var(--debt)}
  .status-m:not([hidden]){display:block;font-size:13px;color:var(--text-secondary);
    background:var(--card);border:1px solid var(--border);border-radius:11px;padding:10px 12px;margin:-2px 0 12px}

  .filterbar{font-size:13px;gap:8px}
  .chip{font-size:14px;padding:6px 6px 6px 12px}
  .chip button{font-size:20px;min-width:32px;min-height:32px;padding:0}

  .page{gap:12px}
  .colL,.panels,.pcol{gap:12px}
  .card{padding:14px 14px;border-radius:13px}
  .card h2{font-size:15px}
  .card .cap{font-size:13px;margin-bottom:10px}
  .btn-clear{font-size:13px;padding:6px 12px;min-height:36px;border-radius:8px}

  .hero{flex-direction:column;align-items:stretch;gap:14px}
  .hero-label{font-size:12px}
  .hero-figure{font-size:36px}
  .split{max-width:none;min-width:0}
  .split-bar{height:24px}
  .split-legend{font-size:13px}
  .dot{width:10px;height:10px}

  .kpis{grid-template-columns:1fr 1fr;gap:10px}
  .kpi{padding:12px}
  .kpi .k{font-size:12.5px;margin-bottom:4px}
  .kpi .v{font-size:20px}
  .kpi .d{font-size:12px}

  .row{margin:0 -8px 4px;padding:10px 8px;border-radius:8px}
  .row-top{font-size:14.5px;margin-bottom:7px}
  .track{height:8px;border-radius:4px}
  .fill{border-radius:4px}
  .meta{font-size:12px;margin-top:5px}
  .badge,.tag{font-size:11px;padding:1px 5px}
  .pill{font-size:12px;padding:2px 8px}
  .pill i{width:6px;height:6px}
  .hold-t{font-size:12px}

  .tx-day{font-size:12px;padding:14px 2px 6px}
  .tx-row{padding:12px 6px;min-height:56px;gap:12px}
  .tx-name{font-size:15px}
  .tx-sub{font-size:12.5px;margin-top:2px}
  .tx-amt{font-size:15px}
  .empty{font-size:14px}

  /* dialogs become bottom sheets */
  .modal{align-items:flex-end;padding:0}
  .modal-card{max-width:none;max-height:92vh;border-radius:16px 16px 0 0;border-bottom:0}
  .modal-head{padding:18px 16px 0}
  .modal-head h2{font-size:17px}
  .modal .note{font-size:13.5px}
  .modal-body{padding:10px 16px}
  .modal-foot{padding:12px 16px max(16px,env(safe-area-inset-bottom));flex-wrap:wrap}
  .modal-foot button{flex:1 1 0}
  #limstatus,#catstatus{flex:1 1 100%;font-size:13px}
  .limrow{flex-wrap:wrap;gap:8px;padding:12px 0}
  .limrow .who{flex:1 1 100%}
  .limrow .nm{font-size:15px;white-space:normal}
  .limrow .sb{font-size:12.5px}
  .limrow input,.limrow select{font-size:16px;padding:11px 12px;min-height:46px;border-radius:9px}
  .limrow input{width:auto;flex:1 1 140px}
  .limrow select{width:100%;flex:1 1 100%}
}
</style></head>
<body>
<header id="appbar">
  <div class="titles"><h1>Finance Overview</h1><div class="sub" id="subtitle"></div></div>
  <div class="appbar-actions">
    <button class="icon-btn" id="theme-ico" aria-label="Switch to light mode"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg></button>
    <button class="icon-btn" id="menu-btn" aria-label="Menu" aria-haspopup="true" aria-expanded="false" aria-controls="menu"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg></button>
  </div>
  <div class="controls" id="menu">
    <span class="who"><span class="em">${esc(email)}</span> <a href="/logout">Sign out</a></span>
    <a class="btn" href="/link"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 10l9-6 9 6M5 10v8M9.5 10v8M14.5 10v8M19 10v8M3 20h18"/></svg><span>Link a bank</span></a>
    <button id="sync"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 11a8 8 0 0 0-14.3-4.9L4 8M4 4v4h4M4 13a8 8 0 0 0 14.3 4.9L20 16M20 20v-4h-4"/></svg><span>Sync now</span></button>
    <button id="limits"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2.5" y="5" width="19" height="14" rx="2.5"/><path d="M2.5 10h19M6 15h4"/></svg><span>Credit limits</span></button>
    <button id="cats-btn"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20.6 13.4l-7.2 7.2a2 2 0 0 1-2.8 0L3 13V3h10l7.6 7.6a2 2 0 0 1 0 2.8z"/><circle cx="7.5" cy="7.5" r="1.5"/></svg><span>Categories</span></button>
    <button id="rules-btn"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.9 1.9 0 0 0 3.4 0"/></svg><span>Alerts</span></button>
    <button id="theme">Light</button>
    <span id="status"></span>
  </div>
</header>
<div class="status-m" id="status-m" hidden></div>

<div class="filterbar" id="filterbar"></div>

<div class="page">
  <div class="colL">
    <div class="card">
      <div class="hero">
        <div>
          <div class="hero-label">Net worth</div>
          <div class="hero-figure" id="hero">—</div>
        </div>
        <div class="split">
          <div class="split-bar" id="splitbar"></div>
          <div class="split-legend" id="splitlegend"></div>
        </div>
      </div>
    </div>

    <div class="kpis" id="kpis"></div>

    <div class="panels">
      <div class="pcol">
        <div class="card">
          <div class="card-head"><h2>Where the money sits</h2><button class="btn-clear" id="clearAssets" data-clear="account">Clear</button></div>
          <div class="cap" id="capAssets"></div><div id="assets"></div>
        </div>
        <div class="card">
          <div class="card-head"><h2>Top merchants</h2><button class="btn-clear" id="clearMerch" data-clear="merchant">Clear</button></div>
          <div class="cap" id="capMerch"></div><div id="merch"></div>
        </div>
      </div>
      <div class="pcol">
        <div class="card">
          <div class="card-head"><h2>Cards</h2><button class="btn-clear" id="clearCards" data-clear="account">Clear</button></div>
          <div class="cap" id="capCards"></div><div id="cards"></div>
        </div>
        <div class="card" id="recurCard">
          <div class="card-head"><h2>Recurring</h2></div>
          <div class="cap" id="capRecur"></div><div id="recur"></div>
        </div>
      </div>
      <div class="pcol">
        <div class="card">
          <div class="card-head"><h2>Spending by category</h2><button class="btn-clear" id="clearCat" data-clear="category">Clear</button></div>
          <div class="cap" id="capCat"></div><div id="cats"></div>
        </div>
        <div class="card" id="holdCard">
          <div class="card-head"><h2>Holdings</h2></div>
          <div class="cap" id="capHold"></div><div id="holds"></div>
        </div>
      </div>
    </div>
  </div>

  <div class="colR">
    <div class="card txcard">
      <div class="card-head"><h2>Transactions</h2><button class="btn-clear" id="clearTx" data-clear="all">Clear all</button></div>
      <div class="cap" id="capTx"></div>
      <div id="txwrap"></div>
    </div>
  </div>
</div>

<div class="modal" id="limmodal" hidden>
  <div class="modal-card" role="dialog" aria-modal="true">
    <div class="modal-head"><h2>Credit limits</h2>
      <p class="note">Some issuers do not report a credit line through Plaid. Enter it here and
      utilisation is calculated against your figure. Leave blank to use whatever the bank reports.</p></div>
    <div class="modal-body" id="limrows"></div>
    <div class="modal-foot"><span id="limstatus"></span>
      <button id="limcancel">Cancel</button><button id="limsave" class="primary">Save</button></div>
  </div>
</div>

<div class="modal" id="catmodal" hidden>
  <div class="modal-card" role="dialog" aria-modal="true">
    <div class="modal-head"><h2>Categories</h2>
      <p class="note">Plaid guesses a category and sometimes gets it wrong. Set one here and every
      transaction from that merchant uses it, past and future. Automatic keeps Plaid's guess.</p></div>
    <div class="modal-body" id="catrows"></div>
    <div class="modal-foot"><span id="catstatus"></span>
      <button id="catcancel">Cancel</button><button id="catsave" class="primary">Save</button></div>
  </div>
</div>

<div class="modal" id="rulemodal" hidden>
  <div class="modal-card" role="dialog" aria-modal="true">
    <div class="modal-head"><h2 id="ruletitle">Alerts</h2>
      <p class="note" id="rulenote">Each rule posts to Slack when a new transaction matches it.
      Empty fields match anything. Rules check transactions from three days before you create them onward.</p></div>
    <div class="modal-body" id="rulebody"></div>
    <div class="modal-foot"><span id="rulestatus"></span>
      <button id="rulecancel">Close</button><button id="ruleadd" class="primary">Add rule</button></div>
  </div>
</div>

<script id="data" type="application/json">${payload}</script>
<script>
const DATA = JSON.parse(document.getElementById('data').textContent);
const ACCOUNTS = DATA.accounts, TX = DATA.tx;
const HOLDINGS = DATA.holdings || [], OVERRIDES = DATA.overrides || {};
const XFER = new Set(["LOAN_PAYMENTS","TRANSFER_IN","TRANSFER_OUT"]);
const LABEL = {TRAVEL:"Travel",GENERAL_SERVICES:"Services",GENERAL_MERCHANDISE:"Shopping",
  INCOME:"Income",LOAN_PAYMENTS:"Card payment",TRANSFER_IN:"Transfer in",TRANSFER_OUT:"Transfer out",
  FOOD_AND_DRINK:"Food & drink",TRANSPORTATION:"Transport",ENTERTAINMENT:"Entertainment",
  RENT_AND_UTILITIES:"Bills & utilities",MEDICAL:"Medical",PERSONAL_CARE:"Personal care",
  BANK_FEES:"Bank fees",HOME_IMPROVEMENT:"Home",GOVERNMENT_AND_NON_PROFIT:"Government",OTHER:"Other"};
// Eight validated hues on the dark surface, worst adjacent CVD dE 8.4.
// Every pill also carries its label, so colour is never the only cue.
const CAT_COLOR = {
  TRAVEL:"#3987e5", FOOD_AND_DRINK:"#d95926", TRANSPORTATION:"#199e70",
  GENERAL_SERVICES:"#c98500", RENT_AND_UTILITIES:"#d55181", MEDICAL:"#008300",
  GENERAL_MERCHANDISE:"#9085e9", ENTERTAINMENT:"#e66767",
  PERSONAL_CARE:"#d55181", HOME_IMPROVEMENT:"#9085e9", BANK_FEES:"#e66767",
  GOVERNMENT_AND_NON_PROFIT:"#199e70", INCOME:"#0ca30c",
  LOAN_PAYMENTS:"#898781", TRANSFER_IN:"#898781", TRANSFER_OUT:"#898781", OTHER:"#898781"
};
const catColor = c => CAT_COLOR[c] || "#898781";
const CATS = ["INCOME","TRANSFER_IN","TRANSFER_OUT","LOAN_PAYMENTS","BANK_FEES","ENTERTAINMENT",
  "FOOD_AND_DRINK","GENERAL_MERCHANDISE","HOME_IMPROVEMENT","MEDICAL","PERSONAL_CARE",
  "GENERAL_SERVICES","GOVERNMENT_AND_NON_PROFIT","TRANSPORTATION","TRAVEL","RENT_AND_UTILITIES"];
const RAMP=["var(--s500)","var(--s450)","var(--s400)","var(--s350)","var(--s300)"];
const byId=Object.fromEntries(ACCOUNTS.map(a=>[a.id,a]));
const money=n=>n.toLocaleString("en-US",{minimumFractionDigits:2,maximumFractionDigits:2});
const money0=n=>"$"+Math.round(n).toLocaleString("en-US");
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const pill=c=>'<span class="pill" style="--c:'+catColor(c)+'"><i></i>'+esc(LABEL[c]||c)+'</span>';
let state={account:null,category:null,merchant:null};

const matches=(t,f)=>(!f.account||t.account===f.account)&&(!f.category||t.category===f.category)&&
  (!f.merchant||t.name===f.merchant);
const acctHasCat=(id,cat)=>!cat||TX.some(t=>t.account===id&&t.category===cat);

function spendByCategory(acct){
  const m={};
  for(const t of TX){
    if(XFER.has(t.category)||t.amount>=0) continue;
    if(acct&&t.account!==acct) continue;
    (m[t.category]=m[t.category]||{spent:0,n:0}).spent+=-t.amount; m[t.category].n++;
  }
  return Object.entries(m).map(([cat,v])=>({cat,...v})).sort((a,b)=>b.spent-a.spent);
}
function recurring(){
  const byName={};
  for(const t of TX){ if(XFER.has(t.category)||t.amount>=0) continue;
    (byName[t.name]=byName[t.name]||[]).push(t); }
  const out=[];
  for(const [name,list] of Object.entries(byName)){
    if(list.length<2) continue;
    const amts=list.map(t=>-t.amount).sort((a,b)=>a-b);
    const med=amts[Math.floor(amts.length/2)];
    if(med<=0) continue;
    const close=list.filter(t=>Math.abs(-t.amount-med)/med<=0.15);
    if(close.length<2) continue;
    const dates=close.map(t=>new Date(t.date+"T00:00:00")).sort((a,b)=>a-b);
    let gaps=[]; for(let i=1;i<dates.length;i++) gaps.push((dates[i]-dates[i-1])/86400000);
    const avgGap=gaps.length?gaps.reduce((a,b)=>a+b,0)/gaps.length:0;
    out.push({name,n:close.length,amount:med,avgGap,cat:close[0].category,
      last:dates[dates.length-1].toISOString().slice(0,10),monthly:avgGap>=24&&avgGap<=35});
  }
  return out.sort((a,b)=>b.amount*b.n-a.amount*a.n);
}
function topMerchants(f){
  const m={};
  for(const t of TX){
    if(XFER.has(t.category)||t.amount>=0) continue;
    if(f.account&&t.account!==f.account) continue;
    if(f.category&&t.category!==f.category) continue;
    (m[t.name]=m[t.name]||{spent:0,n:0,cat:t.category}).spent+=-t.amount; m[t.name].n++;
  }
  return Object.entries(m).map(([name,v])=>({name,...v})).sort((a,b)=>b.spent-a.spent).slice(0,6);
}
function dayLabel(d){
  const today=new Date(); today.setHours(0,0,0,0);
  const dt=new Date(d+"T00:00:00");
  const diff=Math.round((today-dt)/86400000);
  if(diff===0) return "Today";
  if(diff===1) return "Yesterday";
  return dt.toLocaleDateString("en-GB",{weekday:"short",day:"numeric",month:"long"});
}

function render(){
  const assets=ACCOUNTS.filter(a=>a.type!=="credit card");
  const cards=ACCOUNTS.filter(a=>a.type==="credit card");
  const A=assets.reduce((s,a)=>s+a.bal,0), L=cards.reduce((s,a)=>s+a.bal,0);
  const insts=new Set(ACCOUNTS.map(a=>a.src)).size;

  document.getElementById("subtitle").textContent =
    ACCOUNTS.length+" accounts · "+insts+" institutions · "+TX.length+" transactions"+
    (DATA.lastSync?" · synced "+DATA.lastSync.slice(0,16).replace("T"," "):"");

  document.getElementById("hero").textContent="$"+money(A-L);
  const tot=(A+L)||1;
  document.getElementById("splitbar").innerHTML=
    '<div class="split-seg a" style="width:'+(A/tot*100).toFixed(1)+'%"></div>'+
    '<div class="split-seg d" style="width:'+(L/tot*100).toFixed(1)+'%"></div>';
  document.getElementById("splitlegend").innerHTML=
    '<span><i class="dot a"></i>Assets '+money0(A)+'</span>'+
    '<span><i class="dot d"></i>Debt '+money0(L)+'</span>';

  const shown=TX.filter(t=>matches(t,state));
  const buys=shown.filter(t=>!XFER.has(t.category)&&t.amount<0);
  const spend=buys.reduce((s,t)=>s-t.amount,0);
  const cash=assets.filter(a=>a.type!=="brokerage").reduce((s,a)=>s+a.bal,0);
  const invest=assets.filter(a=>a.type==="brokerage").reduce((s,a)=>s+a.bal,0);
  const known=cards.filter(a=>a.limit!=null&&a.limit>0);
  const noLimit=cards.filter(a=>!(a.limit!=null&&a.limit>0));
  const knownLimit=known.reduce((s,a)=>s+a.limit,0);
  const knownDebt=known.reduce((s,a)=>s+a.bal,0);
  const hiddenDebt=noLimit.reduce((s,a)=>s+a.bal,0);
  const util=knownLimit?knownDebt/knownLimit*100:null;
  const on=state.account||state.category||state.merchant;
  const pend=buys.filter(t=>t.pending).length;

  document.getElementById("kpis").innerHTML=
    '<div class="kpi"><div class="k">Cash &amp; savings</div><div class="v">'+money0(cash)+
      '</div><div class="d">'+assets.filter(a=>a.type!=="brokerage").length+' accounts</div></div>'+
    '<div class="kpi"><div class="k">Investments</div><div class="v">'+money0(invest)+
      '</div><div class="d">'+(HOLDINGS.length?HOLDINGS.length+" positions":"1 brokerage")+'</div></div>'+
    '<div class="kpi"><div class="k">'+(on?"Spend · filtered":"Real spend")+'</div><div class="v">'+money0(spend)+
      '</div><div class="d">'+buys.length+' purchases'+(pend?', '+pend+' pending':'')+'</div></div>'+
    '<div class="kpi"><div class="k">Credit used</div><div class="v">'+(util==null?"—":util.toFixed(1)+"%")+
      '</div><div class="d'+(hiddenDebt>0?"":" good")+'">'+
      (util==null?'No limits known':money0(knownDebt)+' of '+money0(knownLimit))+
      (hiddenDebt>0?'<br>'+money0(hiddenDebt)+' excluded':"")+'</div></div>';

  // A bank that holds money in more than one currency (Wise, a dollar account
  // next to a euro one) folds into one row with a line per currency. There is
  // no exchange rate here, so the bank row totals only the home currency and
  // each other currency stays in its own money rather than being added as
  // dollars. Single-currency banks keep one row per account, as before.
  const HOME="USD";
  const curSym={USD:"$",EUR:"\u20AC",GBP:"\u00A3",CAD:"CA$",ILS:"\u20AA"};
  const fmtCur=(c,n)=>(curSym[c]||c+" ")+money(n);
  const bySrc={};
  for(const a of assets) (bySrc[a.src]=bySrc[a.src]||[]).push(a);
  const rows=[];
  for(const a of assets){
    const sib=bySrc[a.src], curs=new Set(sib.map(x=>x.cur||HOME));
    if(curs.size<2){ rows.push({single:a,total:a.bal}); continue; }
    if(sib[0]!==a) continue;
    const per={};
    for(const x of sib){ const c=x.cur||HOME; (per[c]=per[c]||{cur:c,total:0,ids:[]}); per[c].total+=x.bal; per[c].ids.push(x.id); }
    const list=Object.values(per).sort((x,y)=>(x.cur===HOME?-1:y.cur===HOME?1:y.total-x.total));
    rows.push({group:a.src,members:sib,list,total:per[HOME]?per[HOME].total:0});
  }
  rows.sort((x,y)=>y.total-x.total);
  const maxA=Math.max(...rows.map(r=>r.total),0);
  document.getElementById("capAssets").textContent="Click one to filter.";
  document.getElementById("assets").innerHTML=rows.length?rows.map((r,i)=>{
    const bar=r.total>0?'<div class="track"><div class="fill" style="width:'+(maxA?r.total/maxA*100:0).toFixed(1)+
        '%;background:'+RAMP[Math.min(i,4)]+'"></div></div>':"";
    if(r.single){
      const a=r.single, sel=state.account===a.id, dim=!sel&&!acctHasCat(a.id,state.category);
      return '<div class="row '+(sel?"sel":"")+' '+(dim?"dim":"")+'" data-acct="'+esc(a.id)+'">'+
        '<div class="row-top"><span class="row-name">'+esc(a.name)+'</span>'+
        '<span class="row-val">'+money0(a.bal)+'</span></div>'+(bar||'<div class="meta">Empty</div>')+'</div>';
    }
    const sel=r.members.some(m=>m.id===state.account);
    const dim=!sel&&!r.members.some(m=>acctHasCat(m.id,state.category));
    const subs='<div class="subs">'+r.list.map(c=>{
      const one=c.ids.length===1, on=one&&state.account===c.ids[0];
      return '<div class="sub'+(on?" sel":"")+(one?"":" nolink")+'"'+(one?' data-acct="'+esc(c.ids[0])+'"':"")+'>'+
        '<span class="sub-cur">'+esc(c.cur)+'</span><span class="sub-val">'+fmtCur(c.cur,c.total)+'</span></div>';
    }).join("")+'</div>';
    const others=r.list.filter(c=>c.cur!==HOME).length;
    return '<div class="row grp '+(sel?"sel":"")+' '+(dim?"dim":"")+'">'+
      '<div class="row-top"><span class="row-name">'+esc(r.group)+'</span>'+
      '<span class="row-val">'+money0(r.total)+'</span></div>'+bar+
      '<div class="meta">'+others+' other '+(others===1?"currency":"currencies")+', not converted</div>'+subs+'</div>';
  }).join(""):'<div class="empty">Nothing linked yet.</div>';

  document.getElementById("capCards").textContent="Balance against limit.";
  document.getElementById("cards").innerHTML=cards.length?cards.map(a=>{
    const sel=state.account===a.id, dim=!sel&&!acctHasCat(a.id,state.category);
    const u=a.limit?a.bal/a.limit*100:null;
    return '<div class="row '+(sel?"sel":"")+' '+(dim?"dim":"")+'" data-acct="'+esc(a.id)+'">'+
      '<div class="row-top"><span class="row-name">'+esc(a.name)+'</span>'+
      '<span class="row-val">'+money0(a.bal)+'</span></div>'+
      '<div class="track">'+(a.bal>0&&a.limit?'<div class="fill" style="width:'+Math.max(u,0.6).toFixed(2)+
        '%;background:var(--debt)"></div>':"")+'</div>'+
      '<div class="meta">'+(a.limit?(a.bal===0?"Paid off":u.toFixed(1)+"% of "+money0(a.limit)):"No limit reported")+
      (a.manual?'<span class="badge">manual</span>':"")+'</div></div>';
  }).join(""):'<div class="empty">No cards.</div>';

  const cats=spendByCategory(state.account), maxC=cats.length?cats[0].spent:0;
  document.getElementById("capCat").textContent=state.account
    ? "Inside "+byId[state.account].name+"." : "Transfers excluded. Click to filter.";
  document.getElementById("cats").innerHTML=cats.length?cats.slice(0,6).map(c=>{
    const sel=state.category===c.cat;
    return '<div class="row '+(sel?"sel":"")+'" data-cat="'+esc(c.cat)+'">'+
      '<div class="row-top"><span class="row-name">'+pill(c.cat)+'</span>'+
      '<span class="row-val">'+money0(c.spent)+'</span></div>'+
      '<div class="track"><div class="fill" style="width:'+(c.spent/maxC*100).toFixed(1)+
      '%;background:'+catColor(c.cat)+'"></div></div></div>';
  }).join(""):'<div class="empty">No spending here.</div>';

  const merch=topMerchants(state), maxM=merch.length?merch[0].spent:0;
  document.getElementById("capMerch").textContent=
    state.category?("Inside "+(LABEL[state.category]||state.category)+"."):"Click one to filter.";
  document.getElementById("merch").innerHTML=merch.length?merch.map(m=>{
    const sel=state.merchant===m.name;
    return '<div class="row '+(sel?"sel":"")+'" data-merch="'+esc(m.name)+'">'+
      '<div class="row-top"><span class="row-name">'+esc(m.name)+'</span>'+
      '<span class="row-val">'+money0(m.spent)+'</span></div>'+
      '<div class="track"><div class="fill" style="width:'+(m.spent/maxM*100).toFixed(1)+
      '%;background:'+catColor(m.cat)+'"></div></div>'+
      '<div class="meta">'+m.n+'x</div></div>';
  }).join(""):'<div class="empty">No spending here.</div>';
  document.getElementById("clearMerch").classList.toggle("on",!!state.merchant);

  const holdCard=document.getElementById("holdCard");
  const brokers=ACCOUNTS.filter(a=>a.type==="brokerage");
  if(!HOLDINGS.length){
    // Hiding the panel outright looks like the feature is missing. Say what is
    // wrong instead: the balance is known, the positions behind it are not.
    if(!brokers.length){ holdCard.style.display="none"; }
    else{
      holdCard.style.display="";
      document.getElementById("capHold").textContent=
        money0(brokers.reduce((s,a)=>s+a.bal,0))+" across "+brokers.length+
        (brokers.length===1?" account":" accounts")+", positions not shared yet";
      document.getElementById("holds").innerHTML='<div class="empty">'+
        'Positions need investments access, which the bank grants separately. '+
        'Open <a href="/link">Link a bank</a>, press Add investments on '+esc(brokers[0].name)+
        ', then Sync now.</div>';
    }
  }
  else{
    holdCard.style.display="";
    const total=HOLDINGS.reduce((s,h)=>s+h.value,0);
    const cost=HOLDINGS.reduce((s,h)=>s+(h.cost!=null?h.cost:0),0);
    const gain=cost>0?total-cost:null;
    document.getElementById("capHold").textContent=HOLDINGS.length+" positions"+
      (gain!=null?(gain>=0?", up ":", down ")+money0(Math.abs(gain)):"");
    const maxH=HOLDINGS[0]?HOLDINGS[0].value:0;
    document.getElementById("holds").innerHTML=HOLDINGS.slice(0,6).map((h,i)=>{
      const pct=total?h.value/total*100:0;
      const g=(h.cost!=null&&h.cost>0)?h.value-h.cost:null;
      return '<div class="row" style="cursor:default">'+
        '<div class="row-top"><span class="row-name">'+esc(h.ticker||h.name)+
        (h.ticker?'<span class="hold-t">'+esc(h.name)+'</span>':"")+'</span>'+
        '<span class="row-val">'+money0(h.value)+'</span></div>'+
        '<div class="track"><div class="fill" style="width:'+(maxH?h.value/maxH*100:0).toFixed(1)+
        '%;background:'+RAMP[Math.min(i,4)]+'"></div></div>'+
        '<div class="meta">'+pct.toFixed(1)+'%'+
        (g!=null?' <span class="'+(g>=0?"gain":"loss")+'">'+(g>=0?"+":"−")+money0(Math.abs(g))+'</span>':"")+
        '</div></div>';
    }).join("");
  }

  const rec=recurring();
  const spanDays=(()=>{ if(!TX.length) return 0;
    const ds=TX.map(t=>new Date(t.date+"T00:00:00")); return (Math.max(...ds)-Math.min(...ds))/86400000; })();
  document.getElementById("capRecur").textContent=rec.length
    ? money0(rec.filter(r=>r.monthly).reduce((s,r)=>s+r.amount,0))+" a month"
    : (spanDays<70 ? "Needs a few months. "+Math.round(spanDays)+" days so far." : "Nothing repeating.");
  document.getElementById("recur").innerHTML=rec.length?rec.slice(0,6).map(r=>
    '<div class="row" data-merch="'+esc(r.name)+'">'+
    '<div class="row-top"><span class="row-name">'+esc(r.name)+'</span>'+
    '<span class="row-val">'+money0(r.amount)+'</span></div>'+
    '<div class="meta">'+r.n+'x'+(r.monthly?' · monthly':' · every '+Math.round(r.avgGap)+'d')+'</div></div>').join("")
    :'<div class="empty">None detected.</div>';

  document.getElementById("capTx").textContent=on
    ? shown.length+" of "+TX.length+" match." : TX.length+" transactions. Transfers dimmed.";
  let html="", lastDay="";
  for(const t of shown.slice(0,300)){
    if(t.date!==lastDay){ lastDay=t.date; html+='<div class="tx-day">'+esc(dayLabel(t.date))+'</div>'; }
    const a=byId[t.account], x=XFER.has(t.category);
    html+='<div class="tx-row '+(x?"xfer":"")+'">'+
      '<div class="tx-main"><div class="tx-name">'+esc(t.name)+
      (t.pending?'<span class="tag pend">pending</span>':"")+
      (x?'<span class="tag">transfer</span>':"")+'</div>'+
      '<div class="tx-sub">'+esc(a?a.name:"—")+'</div></div>'+
      pill(t.category)+
      '<div class="tx-amt '+(t.amount<0?"neg":"pos")+'">'+(t.amount<0?"−":"+")+money(Math.abs(t.amount))+'</div></div>';
  }
  document.getElementById("txwrap").innerHTML=shown.length?html:'<div class="empty">Nothing matches.</div>';

  document.getElementById("clearAssets").classList.toggle("on",!!state.account&&byId[state.account].type!=="credit card");
  document.getElementById("clearCards").classList.toggle("on",!!state.account&&byId[state.account].type==="credit card");
  document.getElementById("clearCat").classList.toggle("on",!!state.category);
  document.getElementById("clearTx").classList.toggle("on",!!on);

  const chips=[];
  if(state.account) chips.push('<span class="chip">'+esc(byId[state.account].name)+'<button data-clear="account">×</button></span>');
  if(state.category) chips.push('<span class="chip">'+esc(LABEL[state.category]||state.category)+'<button data-clear="category">×</button></span>');
  if(state.merchant) chips.push('<span class="chip">'+esc(state.merchant)+'<button data-clear="merchant">×</button></span>');
  document.getElementById("filterbar").innerHTML=chips.length
    ? chips.join("")+'<button data-clear="all">Clear all</button>'
    : '<span>No filters. Click any row to filter.</span>';
}

/* ---- credit limits modal ---- */
const limModal=document.getElementById("limmodal");
function openLimits(){
  const cards=ACCOUNTS.filter(a=>a.type==="credit card");
  document.getElementById("limrows").innerHTML=cards.length?cards.map(a=>{
    const src=a.manual?"your figure":a.reported!=null?"reported by "+esc(a.src):"not reported by "+esc(a.src);
    return '<div class="limrow"><div class="who"><div class="nm">'+esc(a.name)+'</div>'+
      '<div class="sb">$'+money(a.bal)+' owed · '+src+'</div></div>'+
      '<input type="number" min="1" step="100" placeholder="No limit" value="'+(a.limit!=null?a.limit:"")+
      '" data-lim="'+esc(a.id)+'"></div>';
  }).join(""):'<div class="empty">No cards linked.</div>';
  document.getElementById("limstatus").textContent="";
  limModal.hidden=false;
  const f=limModal.querySelector("input"); if(f){f.focus();f.select();}
}
function closeLimits(){ limModal.hidden=true; }
async function saveLimits(){
  const changed=[];
  for(const i of [...limModal.querySelectorAll("[data-lim]")]){
    const a=byId[i.dataset.lim], raw=i.value.trim();
    const next=raw===""?null:Number(raw), now=a.limit!=null?Number(a.limit):null;
    if(next!==now) changed.push({a,next});
  }
  if(!changed.length){ closeLimits(); return; }
  const status=document.getElementById("limstatus"); status.textContent="Saving...";
  for(const {a,next} of changed){
    const res=await fetch("/api/limit",{method:"POST",headers:{"content-type":"application/json"},
      body:JSON.stringify({account_id:a.id,limit:next})});
    const body=await res.json().catch(()=>({}));
    if(!res.ok){ status.textContent="Failed on "+a.name+": "+(body.error||res.status); return; }
    a.manual=next!==null;
    a.limit=next!==null?next:(a.reported!=null?a.reported:null);
  }
  closeLimits(); render();
}

/* ---- categories modal ---- */
const catModal=document.getElementById("catmodal");
function openCats(){
  const m={};
  for(const t of TX){ if(t.amount<0) (m[t.name]=m[t.name]||{spent:0,cat:t.category}).spent+=-t.amount; }
  const list=Object.entries(m).map(([name,v])=>({name,...v})).sort((a,b)=>b.spent-a.spent).slice(0,40);
  document.getElementById("catrows").innerHTML=list.length?list.map(x=>{
    const cur=OVERRIDES[x.name]||"";
    return '<div class="limrow"><div class="who"><div class="nm">'+esc(x.name)+'</div>'+
      '<div class="sb">'+money(x.spent)+' · now '+esc(LABEL[x.cat]||x.cat)+(cur?' · set by you':"")+'</div></div>'+
      '<select data-cat-for="'+esc(x.name)+'"><option value="">Automatic</option>'+
      CATS.map(c=>'<option value="'+c+'"'+(cur===c?" selected":"")+'>'+(LABEL[c]||c)+'</option>').join("")+
      '</select></div>';
  }).join(""):'<div class="empty">No spending yet.</div>';
  document.getElementById("catstatus").textContent="";
  catModal.hidden=false;
}
function closeCats(){ catModal.hidden=true; }
async function saveCats(){
  const sels=[...catModal.querySelectorAll("[data-cat-for]")];
  const changed=sels.filter(s=>(OVERRIDES[s.dataset.catFor]||"")!==s.value);
  if(!changed.length){ closeCats(); return; }
  const status=document.getElementById("catstatus"); status.textContent="Saving...";
  for(const s of changed){
    const merchant=s.dataset.catFor;
    const res=await fetch("/api/category",{method:"POST",headers:{"content-type":"application/json"},
      body:JSON.stringify({merchant,category:s.value||null})});
    if(!res.ok){ const b=await res.json().catch(()=>({}));
      status.textContent="Failed on "+merchant+": "+(b.error||res.status); return; }
    if(s.value){ OVERRIDES[merchant]=s.value; TX.forEach(t=>{ if(t.name===merchant) t.category=s.value; }); }
    else delete OVERRIDES[merchant];
  }
  closeCats(); state.category=null; render();
}

/* ---- alert rules modal ---- */
// Same function the Worker runs, injected from its source.
${ruleMatches.toString()}
const ruleModal=document.getElementById("rulemodal");
const ruleBody=document.getElementById("rulebody"), ruleStatus=document.getElementById("rulestatus");
const ruleAdd=document.getElementById("ruleadd"), ruleCancel=document.getElementById("rulecancel");
let RULES=[], RULE_DEFAULT_HOOK=false, ruleEditing=null;
const CUR_OPTS=[["","Any currency"],["!USD","Foreign currency (not USD)"],
  ["USD","USD"],["EUR","EUR"],["GBP","GBP"],["CAD","CAD"]];
const ruleAcct=id=>ACCOUNTS.find(a=>a.id===id);
function ruleSummary(r){
  const p=[];
  p.push(r.direction==="in"?"Money in":r.direction==="out"?"Money out":"Any transaction");
  if(r.account_id){ const a=ruleAcct(r.account_id); p.push(a?a.name:"a removed account"); }
  if(r.currency){ const o=CUR_OPTS.find(c=>c[0]===r.currency); p.push(o?o[1]:r.currency); }
  if(r.min_amount!=null) p.push("from "+Number(r.min_amount).toLocaleString());
  if(r.category) p.push(LABEL[r.category]||r.category);
  if(r.match) p.push('name has "'+r.match+'"');
  if(r.include_pending) p.push("incl. pending");
  p.push(r.webhook_tail?"own channel ··"+r.webhook_tail:"default channel");
  return p.join(" · ");
}
async function loadRules(){
  ruleStatus.textContent="Loading...";
  const res=await fetch("/api/rules"); const b=await res.json().catch(()=>({}));
  if(!res.ok){ ruleStatus.textContent="Could not load rules: "+(b.error||res.status); return false; }
  RULES=b.rules||[]; RULE_DEFAULT_HOOK=!!b.default_webhook; ruleStatus.textContent=""; return true;
}
function showRuleList(){
  ruleEditing=null;
  document.getElementById("ruletitle").textContent="Alerts";
  document.getElementById("rulenote").hidden=false;
  ruleAdd.textContent="Add rule"; ruleCancel.textContent="Close";
  const warn=RULE_DEFAULT_HOOK?"":'<p class="rwarn">No default Slack webhook is set, so only rules with their own webhook will post.</p>';
  ruleBody.innerHTML=warn+(RULES.length?RULES.map(r=>
    '<div class="limrow rule-row'+(r.enabled?"":" off")+'"><div class="who"><div class="nm">'+esc(r.name)+'</div>'+
    '<div class="sb">'+esc(ruleSummary(r))+'</div></div><div class="acts">'+
    '<label class="sw"><input type="checkbox" data-rtoggle="'+r.id+'"'+(r.enabled?" checked":"")+'>On</label>'+
    '<button data-rtest="'+r.id+'">Test</button><button data-redit="'+r.id+'">Edit</button>'+
    '<button class="danger" data-rdel="'+r.id+'">Delete</button></div></div>').join("")
    :'<div class="empty">No rules yet. Add one to get a Slack message when a transaction matches.</div>');
}
function opt(v,l,cur){ return '<option value="'+esc(v)+'"'+(cur===v?" selected":"")+'>'+esc(l)+'</option>'; }
function showRuleForm(r){
  ruleEditing=r||{};
  const x=ruleEditing;
  document.getElementById("ruletitle").textContent=r?"Edit rule":"New rule";
  document.getElementById("rulenote").hidden=true;
  ruleAdd.textContent="Save"; ruleCancel.textContent="Back";
  const accts=ACCOUNTS.slice().sort((a,b)=>a.name.localeCompare(b.name));
  ruleBody.innerHTML='<div class="rform">'+
    '<label class="full">Name<input id="rf-name" maxlength="80" placeholder="Foreign currency deposit" value="'+esc(x.name||"")+'"></label>'+
    '<label>Money<select id="rf-dir">'+opt("","In or out",x.direction||"")+opt("in","Money in",x.direction||"")+opt("out","Money out",x.direction||"")+'</select></label>'+
    '<label>Category<select id="rf-cat">'+opt("","Any",x.category||"")+CATS.map(c=>opt(c,LABEL[c]||c,x.category||"")).join("")+'</select></label>'+
    '<label class="full">Account<select id="rf-acct">'+opt("","Any account",x.account_id||"")+
      accts.map(a=>opt(a.id,a.name+" ("+a.cur+")",x.account_id||"")).join("")+'</select></label>'+
    '<label>Currency<select id="rf-cur">'+CUR_OPTS.map(c=>opt(c[0],c[1],x.currency||"")).join("")+'</select></label>'+
    '<label>Minimum amount<input id="rf-min" type="number" min="0" step="any" placeholder="Any" value="'+(x.min_amount!=null?x.min_amount:"")+'"></label>'+
    '<label>Name contains<input id="rf-match" maxlength="80" placeholder="Any" value="'+esc(x.match||"")+'"></label>'+
    '<label class="full">Slack webhook for this rule<input id="rf-hook" placeholder="'+
      (x.webhook_tail?"Keeps the saved one (··"+esc(x.webhook_tail)+")":RULE_DEFAULT_HOOK?"Blank uses the default channel":"https://hooks.slack.com/services/...")+'"></label>'+
    (x.webhook_tail?'<label class="chk full"><input type="checkbox" id="rf-clearhook">Remove the webhook on this rule and use the default channel</label>':"")+
    '<label class="chk full"><input type="checkbox" id="rf-pend"'+(x.include_pending?" checked":"")+'>Include pending transactions (a pending item that posts later alerts twice)</label>'+
    '<div class="rprev" id="rf-prev"></div></div>';
  ruleBody.querySelectorAll("input,select").forEach(el=>{ el.oninput=previewRule; el.onchange=previewRule; });
  previewRule();
  document.getElementById("rf-name").focus();
}
function readRuleForm(){
  const v=id=>document.getElementById(id);
  return { id:ruleEditing&&ruleEditing.id||undefined, name:v("rf-name").value.trim(),
    direction:v("rf-dir").value, account_id:v("rf-acct").value,
    currency:v("rf-cur").value, min_amount:v("rf-min").value,
    category:v("rf-cat").value, match:v("rf-match").value.trim(), include_pending:v("rf-pend").checked,
    webhook:v("rf-hook").value.trim(), clear_webhook:!!(v("rf-clearhook")&&v("rf-clearhook").checked),
    enabled:ruleEditing&&ruleEditing.id?!!ruleEditing.enabled:true };
}
// Runs the rule over the last 90 days loaded on the page, ignoring the
// created-at cutoff, so you see what kind of traffic it would send.
function previewRule(){
  const f=readRuleForm();
  const r={...f, min_amount:f.min_amount===""?null:Number(f.min_amount), include_pending:f.include_pending?1:0, created_at:null};
  const since=new Date(Date.now()-90*864e5).toISOString().slice(0,10);
  const hits=TX.filter(t=>t.date>=since && ruleMatches(r,
    {amount:t.amount,currency:t.cur,category:t.category,name:t.name,pending:t.pending,date:t.date},
    ruleAcct(t.account)||{id:t.account}));
  const box=document.getElementById("rf-prev");
  box.innerHTML='<b>'+hits.length+'</b> transaction'+(hits.length===1?"":"s")+' in the last 90 days would have matched.'+
    (hits.length?'<br>'+hits.slice(0,4).map(t=>'<span class="ex">'+esc(t.date)+' · '+
      (t.amount>0?"+":"")+Number(t.amount).toLocaleString()+' '+esc(t.cur)+'</span> '+esc(t.name)).join("<br>"):"")+
    (hits.length>30?'<br>That is a lot of messages. Add a minimum amount or narrow the account.':"");
}
async function openRules(){
  ruleModal.hidden=false; ruleBody.innerHTML="";
  if(await loadRules()) showRuleList();
}
function closeRules(){ ruleModal.hidden=true; ruleEditing=null; }
async function rulePost(url,body){
  const res=await fetch(url,{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify(body)});
  const b=await res.json().catch(()=>({}));
  if(!res.ok) throw new Error(b.error||String(res.status));
  return b;
}
ruleAdd.onclick=async()=>{
  if(!ruleEditing) return showRuleForm(null);
  const f=readRuleForm();
  ruleStatus.textContent="Saving...";
  try{ await rulePost("/api/rules",f); }catch(err){ ruleStatus.textContent=err.message; return; }
  await loadRules(); showRuleList(); ruleStatus.textContent="Saved";
};
ruleCancel.onclick=()=>{ if(ruleEditing){ ruleStatus.textContent=""; showRuleList(); } else closeRules(); };
ruleModal.addEventListener("click",async e=>{
  if(e.target===ruleModal) return closeRules();
  const t=e.target.closest("[data-rtest],[data-redit],[data-rdel]");
  if(!t) return;
  if(t.dataset.redit) return showRuleForm(RULES.find(r=>String(r.id)===t.dataset.redit));
  if(t.dataset.rtest){
    ruleStatus.textContent="Sending test...";
    try{ await rulePost("/api/rules/test",{id:Number(t.dataset.rtest)}); ruleStatus.textContent="Test sent. Check Slack."; }
    catch(err){ ruleStatus.textContent="Test failed: "+err.message; }
    return;
  }
  if(t.dataset.rdel){
    // Two-step confirm rather than a browser dialog.
    if(t.dataset.armed!=="1"){ t.dataset.armed="1"; t.textContent="Confirm"; return; }
    ruleStatus.textContent="Deleting...";
    try{ await rulePost("/api/rules/delete",{id:Number(t.dataset.rdel)}); }
    catch(err){ ruleStatus.textContent="Delete failed: "+err.message; return; }
    await loadRules(); showRuleList(); ruleStatus.textContent="Deleted";
  }
});
ruleModal.addEventListener("change",async e=>{
  const c=e.target.closest("[data-rtoggle]"); if(!c) return;
  try{ await rulePost("/api/rules/toggle",{id:Number(c.dataset.rtoggle),enabled:c.checked});
    const r=RULES.find(x=>String(x.id)===c.dataset.rtoggle); if(r) r.enabled=c.checked?1:0;
    c.closest(".rule-row").classList.toggle("off",!c.checked); ruleStatus.textContent=c.checked?"Rule on":"Rule paused"; }
  catch(err){ c.checked=!c.checked; ruleStatus.textContent="Failed: "+err.message; }
});
document.getElementById("rules-btn").onclick=openRules;

/* ---- events ---- */
document.addEventListener("click",e=>{
  const c=e.target.closest("[data-clear]");
  if(c){ const w=c.dataset.clear;
    if(w==="all") state={account:null,category:null,merchant:null}; else state[w]=null;
    return render(); }
  const r=e.target.closest("[data-acct],[data-cat],[data-merch]");
  if(r){
    if(r.dataset.acct) state.account=state.account===r.dataset.acct?null:r.dataset.acct;
    else if(r.dataset.merch) state.merchant=state.merchant===r.dataset.merch?null:r.dataset.merch;
    else state.category=state.category===r.dataset.cat?null:r.dataset.cat;
    return render();
  }
});
document.addEventListener("keydown",e=>{
  if(e.key==="Escape"){
    if(!limModal.hidden) closeLimits();
    if(!catModal.hidden) closeCats();
    if(!ruleModal.hidden){ if(ruleEditing) showRuleList(); else closeRules(); }
  }
});
document.getElementById("limits").onclick=openLimits;
document.getElementById("limcancel").onclick=closeLimits;
document.getElementById("limsave").onclick=saveLimits;
limModal.addEventListener("click",e=>{ if(e.target===limModal) closeLimits(); });
document.getElementById("cats-btn").onclick=openCats;
document.getElementById("catcancel").onclick=closeCats;
document.getElementById("catsave").onclick=saveCats;
catModal.addEventListener("click",e=>{ if(e.target===catModal) closeCats(); });

const tb=document.getElementById("theme"), tbi=document.getElementById("theme-ico");
const ICON_SUN=tbi.innerHTML;
const ICON_MOON='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>';
function applyTheme(t){
  document.documentElement.setAttribute("data-theme",t);
  // label and icon show the mode a tap switches to
  tb.textContent=t==="light"?"Dark":"Light";
  tbi.innerHTML=t==="light"?ICON_MOON:ICON_SUN;
  tbi.setAttribute("aria-label", t==="light"?"Switch to dark mode":"Switch to light mode");
  const m=document.querySelector('meta[name="theme-color"]'); if(m) m.content=t==="light"?"#f4f4f1":"#0f141b";
}
applyTheme(document.documentElement.getAttribute("data-theme")==="light"?"light":"dark");
tb.onclick=()=>{ const next=document.documentElement.getAttribute("data-theme")==="light"?"dark":"light";
  applyTheme(next); try{ localStorage.setItem("fin-theme",next); }catch(e){} };
tbi.onclick=()=>tb.click();

// Phone overflow menu. On desktop the same buttons sit inline and none of this fires.
const appbar=document.getElementById("appbar"), menuBtn=document.getElementById("menu-btn");
function setMenu(open){ appbar.classList.toggle("open",open); menuBtn.setAttribute("aria-expanded",String(open)); }
menuBtn.onclick=e=>{ e.stopPropagation(); setMenu(!appbar.classList.contains("open")); };
document.addEventListener("click",e=>{
  if(!appbar.classList.contains("open")) return;
  if(!e.target.closest("#menu") || e.target.closest("button,a")) setMenu(false);
});
document.addEventListener("keydown",e=>{ if(e.key==="Escape") setMenu(false); });
// The status line lives inside the menu, which closes on tap, so mirror it below the bar.
const stEl=document.getElementById("status"), stM=document.getElementById("status-m");
new MutationObserver(()=>{ stM.textContent=stEl.textContent; stM.hidden=!stEl.textContent; })
  .observe(stEl,{childList:true,characterData:true,subtree:true});

document.getElementById("sync").onclick=async e=>{
  const btn=e.currentTarget, st=document.getElementById("status");
  btn.disabled=true; st.textContent="Syncing...";
  try{
    const res=await fetch("/sync/run",{method:"POST"});
    const body=await res.json();
    if(!res.ok) throw new Error(body.error||res.status);
    let msg=body.accounts+" accounts, "+body.transactions+" tx";
    if(body.holdings) msg+=", "+body.holdings+" holdings";
    if(body.errors&&body.errors.length) msg+=" · "+body.errors.join("; ");
    st.textContent=msg+". Reloading...";
    setTimeout(()=>location.reload(),1200);
  }catch(err){ st.textContent="Failed: "+err.message; btn.disabled=false; }
};

render();
</script>
</body></html>`);
}

function loginPage(error) {
  return `<!doctype html>
<html><head><meta charset="utf-8"><title>Finance Overview</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml"><link rel="apple-touch-icon" href="/apple-touch-icon.png"><meta name="theme-color" content="#0f141b">
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{font-family:system-ui,sans-serif;background:#0b0f14;color:#e6e6e6;margin:0;
  height:100vh;display:flex;align-items:center;justify-content:center}
.card{background:#141a21;border:1px solid #232b34;border-radius:12px;padding:32px 40px;text-align:center;min-width:280px}
h1{font-size:18px;font-weight:500;margin:0 0 4px}
.sub{color:#8a8f98;font-size:13px;margin-bottom:24px}
.error{color:#e2716a;font-size:13px;margin-bottom:16px}
a.google{display:inline-flex;align-items:center;gap:10px;background:#fff;color:#1f1f1f;
  text-decoration:none;font-size:14px;font-weight:500;padding:10px 18px;border-radius:8px}
a.google:hover{background:#f1f1f1}
svg{width:18px;height:18px}
@media(max-width:700px){
  body{padding:16px}
  .card{min-width:0;width:100%;max-width:400px;padding:32px 22px}
  h1{font-size:21px}
  .sub,.error{font-size:15px}
  a.google{display:flex;justify-content:center;font-size:16px;min-height:50px}
}
</style></head>
<body>
<div class="card">
  <h1>Finance Overview</h1>
  <div class="sub">Sign in to view your accounts</div>
  ${error ? `<div class="error">${esc(error)}</div>` : ""}
  <a class="google" href="/auth/google">
    <svg viewBox="0 0 48 48"><path fill="#FFC107" d="M43.6 20.5H42V20H24v8h11.3C33.9 32.5 29.4 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.9 1.2 8 3.1l5.7-5.7C34.5 6.2 29.5 4 24 4 12.9 4 4 12.9 4 24s8.9 20 20 20 20-8.9 20-20c0-1.3-.1-2.7-.4-3.5z"/><path fill="#FF3D00" d="M6.3 14.7l6.6 4.8C14.6 15.9 18.9 13 24 13c3.1 0 5.9 1.2 8 3.1l5.7-5.7C34.5 6.2 29.5 4 24 4 16.3 4 9.7 8.3 6.3 14.7z"/><path fill="#4CAF50" d="M24 44c5.3 0 10.1-2 13.7-5.4l-6.3-5.3C29.4 35.5 26.8 36 24 36c-5.3 0-9.8-3.5-11.4-8.3l-6.5 5C9.6 39.7 16.2 44 24 44z"/><path fill="#1976D2" d="M43.6 20.5H42V20H24v8h11.3c-.8 2.4-2.4 4.4-4.4 5.8l6.3 5.3C40.7 36.6 44 30.9 44 24c0-1.3-.1-2.7-.4-3.5z"/></svg>
    Sign in with Google
  </a>
</div>
</body></html>`;
}

/* ---------------------------------------------------------------- routing */

const worker = {
  async scheduled(controller, env, ctx) {
    ctx.waitUntil(
      syncNow(env)
        .then((r) => console.log("Scheduled sync:", JSON.stringify(r)))
        .catch((err) => console.error("Scheduled sync failed:", err.message))
    );
  },

  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/auth/google" && request.method === "GET") return googleAuthRedirect(env, url);
    if (path === "/auth/callback" && request.method === "GET") return googleAuthCallback(env, request, url);

    if (path === "/logout" && request.method === "GET") {
      return new Response(null, { status: 302, headers: { location: "/", "set-cookie": sessionCookie("", 0) } });
    }

    // Icons are public assets, no session needed.
    if (path === "/favicon.svg") {
      return new Response(FAVICON_SVG, {
        headers: { "content-type": "image/svg+xml", "cache-control": "public, max-age=604800" }
      });
    }
    if (path === "/favicon.ico") {
      return new Response(null, { status: 301, headers: { location: "/favicon.svg" } });
    }
    if (path === "/apple-touch-icon.png" || path === "/apple-touch-icon-precomposed.png") {
      const bytes = Uint8Array.from(atob(TOUCH_ICON_B64), (c) => c.charCodeAt(0));
      return new Response(bytes, {
        headers: { "content-type": "image/png", "cache-control": "public, max-age=604800" }
      });
    }

    // Everything below needs a signed-in session.
    const session = await readSession(env, request);

    if (path === "/link" && request.method === "GET") {
      if (!session) return new Response(null, { status: 302, headers: { location: "/" } });
      return html(linkPage());
    }

    if (path === "/api/link/list" && request.method === "GET") {
      if (!session) return json({ error: "Not signed in" }, 401);
      const rows = await env.DB.prepare(
        "SELECT item_id, institution, added_at, last_error FROM plaid_items ORDER BY added_at"
      ).all();
      return json({ items: rows.results || [] });
    }

    if (path === "/api/link/token" && request.method === "POST") {
      if (!session) return json({ error: "Not signed in" }, 401);
      try {
        // Plaid rejects PII in client_user_id, so derive a stable opaque id
        // from the email rather than sending the address itself.
        const userId = (await hmac(env.SESSION_SECRET, `plaid-user:${session.e}`)).slice(0, 32);
        const body = await request.json().catch(() => ({}));

        const params = {
          user: { client_user_id: userId },
          client_name: "Finance Overview",
          country_codes: ["US"],
          language: "en"
        };

        // OAuth institutions (Chase, Capital One and others) bounce the user to
        // the bank's own site and back, which needs a registered redirect URI.
        if (env.PLAID_REDIRECT_URI) params.redirect_uri = env.PLAID_REDIRECT_URI;

        if (body.item_id) {
          // Update mode: re-authenticate an existing Item, for instance after a
          // 2FA challenge expired the session. products must be omitted here,
          // and the access_token does NOT change, so no exchange afterwards.
          const row = await env.DB.prepare("SELECT access_token FROM plaid_items WHERE item_id = ?")
            .bind(body.item_id).first();
          if (!row) return json({ error: "Unknown item" }, 404);
          params.access_token = row.access_token;
          // Adding a product to an Item already linked. The bank asks for the
          // extra consent, the access_token still does not change.
          if (body.investments) params.products = ["investments"];
        } else {
          params.products = ["transactions"];
          // Consented now, fetched later. Institutions without investments
          // ignore it, so this is safe to send every time.
          params.additional_consented_products = ["investments"];
        }

        const r = await plaid(env, "/link/token/create", params);
        return json({ link_token: r.link_token, update: Boolean(body.item_id) });
      } catch (err) {
        return plaidError(err);
      }
    }

    if (path === "/api/link/exchange" && request.method === "POST") {
      if (!session) return json({ error: "Not signed in" }, 401);
      try {
        const { public_token } = await request.json();
        if (!public_token) return json({ error: "Missing public_token" }, 400);

        const ex = await plaid(env, "/item/public_token/exchange", { public_token });

        // Resolve a friendly institution name for the source column.
        let institution = "plaid";
        try {
          const item = await plaid(env, "/item/get", { access_token: ex.access_token });
          if (item.item && item.item.institution_id) {
            const inst = await plaid(env, "/institutions/get_by_id", {
              institution_id: item.item.institution_id,
              country_codes: ["US"]
            });
            institution = (inst.institution && inst.institution.name) || institution;
          }
        } catch {
          // Name lookup is cosmetic. Keep the connection either way.
        }

        await env.DB.prepare(
          `INSERT INTO plaid_items (item_id, access_token, institution, added_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(item_id) DO UPDATE SET
             access_token=excluded.access_token, institution=excluded.institution`
        ).bind(ex.item_id, ex.access_token, institution, new Date().toISOString()).run();

        return json({ ok: true, institution });
      } catch (err) {
        return plaidError(err);
      }
    }

    if (path === "/api/category" && request.method === "POST") {
      if (!session) return json({ error: "Not signed in" }, 401);
      const body = await request.json().catch(() => ({}));
      const merchant = String(body.merchant || "").trim();
      if (!merchant) return json({ error: "Missing merchant" }, 400);
      const category = body.category ? String(body.category) : null;
      if (category) {
        await env.DB.prepare(
          `INSERT INTO category_overrides (merchant, category, updated_at) VALUES (?, ?, ?)
           ON CONFLICT(merchant) DO UPDATE SET category=excluded.category, updated_at=excluded.updated_at`
        ).bind(merchant, category, new Date().toISOString()).run();
      } else {
        await env.DB.prepare("DELETE FROM category_overrides WHERE merchant = ?").bind(merchant).run();
      }
      return json({ ok: true, merchant, category });
    }

    // Alert rules. The dialog lists, saves, deletes and test-fires them here.
    if (path === "/api/rules" && request.method === "GET") {
      if (!session) return json({ error: "Not signed in" }, 401);
      // Webhooks are secrets of a sort. The page gets a masked tail, enough to
      // tell two channels apart, never the full URL.
      const rules = (await listRules(env)).map((r) => ({
        ...r, webhook: undefined, webhook_tail: r.webhook ? r.webhook.slice(-6) : null
      }));
      return json({ rules, default_webhook: !!env.SLACK_WEBHOOK_URL });
    }

    if (path === "/api/rules" && request.method === "POST") {
      if (!session) return json({ error: "Not signed in" }, 401);
      const body = await request.json().catch(() => ({}));
      let r;
      try { r = cleanRule(body); } catch (err) { return json({ error: err.message }, 400); }
      await ensureRulesTable(env);
      const now = new Date().toISOString();
      const id = body.id ? Number(body.id) : null;
      if (id) {
        // A blank webhook field on edit keeps the stored one. The page never
        // has the full URL, so it cannot send it back. clear_webhook=true clears it.
        const keep = !r.webhook && body.clear_webhook !== true;
        const res = await env.DB.prepare(
          `UPDATE alert_rules SET name=?, enabled=?, account_id=?, currency=?, direction=?,
             min_amount=?, category=?, match=?, include_pending=?,
             webhook=${keep ? "webhook" : "?"}, updated_at=? WHERE id=?`
        ).bind(...[r.name, r.enabled, r.account_id, r.currency, r.direction, r.min_amount,
                   r.category, r.match, r.include_pending,
                   ...(keep ? [] : [r.webhook]), now, id]).run();
        if (!res.meta || res.meta.changes === 0) return json({ error: "Unknown rule" }, 404);
        return json({ ok: true, id });
      }
      const res = await env.DB.prepare(
        `INSERT INTO alert_rules (name, enabled, account_id, currency, direction, min_amount,
           category, match, include_pending, webhook, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(r.name, r.enabled, r.account_id, r.currency, r.direction, r.min_amount,
             r.category, r.match, r.include_pending, r.webhook, now, now).run();
      return json({ ok: true, id: res.meta && res.meta.last_row_id });
    }

    if (path === "/api/rules/toggle" && request.method === "POST") {
      if (!session) return json({ error: "Not signed in" }, 401);
      const body = await request.json().catch(() => ({}));
      await ensureRulesTable(env);
      const res = await env.DB.prepare("UPDATE alert_rules SET enabled=?, updated_at=? WHERE id=?")
        .bind(body.enabled ? 1 : 0, new Date().toISOString(), Number(body.id)).run();
      if (!res.meta || res.meta.changes === 0) return json({ error: "Unknown rule" }, 404);
      return json({ ok: true });
    }

    if (path === "/api/rules/delete" && request.method === "POST") {
      if (!session) return json({ error: "Not signed in" }, 401);
      const body = await request.json().catch(() => ({}));
      await ensureRulesTable(env);
      const id = Number(body.id);
      await env.DB.prepare("DELETE FROM alert_rules WHERE id=?").bind(id).run();
      // Its sent-log rows go too, so a rule re-created later starts clean.
      await env.DB.prepare("DELETE FROM alerts_log WHERE rule LIKE ?").bind(`rule:${id}:%`).run();
      return json({ ok: true });
    }

    if (path === "/api/rules/test" && request.method === "POST") {
      if (!session) return json({ error: "Not signed in" }, 401);
      const body = await request.json().catch(() => ({}));
      await ensureRulesTable(env);
      const row = await env.DB.prepare("SELECT * FROM alert_rules WHERE id=?").bind(Number(body.id)).first();
      if (!row) return json({ error: "Unknown rule" }, 404);
      const url = row.webhook || env.SLACK_WEBHOOK_URL;
      if (!url) return json({ error: "No Slack webhook. Add one to the rule or set SLACK_WEBHOOK_URL." }, 400);
      const tag = env.ALERT_PREFIX === "" ? "" : (env.ALERT_PREFIX || "*Finance*") + "  ";
      try {
        await postSlack(url, `${tag}Test from rule "${row.name}". Matching transactions will post here.`);
      } catch (err) {
        return plaidError(err);
      }
      return json({ ok: true });
    }

    if (path === "/api/limit" && request.method === "POST") {
      if (!session) return json({ error: "Not signed in" }, 401);
      const body = await request.json().catch(() => ({}));
      const id = String(body.account_id || "");
      if (!id) return json({ error: "Missing account_id" }, 400);
      // null clears the override and hands the card back to whatever Plaid reports
      const raw = body.limit;
      let value = null;
      if (raw !== null && raw !== undefined && String(raw).trim() !== "") {
        value = Number(raw);
        if (!isFinite(value) || value <= 0) return json({ error: "Limit must be a positive number" }, 400);
      }
      const res = await env.DB.prepare("UPDATE accounts SET manual_limit = ? WHERE id = ?")
        .bind(value, id).run();
      if (!res.meta || res.meta.changes === 0) return json({ error: "Unknown account" }, 404);
      return json({ ok: true, limit: value });
    }

    // Unlink a connection: revoke it at Plaid, then delete its local rows.
    if (path === "/api/link/remove" && request.method === "POST") {
      if (!session) return json({ error: "Not signed in" }, 401);
      const body = await request.json().catch(() => ({}));
      const itemId = String(body.item_id || "");
      if (!itemId) return json({ error: "Missing item_id" }, 400);

      const row = await env.DB.prepare(
        "SELECT access_token, institution FROM plaid_items WHERE item_id = ?"
      ).bind(itemId).first();
      if (!row) return json({ error: "Unknown connection" }, 404);

      // Which accounts belong to this connection. Ask Plaid first, since rows
      // stored before item_id existed carry no link. Fall back to the column
      // when the token is already dead.
      let ids = [];
      try {
        const bal = await plaid(env, "/accounts/balance/get", { access_token: row.access_token });
        ids = bal.accounts.map((a) => a.account_id);
      } catch {
        const r = await env.DB.prepare("SELECT id FROM accounts WHERE item_id = ?").bind(itemId).all();
        ids = (r.results || []).map((x) => x.id);
      }

      // Revoke at Plaid so it stops refreshing. Note this does not free a slot
      // on the Trial plan.
      let revoked = true;
      try {
        await plaid(env, "/item/remove", { access_token: row.access_token });
      } catch {
        revoked = false;
      }

      for (let i = 0; i < ids.length; i += 40) {
        const c = ids.slice(i, i + 40);
        const ph = c.map(() => "?").join(",");
        await env.DB.prepare(`DELETE FROM transactions WHERE account_id IN (${ph})`).bind(...c).run();
        await env.DB.prepare(`DELETE FROM accounts WHERE id IN (${ph})`).bind(...c).run();
      }
      await env.DB.prepare("DELETE FROM plaid_items WHERE item_id = ?").bind(itemId).run();

      return json({ ok: true, institution: row.institution, accounts: ids.length, revoked });
    }

    if (path === "/sync/run" && request.method === "POST") {
      if (!session) return json({ error: "Not signed in" }, 401);
      try {
        return json(await syncNow(env));
      } catch (err) {
        return plaidError(err);
      }
    }

    if (path === "/" && request.method === "GET") {
      if (!session) return html(loginPage(url.searchParams.get("error")));
      return handleDashboard(env, session.e);
    }

    return new Response("Not found", { status: 404 });
  }
};

// Every answer leaves with the kit headers: HSTS, nosniff, and the base CSP on HTML.
export default {
  scheduled: (controller, env, ctx) => worker.scheduled(controller, env, ctx),
  async fetch(request, env) {
    return withSecurityHeaders(await worker.fetch(request, env));
  }
};
