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
//   OPENFINANCE_API_KEY         -> if set, also pulls from OpenFinance (openfinance.sh)
//   SLACK_WEBHOOK_URL           -> enables Slack alerts
//   ALERT_LARGE_TX              -> default 1000
//   ALERT_LOW_BALANCE           -> default 500
//   SYNC_DAYS                   -> days of transaction history, default 180

import { publicError, safeEqual, serveStored, withSecurityHeaders } from "./vendor/worker-security/dist/index.js";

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
const TOUCH_ICON_B64 = "iVBORw0KGgoAAAANSUhEUgAAALQAAAC0CAYAAAA9zQYyAAAABmJLR0QA/wD/AP+gvaeTAAAO4UlEQVR4nO3de3Bc1X0H8O+5+36vVloJJNmSjUz8wFgBYgwtjjFg4jJDApMhJaGZkkeHQJlAmTSPSUMD7TCdTN6EMpNA0uIBx5MWh6Q0xR6osXFq5DjGDsb4FaHHWo99v7Sr3XtP/0B2bEmW9q7uPVc6/n1mPKOV7j2/n0dfXZ09u/eIwTr2UNOibs61FQxYDuByMHQAaATgm/jnt7A/ckEsC/AMGDKcI82AI+A4qNn4IZc2figej+cs60xksUhk8SpNUW8FsJED6wEERNYnQlQB7GbAr7iivJQZ6T8psrjpgfY1N7c4NMfdHPg0gA+aXY/MOwcY40+mfc4X0NtbMruYaYF+/2pc/SoH+wQAu1l1yIIRB8OPVZv63fzQ0KhZRQwPdDja1s3BvwHOPgpAMXp8stCxLDieCHjw/YGBgTHDRzdqoHC4MwxH9Z845/cBsBk1LpFWHxi+lBkd3GbkoIYEOtjU/ikG/m0ALUaMRy4q27Qy7s/lBhNGDDanQEejUX+FO/+VA/cY0Qy5ODHgtMbYZ7OjA/8917Hqnhr4I5es5IrjNwBunmsT5KIXYMAnPd4QKxWzu+YyUF1X6FBj201geBG0jkyMt83n5PfGYrFiPSfrDvTEfPmnABz1FCRkVgz/xyqOzel0b1rvqbqW1YKNrQ8w8OdAYSZm4ljH7dWdwWB7RO+pNV+hg03tn5wIM60tE1EOak5+Sy4Wi9d6Qk2BDkbbP8I4fwl0ZSbi9ficfEOtc+pZr7YNze1XMs5/AQozscaHChVsQY0zgxmX7VpaWnwVTXkFQKsRnRFSH7bC7Q35ysXsjtmOnDHQDk/4GQA3GdYXIfW73uUNHS8Xs4dnOuiCc+iJ5bktxvdFSN0yzK52p4eGei90wLTzkkgkElTAv2VaW4TUJ8Srtp8DV1/w+dy0Uw6Xv/HbHNhoXl+E1K3N7SkUy2PZPdN9ccqUIxxt6+Yc+0FvASXzV0FR+cpUKtY3+QtTphycs0dBYSbzm0+z43vTfeG8K3QksniVqqiHQK8GkoVA45syydh5S3nnBVdVql+b/DlC5i0b++bkT529Qvuam1vsmmMAdEMrWUg4vyWTiO088/Ds1dihOe4GhZksMJwp3zj38dlAT+ybQciCwsBvCDe3rTnzWAHefzII2gSGLFQq/8yZD+0AoCnqR6zrhojma+pAdMUGNCxeDae/CU5/Q83ncs5RzidQSp1G4sQ+DB95FWq5YGK3NfTE2D3o7PwyentLDADCTW2/5sBtlnZFTBdsXY5lm/4WjV3rDBtTq5TQu/d5nHrtGWjVsmHj6sU4/1g6EfslA2APNbUnAB60rBtiLsawdP29uOzm+8CYOauyY6lB/H7LI8gPnzBl/Bo8nYkPfkEJNS3qpjBLjDGsuuPr6LrlftPCDACehjas/dxPEO6w7KnYZgBQONdWWNUBMd/S9fei7aqPCqll9/hx9ae/B390iZB6k3QEmlo/oExsNk4kFGxdjstuvk9oTZvLhyv/8gkodvEvaTDgKgXAB4RXJkIs2/SgqdOMC/G3dGHR2ruE12WMrVbAYMnvB2IuX1MHGruutaz+0g2fg+JwC63JOFYrAOgJoYSaV26wtL7DG0R02fVCa3KODgW0P52UQu2rrW4B0eXrxRZkCFGgJeUKNlvdAjxNiwRXZGEFgEdwVSKA0xeyugW4A02CK/KAAsF/2o0IwubBt1V8Dxas6RBiIgo0kQoFmkiFAk2kQoEmUqFAE6lQoIlUKNBEKhRoIhUKNJEKBZpIhQJNpEKBJlKhQBOpUKCJVCjQRCoUaCIVCjSRCgWaSIUCTaRCf1PFQMzugt3bCFbjzaGca1ALcWhqxeTOLh4U6DlQXD6Elm9C4LIPw9u6BorLp38QzlEtxFF4702kj/wXCv2/Azg3vtmLBAW6DkyxoaH7LkTX3QubJzzHwRjs/ihCq25DaNVtGBs8iNjOf0E5ftKYZi8yNIfWSXH5sOiO7+CSGx+ee5in4WnrxtJ7tiC06i8MH/tiQFdoHZjDg867noa72dwdiJnNhrZbH4XNFUTywFZTa8mGrtC1Ygztm79pepjPrXfJhofgXyJ2B8+FjgJdo2DXjQgs2yC2KFPQtvkx2L0RsXUXMAp0LZiC6J9/wZLSNk8QTes+a0nthYgCXQPvpavhinRYVr/hyjvpKl0jCnQNAl03WFqf2WzipzsLFAW6Bq6mLqtbgK9jrdUtLAgU6BrY/VGrW4AzeKnVLSwIFOga2Op5SdvoHjzW78i/EFCgiVQo0EQqFGgiFQo0kQoFmkiFAk2kQoEmUqFAE6lQoIlUKNBEKhRoIhUKNJEKBZpIhQJNpEKBJlKhQBOpzJuNZphig+vSD8LdeT2cLaugeBomdiaqbeNDcA3aWAqV3GmUBw9g7PhOVHOnTe2ZzD/zItDuzj9D8JrPwBFeXP8gTIHibYTL2whXyxUIXvVXKJ54Ddl9T0MdSxnXLJnXLA00s9kRuu5B+JabsY8bg7drI9yL1iL56uMoDx4woQaZbyybQzPFhsimx00K858oLj8aN/0zPEvWm1qHzA+WBTq07n64264RUovZ7Gi48StwRi8XUo9Yx5JAu1q74Vt5u9CaTHEgctOjYA6v0LpELAsCzRD80OfFlwVg8zcjsOYuS2oTMYQH2tF4maW/+v1XfBzMaf0+G8QcwgPt7rR2v2Nmd8HdQXsuy8qCK/Qy0SWncLeLeTJKxBMeaLu3UXTJqT0EWq1ugZhEeKAVl190ySlonzh5iV/lqPGPUkrfAzEFvduOSIUCTaRCgSZSoUATqVCgiVQo0EQqFGgiFQo0kQoFmkiFAk2kQoEmUqFAE6lQoIlUKNBEKhRoIhUKNJEKBZpIhQJNpEKBJlKhQBOpUKCJVCjQRCoUaCIVCjSRCgWaSIUCTaRCgSZSoUATqVCgiVQo0EQqFGgiFQo0kQoFmkiFAk2kQoEmUqFAE6lQoIlUFABcZEHOhZYzpIeF2DPmQc8W9MAVAHmRFdWxpMhy09LG0rqOrxYSJnWip4eUruPLubhJnejoIS/8e11QAGREVlQzp0WWm74HnQEdTw+Y1Ent1MKoruOLyUGTOqndeFbsDxUDcgoHFxroUt9vRZab1vjI27qOz5/cbVIntSsMvqXr+NGjr5vUSe1SfQeF1uNATlHAekUWLfXvg1bOiSw5tYf39uo6PnfqDahjWZO6qU3+pL6Ajr67B5WitT2PviP8hyqjcMb/ILIir5aRO/iCyJLnKfW/iWo2puscXi0h/uZPTepodrk/7tU97dEqJZx6/VmTOprd6LE3UEz2iy57SuFcOSy6auHt7agme0WXBbiKbM8zdZ2a+v02lOMnDW5odlxTMfL6k3Wd2//bnyM/bE3Px/+nvp7ngoG9q2hcPSC6MNcqSOz8R2jlgtC6mZ5nUUmequtcTa2g/6W/h1oWuiiEkT1PoRw/Ude5mlrBwee/hOqY2J6P7/gR8sPHhdYEAA04puQTp98B0Ce6eDU7iMSOfxAW6sLRl5E/tG1OY4yn+tH/4iPCQp06vB2JnufmNEYx0YcDWx4WFuqB/dvRu/vfhdSaTGHaERsAuL2BlQC7WnQDan4Epf59cC+6BoorYE4RriKz/1lke35iyHCV3BDyp/bA33kdbO6gIWNOxjUVI7ufwshuY35tlzJDGD22B43L1sHhMa/n46/8CMdf+aEp49cgk4nHHrEBgMcTsoPhE1Z0oZXSKBx9GYxxOJsuB1Psho1dGuhBYudjKPXuMWxMAFCLKaQObwcAeFuWg9kcho2d/+NeDPzqK8id+F/DxgSA8UISAz0vAgCCrSugGNhz/NhevPXClzFy5DXDxtSLA6+Ui7nnGQCgs9MdylcGAUQs6wgAc3jgWXIDXK1XwRZogc3bqOt8bSwNrZhEefhtlN57Q/dqRj0UhxeBy2+Eb/FaOMOtsHubAFb7+dVCCmohjmLsLeRO7BLyIo7N6UXLFRsRWXotPJFWuPyNYKz2psv5JMZzCaT6DmL0yC4rVjOmYIw9lB4d+P7Z/0W4sfUHnLEHrWyKkHppnK/IJWJHz77bjtmVH1vZECFz0JNLxI4C57x9NDU8cJiDWf8aLyE6cca2nPn4vPdDM017XHw7hMxJRVMqW888OC/QmWRsBweMXRIgxEQM2JofHh4583jKHStM44+JbYmQumlVrj1x7iemBDqTjO0A2HZxPRFSt/+YeKX7rGnvKVRU7YsAxL7RghB9qoqNTXnOZ5vuyFIpl3F7QhoYbja/L0L0Y5w/mR4d/Lcpn5/hHHu4sW0XZ7jexL4IqQMfYlXninS6d8rNoTNtY1CFQ/0UBN9zSMhsOPDwdGEGZtmXIz001MvB7zOnLUL04xw/y8ZjWy/09Wnn0OcqF3N/cHuDAYCmHsRyx5ysfEexWBy/0AGzBhoAysXcTrcvcCXAVhjXGyG65G2a7ZZE4vSMb0esdSswzefAPQB65t4XIbqNQ+N3JpN9s+4/UfPedrFYrIiK7VZQqIlYnHF8/v0X/Gana7PGTKYv9X6o+f76eiNEFw0cD6QTgzXfpKjj3oo/CYc7w9xReRkc19VzPiE1GOfgf52Nx3Rt4lLTk8LJSqV0qdzassVVri5mwJp6xiBkBgXO2J3Z+KDu9xTVFWgAQDKplou57R5fKA1gE+q82hMyyVFFYZszowNv1HNy/YGeUCpm97l8oTcBbGSASXsRkIsB5/iZx179WHxk5qW5mRh2VQ0G2yPMyZ8CrNkOgSxcDDitgf/dTK8A1mrOV+gzyuXsWLmY+4XbFzwC4FoAIaPGJtKqco4fKprr45lk3++MGNCceW9npzuUq34RjH8VFGwylQaO/1Ts7LHU8IChm4Wa+kQu0NrapJTZQ2D4GwBRM2uRBaHCgK1Vrj0x+U4To4hZmejqcoUzY3dzzh8A2DVCapJ5hO/nTHlOs1VfyA8N6fvbGjoJX2oLtbQsYZrjds757QDWAzBuMzsyX2Q4sEth7FWVa7/JxWPviips6dpxNBr1l1TnakXBGgDdAJYDaAAQBlgY4OZslUnmKg/wPMDyAJIAehnHMY2xdxSmvZMejR0CoFrR2P8DYb1ZG9wUbcAAAAAASUVORK5CYII=";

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

// String comparison short-circuits on the first differing byte, which leaks the
// secret one character at a time to anyone willing to time the responses. This
// always walks the whole string.
// Constant-time compare from @mtn/worker-security.
function timingSafeEqual(a, b) {
  return safeEqual(String(a), String(b));
}

// A 502 the caller may see: an error id, with the detail in the Worker log under it.
// A Plaid error with a Plaid code keeps Plaid's own message, which is written
// for the person setting this up.
const plaidError = (err) =>
  json({ error: publicError(err, undefined, (e) => (e && e.code ? e.message : null)).message }, 502);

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
  if (!timingSafeEqual(expected, sig)) return null;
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

// A bank's name, logo and colour. Plaid sends the logo as a base64 PNG, and null
// for banks it has none for. Anything that is not a PNG or a colour is dropped.
const LOGO_MAX = 300000;
const isLogo = (s) => typeof s === "string" && s.length < LOGO_MAX && /^iVBORw0KGgo[A-Za-z0-9+/]*={0,2}$/.test(s);
const brandColor = (s) => (/^#[0-9a-f]{6}$/i.test(String(s || "")) ? String(s).toLowerCase() : null);

async function lookupInstitution(env, accessToken) {
  const item = await plaid(env, "/item/get", { access_token: accessToken });
  if (!item.item || !item.item.institution_id) return null;
  const r = await plaid(env, "/institutions/get_by_id", {
    institution_id: item.item.institution_id, country_codes: ["US"],
    options: { include_optional_metadata: true }
  });
  const i = r.institution;
  return i ? { name: i.name || null, logo: isLogo(i.logo) ? i.logo : null, color: brandColor(i.primary_color) } : null;
}

async function saveLogo(env, itemId, inst) {
  await env.DB.prepare("UPDATE plaid_items SET logo = ?, brand_color = ? WHERE item_id = ?").bind(inst.logo, inst.color, itemId).run();
}

// Connections made before logos existed, or where the lookup failed. A logo is
// cosmetic, so nothing here can fail a sync.
async function fillLogos(env) {
  let rows;
  try { rows = (await env.DB.prepare("SELECT item_id, access_token FROM plaid_items WHERE logo IS NULL").all()).results || []; }
  catch { return; }
  for (const r of rows) {
    try {
      const inst = await lookupInstitution(env, r.access_token);
      if (inst && (inst.logo || inst.color)) await saveLogo(env, r.item_id, inst);
    } catch (err) {
      console.log(`logo lookup failed for ${r.item_id}: ${publicCode(err.code)}`);
    }
  }
}

// A database made from an early schema.sql lacks these columns. Added once, when
// they are missing, so an upgrade needs no manual step.
let itemColumnsReady = false;
async function ensureItemColumns(env) {
  if (itemColumnsReady) return;
  try {
    await env.DB.prepare("SELECT last_error, logo, brand_color FROM plaid_items LIMIT 1").all();
  } catch {
    for (const col of ["last_error", "logo", "brand_color"]) {
      try { await env.DB.prepare(`ALTER TABLE plaid_items ADD COLUMN ${col} TEXT`).run(); }
      catch { /* it is there already */ }
    }
  }
  itemColumnsReady = true;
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

// What each connection error means, in plain words. One map for the dashboard
// banner and the Link a bank page. Codes: https://plaid.com/docs/errors/item/
const CONNECTION_ISSUES = {
  ITEM_LOGIN_REQUIRED: { text: "The bank wants you to sign in again.", step: "Reconnect", reconnect: true },
  NO_ACCOUNTS: { text: "The bank no longer shares any account.", step: "Reconnect, then pick every account", reconnect: true,
    note: "Pick every account you want here. Accounts you leave out stop syncing." },
  ITEM_LOCKED: { text: "The bank locked the login.", step: "Unlock it at the bank, then Reconnect", reconnect: true },
  OTHER: { text: "The last sync failed.", step: "Open Link a bank", showCode: true }
};
const issuesForPage = () => JSON.stringify(CONNECTION_ISSUES).replace(/</g, "\\u003c");
// Only a code shaped like a code leaves the Worker. Raw upstream text goes to the log.
const publicCode = (code) => (/^[A-Z][A-Z0-9_]{2,59}$/.test(String(code || "")) ? String(code) : "SYNC_FAILED");

// One entry per connection for the page. Named columns only: access_token never
// leaves the database here. Null means the status could not be read.
async function readConnections(env, accounts) {
  try {
    const rows = (await env.DB.prepare(
      "SELECT item_id, institution, last_error FROM plaid_items ORDER BY added_at"
    ).all()).results || [];
    const byName = {};
    for (const r of rows) (byName[r.institution] = byName[r.institution] || []).push(r.item_id);
    const known = new Set(rows.map((r) => r.item_id));
    const connOf = {}, newest = {};
    for (const a of accounts) {
      let id = null;
      if (a.item_id) id = known.has(a.item_id) ? a.item_id : null;
      // Rows from before item_id existed: the name decides, but only when it is unambiguous.
      else if ((byName[a.source] || []).length === 1) id = byName[a.source][0];
      connOf[a.id] = id;
      if (id && (!newest[id] || a.updated_at > newest[id])) newest[id] = a.updated_at;
    }
    // Whether there is a logo, never the image. No columns yet means no logos.
    const looks = {};
    try {
      for (const r of (await env.DB.prepare("SELECT item_id, logo IS NOT NULL AS logo, brand_color FROM plaid_items").all()).results || []) looks[r.item_id] = r;
    } catch { /* the columns are not there yet */ }
    const connections = rows.map((r) => ({
      logo: !!(looks[r.item_id] && looks[r.item_id].logo),
      brandColor: brandColor(looks[r.item_id] && looks[r.item_id].brand_color),
      id: r.item_id, institution: r.institution || "Bank",
      status: r.last_error ? "broken" : "ok",
      code: r.last_error ? publicCode(r.last_error) : null,
      lastOk: newest[r.item_id] || null
    }));
    return { connections, connOf };
  } catch (err) {
    console.log("connection status failed: " + err.message);
    return { connections: null, connOf: {} };
  }
}

async function fetchItem(env, item, startDate, endDate) {
  const bal = await plaid(env, "/accounts/balance/get", { access_token: item.access_token });

  const accounts = bal.accounts.map((a) => ({
    id: a.account_id,
    item_id: item.item_id,
    source: item.institution || "plaid",
    name: a.name || a.official_name || "Account",
    // The group decides loans and investments: a mortgage or an IRA subtype says
    // nothing to the totals. Checking and savings keep their subtype, because
    // low-balance alerts match on it.
    type: a.type === "loan" ? "loan"
      : a.type === "investment" || a.type === "brokerage" ? "brokerage"
      : a.subtype || a.type || null,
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
  const issues = [];
  // The page gets a code. The full upstream message stays in the Worker log.
  const note = (item, kind, err) => {
    const institution = item.institution || "Bank", code = publicCode(err.code);
    errors.push(`${institution}${kind === "holdings" ? " holdings" : ""}: ${code}`);
    issues.push({ id: item.item_id, institution, code, kind });
    if (err.message) console.log(`${kind} failed for ${item.item_id}: ${err.message}`);
    return code;
  };

  for (const item of items) {
    try {
      const r = await fetchItem(env, item, startDate, endDate);
      accounts.push(...r.accounts);
      transactions.push(...r.transactions);
      try {
        const hs = await fetchHoldings(env, item);
        holdings.push(...hs);
        if (hs.note) note(item, "holdings", { code: hs.note });
      } catch (err) {
        note(item, "holdings", err);
      }
      if (item.last_error) await setItemError(env, item.item_id, null);
    } catch (err) {
      // One broken connection must not stop the others syncing.
      // A failure without a Plaid code is stored too, or the banner would miss it.
      await setItemError(env, item.item_id, note(item, "connection", err));
    }
  }

  return { accounts, transactions, holdings, errors, issues };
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
         item_id=excluded.item_id, name=excluded.name, source=excluded.source, type=excluded.type,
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

/* --------------------------------------------------------------------- fx */

// Exchange rates for the currencies your accounts hold, refreshed on the same
// cron as everything else. Stored rather than fetched on page load, so the
// dashboard never waits on a third party and an outage shows yesterday's rate.
// Each is stored as units per dollar (USD_EUR 0.92). With dollar accounts only,
// nothing is fetched. The table is created on first use.
//
// Frankfurter is the European Central Bank's published reference rate: free, no
// key. open.er-api.com is the keyless fallback and carries more currencies.
const FX_DDL = `CREATE TABLE IF NOT EXISTS fx_rates (
  pair TEXT PRIMARY KEY, rate REAL NOT NULL, fetched_at TEXT NOT NULL)`;
const FX_SOURCES = ["https://api.frankfurter.app/latest?from=USD", "https://open.er-api.com/v6/latest/USD"];

// Returns the currencies that got no fresh rate. Their stored rate stays.
async function refreshFxRates(env) {
  await env.DB.prepare(FX_DDL).run();
  const rows = (await env.DB.prepare(
    "SELECT currency FROM accounts UNION SELECT currency FROM transactions UNION SELECT currency FROM holdings"
  ).all()).results || [];
  let missing = rows.map((r) => String(r.currency || "")).filter((c) => /^[A-Z]{3}$/.test(c) && c !== "USD");
  for (const url of FX_SOURCES) {
    if (!missing.length) break;
    try {
      const res = await fetch(url, { cf: { cacheTtl: 3600 } });
      if (!res.ok) continue;
      const rates = (await res.json())?.rates || {};
      const now = new Date().toISOString();
      for (const c of missing) {
        const rate = Number(rates[c]);
        if (!Number.isFinite(rate) || rate <= 0) continue;
        await env.DB.prepare(
          `INSERT INTO fx_rates (pair, rate, fetched_at) VALUES (?, ?, ?)
           ON CONFLICT(pair) DO UPDATE SET rate=excluded.rate, fetched_at=excluded.fetched_at`
        ).bind(`USD_${c}`, rate, now).run();
      }
      missing = missing.filter((c) => !(Number(rates[c]) > 0));
    } catch {
      // Try the next source.
    }
  }
  return missing;
}

// Every stored currency as units per dollar.
async function readFxRates(env) {
  const rates = { USD: 1 };
  try {
    await env.DB.prepare(FX_DDL).run();
    const rows = (await env.DB.prepare("SELECT pair, rate FROM fx_rates").all()).results || [];
    for (const r of rows) if (r.pair.startsWith("USD_") && Number(r.rate) > 0) rates[r.pair.slice(4)] = Number(r.rate);
  } catch (err) {
    console.log("fx rates failed: " + err.message);
  }
  return rates;
}

/* --------------------------------------------------------------- merchants */

// The name a category belongs to. Some banks number each installment, "Sofa
// (3/12)", so without this every payment is its own merchant. The page injects
// this exact source: keep it self-contained, no outside names.
function merchantKey(name) {
  return String(name == null ? "" : name).replace(/\s*\(\d{1,3}\/\d{1,3}\)\s*$/, "").trim();
}

// merchant key -> category. Rows saved before the suffix was stripped still
// count. The newest choice wins.
async function readOverrides(env) {
  const rows = await env.DB.prepare("SELECT merchant, category FROM category_overrides ORDER BY updated_at").all();
  return new Map((rows.results || []).map((r) => [merchantKey(r.merchant), r.category]));
}

/* ------------------------------------------------------ account nicknames */

// Your own name for an account or card, set in the Account nicknames dialog. In
// its own table, so a sync never overwrites it. Created on first use, no manual
// migration.
const NICKNAMES_DDL = `CREATE TABLE IF NOT EXISTS account_nicknames (
  account_id TEXT PRIMARY KEY, nickname TEXT NOT NULL, updated_at TEXT NOT NULL)`;
const NICKNAME_MAX = 40;

// A nickname is cosmetic, so a failed read shows the bank's names.
async function readNicknames(env) {
  try {
    await env.DB.prepare(NICKNAMES_DDL).run();
    const rows = await env.DB.prepare("SELECT account_id, nickname FROM account_nicknames").all();
    return new Map((rows.results || []).map((r) => [r.account_id, r.nickname]));
  } catch (err) {
    console.log("nicknames failed: " + err.message);
    return new Map();
  }
}

const shownName = (nicks, a) => nicks.get(a.id) || a.name;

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
//   rates: units per dollar for each currency, { USD: 1, EUR: 0.92 }
function ruleMatches(rule, tx, acct, rates) {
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
      // The minimum is in dollars. A currency with no rate is compared as is.
      const v = Math.abs(amt) / ((rates && rates[cur]) || 1);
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

// Evaluated on every sync, on the transactions that batch carried. Deduped per rule and transaction through alerts_log.
async function runRules(env, transactions, rates, tag, nicks) {
  if (!transactions.length) return [];
  const rules = (await listRules(env)).filter((r) => r.enabled);
  if (!rules.length) return [];
  const acctRows = await env.DB.prepare("SELECT id, name, currency FROM accounts").all();
  const accts = new Map((acctRows.results || []).map((a) => [a.id, { ...a, name: shownName(nicks, a) }]));
  const overrides = await readOverrides(env);

  const out = [];
  for (const t of transactions) {
    const tx = { ...t, category: overrides.get(merchantKey(t.name)) || t.category || "OTHER" };
    const acct = accts.get(t.account_id);
    for (const r of rules) {
      if (!ruleMatches(r, tx, acct, rates)) continue;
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

  // The thresholds are dollar figures, so another currency is converted before
  // the comparison. The message still quotes the original currency. A currency
  // with no rate is left alone rather than guessed at.
  const rates = await readFxRates(env);
  const toUsd = (amount, currency) => amount / (rates[currency] || 1);
  // Incoming webhooks cannot override the app name or icon per message, so if
  // this webhook lives on a shared app the text has to say who is speaking.
  const tag = env.ALERT_PREFIX === "" ? "" : (env.ALERT_PREFIX || "*Finance*") + "  ";
  const candidates = [];
  const recovered = [];
  const nicks = await readNicknames(env);

  // The two fixed alerts need the default webhook. Rules can carry their own,
  // so they run either way.
  for (const a of webhook ? accounts : []) {
    if (!DEPOSIT_TYPES.has(String(a.type || "").toLowerCase())) continue;
    const key = `low_balance:${a.id}`;
    if (toUsd(a.balance, a.currency) < lowBalance) {
      candidates.push({
        key,
        message: `${tag}Low balance: ${shownName(nicks, a)} at ${a.balance.toLocaleString()} ${a.currency}`
      });
    } else {
      // Back above the line: forget the old alert so the next dip fires again.
      recovered.push(key);
    }
  }
  for (const t of webhook ? transactions : []) {
    if (ALERT_SKIP_CATEGORIES.has(t.category)) continue;
    if (Math.abs(toUsd(t.amount, t.currency)) >= largeTx) {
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
    candidates.push(...await runRules(env, transactions, rates, tag, nicks));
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
  // Only what Slack accepted goes into the log, so a failed post retries on the
  // next run instead of being marked sent.
  // Capped per run: a Worker gets 50 outbound requests per invocation on the
  // free plan, and the bank fetches already used some. The rest go next run.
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
  await ensureItemColumns(env);
  const accounts = [];
  const transactions = [];
  const holdings = [];
  const errors = [];
  const issues = []; // [{ id, institution, code, kind }], kind: connection, holdings or fx

  if (env.PLAID_CLIENT_ID && env.PLAID_SECRET) {
    const r = await fetchFromPlaid(env);
    accounts.push(...r.accounts);
    transactions.push(...r.transactions);
    holdings.push(...(r.holdings || []));
    errors.push(...r.errors);
    issues.push(...r.issues);
  }

  if (env.OPENFINANCE_API_KEY) {
    try {
      const r = await fetchFromOpenFinance(env);
      accounts.push(...r.accounts);
      transactions.push(...r.transactions);
    } catch (err) {
      console.log("openfinance failed: " + err.message);
      errors.push("openfinance: SYNC_FAILED");
      issues.push({ id: "openfinance", institution: "OpenFinance", code: "SYNC_FAILED", kind: "connection" });
    }
  }

  await store(env, accounts, transactions);
  if (holdings.length) await storeHoldings(env, holdings);
  // Before the alerts, because they compare in dollars.
  const noRate = await refreshFxRates(env).catch((err) => { console.log("fx failed: " + err.message); return ["?"]; });
  if (noRate.length) {
    errors.push("fx: could not refresh every exchange rate, keeping the stored ones");
    issues.push({ id: "fx", institution: null, code: "FX_FAILED", kind: "fx" });
  }

  const alerts = await runAlerts(env, accounts, transactions);
  if (env.PLAID_CLIENT_ID && env.PLAID_SECRET) await fillLogos(env);

  return { ok: true, accounts: accounts.length, transactions: transactions.length,
           holdings: holdings.length, alerts, errors, issues };
}

/* ------------------------------------------------- shared look of the pages */

// Colour tokens, fonts and the theme choice, used by the dashboard, Link a bank
// and sign-in. No page sets its own colours. The fonts are in public/fonts.
const TOKENS_CSS = `@font-face {font-family: 'Inter';font-style: normal;font-weight: 100 900;font-display: swap;src: url('/fonts/inter-latin.woff2') format('woff2-variations'), url('/fonts/inter-latin.woff2') format('woff2');unicode-range: U+0000-00FF, U+0131, U+0152-0153, U+02BB-02BC, U+02C6, U+02DA, U+02DC, U+0304, U+0308, U+0329, U+2000-206F, U+20AC, U+2122, U+2191, U+2193, U+2212, U+2215, U+FEFF, U+FFFD}
@font-face {font-family: 'Inter';font-style: normal;font-weight: 100 900;font-display: swap;src: url('/fonts/inter-latin-ext.woff2') format('woff2-variations'), url('/fonts/inter-latin-ext.woff2') format('woff2');unicode-range: U+0100-02BA, U+02BD-02C5, U+02C7-02CC, U+02CE-02D7, U+02DD-02FF, U+0304, U+0308, U+0329, U+1D00-1DBF, U+1E00-1E9F, U+1EF2-1EFF, U+2020, U+20A0-20AB, U+20AD-20C0, U+2113, U+2C60-2C7F, U+A720-A7FF}
:root{color-scheme:dark;
  --color-page:#303030;--color-canvas:#3a3a3a;--color-surface:#404040;--color-surface-2:#464646;--color-ink:#ececea;--color-muted:#ababa9;
  --color-line:#4a4a4a;--color-chrome:#2a2a2a;--color-brand:#8cb8e6;--color-brand-hover:#a6c9ee;--color-brand-ink:#0b1727;--color-accent:#20b69b;
  --color-accent-ink:#3ccfb2;--color-info:#7db1e8;--color-danger:#f29090;--color-success:#4cc08e;--color-warning:#e5ae4e;--color-tile-blue:#34404e;
  --color-tile-green:#2f4a3f;--color-tile-peach:#4a3f2c;--color-tile-red:#4e3434;--color-series-1:#8cb8e6;--color-series-2:#888886;--color-series-3:#20b69b;
  --color-series-4:#7db1e8;--color-series-5:#c2c2bf;--color-series-1-soft:#7a8a9c}
:root[data-theme="light"]{color-scheme:light;
  --color-page:#f6f8fb;--color-canvas:#ffffff;--color-surface:#eef2f6;--color-surface-2:#e6ebf1;--color-ink:#172b3d;--color-muted:#5f6f85;
  --color-line:#e3e8ef;--color-chrome:#ffffff;--color-brand:#142e4a;--color-brand-hover:#1c4266;--color-brand-ink:#ffffff;--color-accent:#20b69b;
  --color-accent-ink:#0e7865;--color-info:#2f6daa;--color-danger:#c23b3b;--color-success:#147a55;--color-warning:#946112;--color-tile-blue:#e8f0f8;
  --color-tile-green:#e6f3ee;--color-tile-peach:#f8efe3;--color-tile-red:#fbeaea;--color-series-1:#142e4a;--color-series-2:#b8c4d3;--color-series-3:#20b69b;
  --color-series-4:#2f6daa;--color-series-5:#8a98aa;--color-series-1-soft:#6f8ba8}`;
const THEME_SCRIPT = `<script>
// Saved choice wins, otherwise follow the phone or computer setting.
(function(){var t=null;try{t=localStorage.getItem("fin-theme");}catch(e){}
if(t!=="light"&&t!=="dark")t=window.matchMedia&&matchMedia("(prefers-color-scheme: light)").matches?"light":"dark";
document.documentElement.setAttribute("data-theme",t);
var m=document.querySelector('meta[name="theme-color"]');if(m)m.content=t==="light"?"#f6f8fb":"#303030";})();
</script>`;

/* -------------------------------------------------------------- link page */

function linkPage() {
  return `<!doctype html>
<html><head><meta charset="utf-8"><meta name="robots" content="noindex, nofollow"><title>Link a bank — Finance Overview</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml"><link rel="apple-touch-icon" href="/apple-touch-icon.png"><meta name="theme-color" content="#303030">
<meta name="viewport" content="width=device-width,initial-scale=1">
<script src="https://cdn.plaid.com/link/v2/stable/link-initialize.js"></script>
${THEME_SCRIPT}
<style>
${TOKENS_CSS}
body{font-family:Inter,system-ui,sans-serif;background:var(--color-page);color:var(--color-ink);margin:0;padding:32px;max-width:720px}
h1{font-size:18px;font-weight:500;margin:0 0 4px}
.sub{color:var(--color-muted);font-size:13px;margin-bottom:24px}
button{background:var(--color-brand);color:var(--color-brand-ink);border:1px solid var(--color-brand);border-radius:8px;padding:11px 20px;font-size:14px;cursor:pointer;font-family:inherit}
button:hover{background:var(--color-brand-hover)}
button:disabled{opacity:.5;cursor:default}
button.small{background:var(--color-canvas);border-color:var(--color-line);color:var(--color-ink);padding:4px 10px;font-size:12px;min-height:26px}
button.small:hover{background:var(--color-surface);border-color:var(--color-muted)}
button.danger{border-color:var(--color-danger);color:var(--color-danger)}
button.danger:hover{border-color:var(--color-danger);background:var(--color-tile-red)}
td.act{text-align:right;white-space:nowrap}
.dupe{color:var(--color-warning);font-size:12px}
#status{margin-top:16px;font-size:13px;color:var(--color-ink);white-space:pre-wrap}
.warn{color:var(--color-warning)}.ok{color:var(--color-success)}
.step{color:var(--color-muted);font-size:12px;margin:4px 0}
.fail{border:1px solid color-mix(in srgb,var(--color-warning) 45%,transparent);border-radius:10px;padding:14px 16px;margin:24px 0;font-size:13px}
.fail p{margin:0 0 10px}
a{color:var(--color-ink);font-size:13px}
table{width:100%;border-collapse:collapse;margin:24px 0;font-size:13px}
th{text-align:left;color:var(--color-muted);font-weight:400;font-size:12px;text-transform:uppercase;padding:6px 10px;border-bottom:1px solid var(--color-line)}
td{padding:8px 10px;border-bottom:1px solid var(--color-line)}
td.day{white-space:nowrap}
td [data-item]{display:block;margin-top:6px}
html{-webkit-text-size-adjust:100%;text-size-adjust:100%}
@media(max-width:700px){
  body{padding:20px 14px 32px;font-size:15px}
  h1{font-size:21px}
  .sub,a,#status,.fail{font-size:14.5px}
  button{width:100%;min-height:48px;font-size:16px}
  button.small{min-height:44px;padding:8px 14px;font-size:14.5px}
  /* each bank is a card, with its buttons on screen */
  table,tbody{display:block}
  table{font-size:14.5px}
  thead{display:none}
  tr{display:block;background:var(--color-canvas);border:1px solid var(--color-line);border-radius:13px;padding:14px;margin-bottom:12px}
  td,td.act{display:block;padding:0;border:0;white-space:normal;text-align:left}
  td.name{font-size:16px;font-weight:600;overflow-wrap:anywhere}
  td.day{color:var(--color-muted);font-size:13px;margin:2px 0 8px}
  td.day:before{content:"Added "}
  td.act{display:flex;gap:8px;margin-top:12px}
  td.act button{flex:1 1 0;width:auto}
  td [data-item]{margin-top:10px}
  .dupe,.step{font-size:13px;font-weight:400}
}
</style></head>
<body>
<h1>Link a bank</h1>
<div class="sub">Opens your bank's own login. Credentials go to Plaid, never to this app.</div>

<div id="linked"></div>
<button id="go">Connect an account</button>
<div id="status" role="status"></div>
<p style="margin-top:28px"><a href="/">Back to dashboard</a></p>

<script>
const status = document.getElementById('status');
const ISSUES = ${issuesForPage()};
const issueOf = c => Object.prototype.hasOwnProperty.call(ISSUES, c) ? ISSUES[c] : ISSUES.OTHER;
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';');

const dayText = s => { const d = new Date(String(s).slice(0, 10) + 'T00:00:00');
  return isNaN(d) ? '' : d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }); };

// What is wrong, the next step, and Reconnect only where it helps.
function statusCell(i) {
  if (!i.last_error) return '<span class="ok">OK</span>';
  const x = issueOf(i.last_error);
  return '<span class="warn">' + esc(x.text) + '</span>' +
    (x.showCode ? '<div class="step">' + esc(i.last_error) + '</div>' : '') +
    (x.reconnect && !x.note && x.step !== 'Reconnect' ? '<div class="step">' + esc(x.step) + '.</div>' : '') +
    (x.note ? '<div class="step">' + esc(x.note) + '</div>' : '') +
    (x.reconnect ? ' <button class="small" data-item="' + esc(i.item_id) + '">Reconnect</button>' : '');
}

// Every request goes through here, so a failure always has a reason to show.
async function call(url, body) {
  let res;
  try {
    res = await fetch(url, body ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) } : undefined);
  } catch (e) { throw new Error('No connection.'); }
  if (res.status === 401) throw new Error('You are signed out. Open the dashboard and sign in.');
  const out = await res.json().catch(() => null);
  if (!res.ok || !out) throw new Error((out && out.error) || 'The server answered ' + res.status + '.');
  return out;
}
// A failure in a box, with the button that runs the same thing again.
function failBox(el, what, why, again) {
  el.innerHTML = '<div class="fail" role="alert"><p><b>' + esc(what) + '</b> ' + esc(why) + '</p><button class="small" data-again>Try again</button></div>';
  el.querySelector('[data-again]').onclick = again;
}

async function loadLinked() {
  const el = document.getElementById('linked');
  if (!el.querySelector('table')) el.innerHTML = '<p class="sub">Loading your banks...</p>';
  let body;
  try { body = await call('/api/link/list'); }
  catch (err) { failBox(el, 'Could not load your linked banks.', err.message, loadLinked); return; }
  if (!body.items || !body.items.length) { el.innerHTML = ''; return; }
  const seen = {};
  body.items.forEach(i => { seen[i.institution] = (seen[i.institution] || 0) + 1; });

  el.innerHTML = '<table><thead><tr><th>Linked</th><th>Added</th><th>Status</th><th></th></tr></thead><tbody>' +
    body.items.map(i => {
      const dupe = seen[i.institution] > 1 ? ' <span class="dupe">linked ' + seen[i.institution] + 'x</span>' : '';
      return '<tr><td class="name"><bdi>' + esc(i.institution) + '</bdi>' + dupe + '</td><td class="day">' + esc(dayText(i.added_at)) + '</td><td>' + statusCell(i) +
        '</td><td class="act"><button class="small" data-inv="' + esc(i.item_id) + '">Add investments</button> ' +
        '<button class="small danger" data-rm="' + esc(i.item_id) + '">Remove</button></td></tr>';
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
        const r = await call('/api/link/remove', { item_id: b.getAttribute('data-rm') });
        status.textContent = 'Removed ' + r.institution + ', ' + r.accounts + (r.accounts === 1 ? ' account' : ' accounts') + ' deleted' +
          (r.revoked ? '.' : '. Plaid revoke failed, remove it from your Plaid dashboard too.');
        loadLinked();
      } catch (err) {
        // No Try again button here: a delete always takes the two presses.
        status.textContent = 'Could not remove the bank. ' + err.message + ' Press Remove to try again.';
        b.disabled = false; b.dataset.armed = ''; b.textContent = 'Remove';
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
    const body = await call('/api/link/token', itemId ? { item_id: itemId, investments: !!investments } : {});
    if (typeof Plaid === 'undefined') throw new Error('The Plaid window did not load. Reload the page.');
    status.textContent = '';
    Plaid.create({
      token: body.link_token,
      onSuccess: async (public_token) => {
        // In update mode the access_token is unchanged, so there is nothing
        // to exchange. Only a fresh link produces a token worth saving.
        if (body.update) {
          status.textContent = investments
            ? 'Investments added. Press Sync now on the dashboard.'
            : 'Reconnected. Press Sync now on the dashboard to clear the warning.';
          btn.disabled = false;
          loadLinked();
          return;
        }
        const save = async () => {
          status.textContent = 'Saving connection...';
          try {
            const saved = await call('/api/link/exchange', { public_token });
            status.textContent = 'Linked ' + saved.institution + '. Transactions can take a minute to appear.';
            loadLinked();
          } catch (err) { failBox(status, 'Could not save the connection.', err.message, save); }
          btn.disabled = false;
        };
        await save();
      },
      onExit: (err) => {
        status.textContent = err ? ('Exited: ' + (err.display_message || err.error_message || '')) : '';
        btn.disabled = false;
      }
    }).open();
  } catch (err) {
    btn.disabled = false;
    failBox(status, 'Could not open the bank login.', err.message, () => openLink(itemId, btn, investments));
  }
}

document.getElementById('go').onclick = (e) => openLink(null, e.target);
</script>
</body></html>`;
}

/* -------------------------------------------------------------- dashboard */

/* ------------------------------------------------------ your own categories */

// Categories you add in the Categories dialog, next to the built-in ones.
// "spending" decides whether they count in spend totals (a loan repayment or
// a move to savings should not). Created on first use, no manual migration.
const CUSTOM_CATS_DDL = `CREATE TABLE IF NOT EXISTS custom_categories (
  key TEXT PRIMARY KEY, label TEXT NOT NULL, spending INTEGER NOT NULL DEFAULT 1,
  color TEXT NOT NULL, created_at TEXT NOT NULL)`;
const CUSTOM_COLORS = ["#3987e5", "#d95926", "#199e70", "#c98500", "#d55181", "#9085e9", "#e66767", "#008300"];

async function listCustomCategories(env) {
  await env.DB.prepare(CUSTOM_CATS_DDL).run();
  const rows = await env.DB.prepare("SELECT key, label, spending, color FROM custom_categories ORDER BY created_at").all();
  return (rows.results || []).map((r) => ({ key: r.key, label: r.label, spending: !!r.spending, color: r.color }));
}

async function handleDashboard(env, email) {
  const acctRows = await env.DB.prepare("SELECT * FROM accounts ORDER BY balance DESC").all();
  const txRows = await env.DB.prepare(
    `SELECT date, name, amount, currency, category, account_id, pending FROM transactions ORDER BY date DESC LIMIT 20000`
  ).all();
  const holdRows = await env.DB.prepare("SELECT * FROM holdings ORDER BY value DESC").all();
  const overrideMap = await readOverrides(env);
  const overrides = Object.fromEntries(overrideMap);
  const lastSync = (acctRows.results[0] && acctRows.results[0].updated_at) || null;
  const customCats = await listCustomCategories(env).catch(() => []);
  const nicks = await readNicknames(env);
  const { connections, connOf } = await readConnections(env, acctRows.results || []);

  const rates = await readFxRates(env);

  // rated: the dollar, or a currency with a stored rate. The page leaves the
  // rest out of every total.
  const isRated = (cur) => !!rates[cur];
  const curOf = new Map((acctRows.results || []).map((a) => [a.id, a.currency]));

  const accounts = (acctRows.results || []).map((a) => ({
    rated: isRated(a.currency),
    id: a.id,
    conn: connOf[a.id] || null,
    src: a.source,
    upd: a.updated_at,
    // name is what the page shows. bankName stays the bank's own, which carries
    // the last four digits and the card brand.
    name: shownName(nicks, a),
    bankName: a.name,
    nick: nicks.get(a.id) || "",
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
    rated: isRated(t.currency || "USD"),
    category: overrideMap.get(merchantKey(t.name)) || t.category || "OTHER",
    account: t.account_id,
    pending: t.pending ? 1 : 0
  }));

  const holdings = (holdRows.results || []).map((h) => ({
    account: h.account_id, ticker: h.ticker, name: h.name, type: h.type,
    cur: h.currency || curOf.get(h.account_id) || "USD",
    rated: isRated(h.currency || curOf.get(h.account_id) || "USD"),
    qty: h.quantity, cost: h.cost_basis, value: Number(h.value) || 0
  }));

  const payload = JSON.stringify({ accounts, connections, tx, holdings, overrides, customCats, email, lastSync, rates })
    .replace(/</g, "\\u003c");

  return html(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex, nofollow"><title>Finance Overview</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml"><link rel="apple-touch-icon" href="/apple-touch-icon.png"><meta name="theme-color" content="#303030">
<meta name="viewport" content="width=device-width,initial-scale=1">
${THEME_SCRIPT}
<style>
${TOKENS_CSS}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;text-size-adjust:100%}
body{margin:0 auto;max-width:1408px;background:var(--color-page);color:var(--color-ink);
  font-family:Inter,system-ui,sans-serif;padding:20px 24px 40px;font-size:13px}
:focus-visible{outline:2px solid var(--color-brand);outline-offset:2px}

/* Row 1: title, sync health, Sync now, Menu. Row 2: period, filters. */
header{display:flex;align-items:center;gap:10px 16px;flex-wrap:wrap;margin-bottom:14px}
.bar{display:contents}
h1{font-size:20px;font-weight:700;color:var(--color-brand);margin:0}
/* sync health: the dot repeats what the text says */
.health{order:2;margin-left:auto;color:var(--color-muted);font-size:13px;font-weight:500}
.health:before{content:"";display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--color-success);margin-right:6px}
.health.warn{color:var(--color-warning);font-weight:600}.health.warn:before{background:var(--color-warning)}
.actions{order:3;position:relative;display:flex;gap:8px;flex:none}
.actions>button{font-weight:600;color:var(--color-ink);padding:7px 12px;min-height:34px;display:inline-flex;align-items:center;gap:6px}
.actions>button svg{width:14px;height:14px}
.sm{display:none!important}
.status{color:var(--color-muted);font-size:13px;margin:-4px 0 12px}
.status:empty{display:none}

.menu{display:none;position:absolute;z-index:70;top:calc(100% + 6px);right:0;width:270px;max-width:calc(100vw - 24px);padding:6px;
  background:var(--color-canvas);border:1px solid var(--color-line);border-radius:10px;box-shadow:0 12px 32px rgba(0,0,0,.28)}
.open .menu{display:block}
.menu button,.menu a.btn{display:flex;align-items:center;gap:12px;width:100%;min-height:38px;padding:8px 10px;text-align:left;
  background:transparent;border:0;border-radius:8px;color:var(--color-ink);font-size:14px}
.menu button:hover,.menu a.btn:hover{background:var(--color-surface)}
.menu svg{width:18px;height:18px;flex:none;color:var(--color-muted)}
.menu .who{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-top:6px;padding:8px 10px 4px;
  border-top:1px solid var(--color-line);font-size:13px;color:var(--color-muted)}
.menu .em{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
.menu .who a{color:var(--color-danger);flex:none;display:inline-flex;align-items:center;min-height:32px;font-weight:600}

/* one pill group, for the period */
.pills{display:inline-flex;border:1px solid var(--color-line);background:var(--color-surface);border-radius:999px;padding:2px}
.pills button{background:transparent;border:1px solid transparent;border-radius:999px;padding:5px 12px;font-size:13px;font-weight:600;
  color:var(--color-muted);white-space:nowrap}
.pills button:hover{color:var(--color-ink)}
.pills button.on{background:var(--color-canvas);border-color:var(--color-line);color:var(--color-ink)}

.periodbar{display:flex;align-items:center;gap:8px 10px;flex-wrap:wrap;margin:0 0 14px}
.cmpbtn{background:transparent;border-color:transparent;font-weight:500;padding:5px 6px;display:inline-flex;align-items:center;gap:7px;color:var(--color-ink)}
.cmpbtn .box{width:15px;height:15px;border:1.5px solid var(--color-muted);border-radius:4px;display:inline-block;position:relative;background:var(--color-canvas)}
.cmpbtn.on .box{background:var(--color-brand);border-color:var(--color-brand)}
.cmpbtn.on .box:after{content:"";position:absolute;left:4px;top:1px;width:4px;height:8px;border:solid var(--color-brand-ink);border-width:0 2px 2px 0;transform:rotate(45deg)}
.pnote{font-size:13px;color:var(--color-muted);font-variant-numeric:tabular-nums}
.pnote.warn{color:var(--color-danger)}
.filterbar{display:flex;align-items:center;gap:7px;flex-wrap:wrap}
.filterbar:empty{display:none}
.chip{display:inline-flex;align-items:center;gap:4px;max-width:320px;background:var(--color-surface);border:1px solid var(--color-brand);
  border-radius:999px;padding:2px 4px 2px 11px;color:var(--color-ink);font-size:13px}
.chip bdi{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.chip button{background:none;border:0;color:var(--color-ink);padding:0;min-width:26px;min-height:26px;font-size:16px;line-height:1;cursor:pointer;flex:none}
.clearall{border:0;background:transparent;text-decoration:underline;text-underline-offset:3px;font-weight:600}

.banner{background:var(--color-tile-peach);border:1px solid color-mix(in srgb,var(--color-warning) 45%,transparent);
  border-radius:11px;padding:10px 12px;margin-bottom:10px;font-size:12.5px;line-height:1.45}
.banner[hidden]{display:none}
.banner h2{font-size:13px;font-weight:600;margin:0}
.banner ul{list-style:none;margin:6px 0 0;padding:0;display:grid;gap:5px}
.banner li{display:flex;flex-wrap:wrap;gap:1px 10px;align-items:baseline;color:var(--color-ink)}
.banner li b{color:var(--color-ink);font-weight:600}
.banner a{color:var(--color-ink);text-underline-offset:2px;display:inline-block;padding:3px 0}
.banner small{font-size:12px}
.age,.sub-conv.age{color:var(--color-warning);font-weight:500}
button,a.btn{background:var(--color-canvas);color:var(--color-ink);border:1px solid var(--color-line);
  border-radius:8px;padding:6px 12px;font-size:13px;cursor:pointer;font-family:inherit;
  text-decoration:none;display:inline-block}
button:hover,a.btn:hover{border-color:var(--color-muted)}
button:disabled{opacity:.5;cursor:default}

/* the main column, then accounts and holdings beside it */
.page{display:flex;flex-wrap:wrap;gap:16px;align-items:flex-start;margin-top:16px}
.main{flex:999 1 560px}.side{flex:1 1 390px}
.main,.side{min-width:0;display:flex;flex-direction:column;gap:16px}
.two{display:flex;flex-wrap:wrap;gap:16px;align-items:flex-start}
.two>.card{flex:1 1 280px}

.card{background:var(--color-canvas);border:1px solid var(--color-line);border-radius:10px;padding:16px 18px;min-width:0}
.card-head{display:flex;justify-content:space-between;align-items:center;gap:8px;min-height:26px}
.card h2{outline:none;font-size:17px;font-weight:600;margin:0}
.card .cap,.pbody .cap{font-size:13px;color:var(--color-muted);margin:2px 0 10px;line-height:1.45}
.btn-clear{font-size:12px;min-height:24px;padding:2px 7px;border-radius:5px;flex:none;visibility:hidden}
.btn-clear.on{visibility:visible}

/* the strip: one card, four tiles split by lines, then what is not counted */
.strip{padding:0}
.strip-grid{display:grid;grid-template-columns:1.25fr 1fr 1fr 1fr}
#kpis{display:contents}
.tile,.kpi{padding:16px 18px;min-width:0;border-left:1px solid var(--color-line)}
.tile{border-left:0}
.hero-label,.kpi .k{font-size:13px;color:var(--color-muted);margin-bottom:4px}
.hero-figure,.kpi .v{font-size:30px;font-weight:700;line-height:1.2;letter-spacing:-.02em;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.hero-figure{color:var(--color-brand)}
.kpi .v .dlt{font-size:14px;letter-spacing:0;font-weight:600}
.kpi .d,.hero-note,.vs{font-size:12px;line-height:1.5;margin-top:4px}
.kpi .d{color:var(--color-muted)}
.hero-note{color:var(--color-warning);font-weight:500}
.hero-note::first-letter{text-transform:uppercase}
.hero-note:empty{display:none}
.vs{color:var(--color-muted)}
.vs b{font-weight:600}.vs .good{color:var(--color-success)}.vs .bad{color:var(--color-danger)}
.kpi.inv{display:none}
.split-bar,.kpi .track{display:flex;height:6px;margin-top:10px;border-radius:999px;overflow:hidden;background:var(--color-surface-2)}
.split-seg.a{background:var(--color-series-1)}.split-seg.d{background:var(--color-series-2)}
.split-legend{display:flex;justify-content:space-between;gap:4px 12px;font-size:12px;flex-wrap:wrap;margin-top:8px}
.split-legend span{display:flex;align-items:center;gap:5px}
.dot{width:8px;height:8px;border-radius:50%;flex:none}
.dot.a{background:var(--color-series-1)}.dot.d{background:var(--color-series-2)}
.strip-foot{margin:0;padding:10px 18px;border-top:1px solid var(--color-line);font-size:12px;line-height:1.5;color:var(--color-muted)}
.strip-foot:empty{display:none}
@media(max-width:1000px) and (min-width:701px){.strip-grid{grid-template-columns:1fr 1fr}
  .kpi.spend{border-left:0}.kpi.spend,.kpi.credit{border-top:1px solid var(--color-line)}}

/* accounts: a group header, then one button per account */
.sortctl{display:flex;align-items:center;gap:8px;margin:0 0 10px;font-size:13px;color:var(--color-muted)}
.sortctl .pills button{padding:3px 11px}
.agroup{margin-top:12px}
.ahead{display:flex;align-items:center;gap:8px;width:100%;margin:0 0 4px;padding:7px 10px;border:0;border-radius:8px;
  background:var(--color-surface);color:var(--color-ink);font-size:13px;font-weight:600;text-align:left}
.ahead .n{font-weight:500;color:var(--color-muted)}
.ahead .t{margin-left:auto;font-variant-numeric:tabular-nums}
.acct{display:grid;grid-template-columns:32px minmax(0,1fr) auto;gap:1px 10px;align-items:center;width:100%;padding:8px 10px;
  background:transparent;border:1px solid transparent;border-radius:8px;text-align:left;font-size:14px;color:var(--color-ink)}
.acct:hover,.sub:hover{background:var(--color-surface);border-color:transparent}
.acct.sel,.sub.sel{background:var(--color-surface);border-color:var(--color-brand)}
.acct .bank{grid-row:1/3}
.acct .row-name{grid-column:2;grid-row:1;font-weight:600}
.acct .row-val{grid-column:3;grid-row:1;font-weight:700;text-align:right}
.acct-sub{grid-column:2;grid-row:2;font-size:12px;color:var(--color-muted);overflow:hidden;text-overflow:ellipsis}
.acct-note{grid-column:3;grid-row:2;font-size:12px;color:var(--color-muted);text-align:right;display:block}
.acct-note::first-letter{text-transform:uppercase}
.acct.dim .row-name,.acct.dim .row-val,.sub.dim .sub-val{color:var(--color-muted)}
.age{white-space:nowrap}

.row{display:block;width:calc(100% + 16px);margin:0 -8px 2px;padding:6px 8px;border-radius:8px;border:1px solid transparent;
  background:transparent;color:var(--color-ink);text-align:left;font-size:14px}
button.row:hover{background:var(--color-surface);border-color:transparent}
button.row.sel{background:var(--color-surface);border-color:var(--color-brand)}
.row-top{display:flex;justify-content:space-between;margin-bottom:4px;gap:10px;min-width:0}
.row-name{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0;flex:1 1 auto}
.row-val{font-weight:600;flex:none;font-variant-numeric:tabular-nums}
.track{height:4px;background:var(--color-surface-2);border-radius:999px;overflow:hidden}
.fill{height:100%;border-radius:999px;background:var(--color-series-1)}
.kpi .fill{background:var(--color-series-1)}

/* spending by category: the donut, then one row each with its share, amount and bar */
.catbox{display:flex;align-items:center;gap:8px 28px}
.donut{flex:none;width:176px;height:176px}
.donut circle{fill:none;stroke-width:6}
.donut .ring{stroke:var(--color-surface-2)}
.donut text{fill:var(--color-ink);font-size:4.6px;font-weight:700;text-anchor:middle;font-variant-numeric:tabular-nums}
.donut .dl{fill:var(--color-muted);font-size:2.9px;font-weight:500}
.catlist{flex:1;min-width:0}
.cat{display:grid;grid-template-columns:minmax(0,1fr) 44px minmax(84px,auto);gap:5px 8px;align-items:center}
.cat .row-name i{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:8px;vertical-align:1px}
.cat .share{text-align:right;font-size:13px;color:var(--color-muted);font-variant-numeric:tabular-nums}
.cat .row-val{text-align:right}
.cat .track{grid-column:1/-1}
.meta{font-size:12px;color:var(--color-muted);margin-top:3px;display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.badge{font-size:12px;border:1px solid var(--color-line);border-radius:3px;padding:0 4px;color:var(--color-muted)}
.subs{margin:0 0 6px 42px;display:flex;flex-direction:column;gap:1px}
.sub{display:flex;justify-content:space-between;align-items:baseline;gap:8px;width:100%;font-size:13px;min-height:28px;
  padding:4px 10px;border-radius:6px;background:transparent;border:1px solid transparent;text-align:left}
.sub-cur{color:var(--color-muted);font-weight:600;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.sub-val{color:var(--color-ink);font-variant-numeric:tabular-nums}
.sub-conv{color:var(--color-muted);margin-left:8px}

/* category pills, colour is redundant: the label is always present */
.pill{display:inline-flex;align-items:center;gap:4px;font-size:12px;padding:1px 6px;border-radius:4px;
  white-space:nowrap;color:var(--color-ink);background:color-mix(in srgb, var(--c) 22%, transparent);
  border:1px solid color-mix(in srgb, var(--c) 55%, transparent)}
.pill i{width:5px;height:5px;border-radius:50%;background:var(--c);flex:none}
/* on a transaction: plain, so its colour never disagrees with the donut */
button.pill{font-family:inherit;min-height:28px;max-width:100%;padding:3px 10px;border-radius:999px;cursor:pointer;
  background:var(--color-surface);border-color:var(--color-line);color:var(--color-ink)}
button.pill span{overflow:hidden;text-overflow:ellipsis}
button.pill:after{content:"▾";color:var(--color-muted)}
button.pill:hover{border-color:var(--color-muted)}
#catmenu{position:fixed;inset:auto;margin:0;width:270px;max-height:min(420px,80vh);padding:0;overflow:hidden;
  background:var(--color-canvas);color:var(--color-ink);border:1px solid var(--color-line);border-radius:11px;box-shadow:0 12px 32px rgba(0,0,0,.35)}
#catmenu:popover-open{display:flex;flex-direction:column}
.cm-head{padding:10px 12px 8px;border-bottom:1px solid var(--color-line);font-size:12px}
.cm-head b{display:block;font-size:13px;font-weight:600;overflow-wrap:anywhere}
.cm-head span{color:var(--color-muted)}
.cm-list{overflow-y:auto;padding:4px}
.cm-list button{display:flex;align-items:center;gap:8px;width:100%;text-align:left;background:transparent;border:1px solid transparent;
  border-radius:7px;padding:6px 8px;font-size:12.5px;color:var(--color-ink)}
.cm-list button:hover{background:var(--color-surface)}
.cm-list button[aria-pressed="true"]{background:var(--color-surface);border-color:var(--color-brand)}
.cm-list i{width:8px;height:8px;border-radius:50%;background:var(--c);flex:none}
.cm-status{font-size:12px;color:var(--color-muted);padding:0 12px}
.cm-status:not(:empty){padding:8px 12px;border-top:1px solid var(--color-line)}
#catsearch,#txsearch{width:100%;background:var(--color-page);border:1px solid var(--color-line);border-radius:6px;color:var(--color-ink);
  font-size:12px;padding:7px 8px;font-family:inherit;margin-bottom:4px}
#catsearch:focus,#txsearch:focus{outline:none;border-color:var(--color-series-1)}
.limrow[hidden],.empty[hidden]{display:none}

/* Names take their own direction. They stay on the left, and a long name
   is cut at its end, not at its start. */
.row-name[dir],.tx-name[dir],.tx-sub[dir],.limrow .nm[dir]{text-align:left}

/* shown under the first six categories */
.morerow{display:flex;justify-content:space-between;gap:8px;width:100%;min-height:30px;margin-top:2px;padding:4px 6px;font-size:12px;
  background:none;border:1px solid transparent;border-radius:6px;color:var(--color-ink);text-align:left}
.morerow:hover{background:var(--color-surface)}
.morerow:before{content:"▸";color:var(--color-muted)}
.morerow[aria-expanded="true"]:before{content:"▾"}
.morerow span{flex:1}
.jump,.prow{display:none}
.holdtotal{font-size:17px;font-variant-numeric:tabular-nums}

/* transactions: a table on a wide screen, grouped by day on a phone */
.txhead{flex-wrap:wrap}
.txhead h2{margin-right:auto}
.txhead #txsearch{width:240px;margin:0}
.tx{width:100%;table-layout:fixed;border-collapse:collapse;font-size:14px}
.tx th,.tx td{padding:9px 8px;text-align:left;vertical-align:middle;border-bottom:1px solid var(--color-line)}
.tx thead th{font-size:12px;font-weight:600;color:var(--color-muted)}
.tx th:nth-child(1){width:12%}.tx th:nth-child(3){width:23%}.tx th:nth-child(4){width:17%}
.tx .tx-amt{text-align:right}
.tx tbody tr:last-child td{border-bottom:0}
.tx-day{display:none}
.tx-row:hover td{background:var(--color-surface)}
.tx-date{color:var(--color-muted);white-space:nowrap;font-size:13px}
.tx-line{display:flex;align-items:center}
.tx-line .tag{flex:none}
.tx-name{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
.tx-sub{font-size:12px;color:var(--color-muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tx-amt{font-variant-numeric:tabular-nums;font-weight:600;white-space:nowrap}
.tx-more{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:10px 6px;font-size:12px;color:var(--color-muted)}
.pos{color:var(--color-success)}
.tx-row.xfer .tx-name,.tx-row.xfer .tx-amt{color:var(--color-muted)}
.tag{font-size:12px;line-height:14px;display:inline-block;vertical-align:top;border:1px solid var(--color-line);border-radius:3px;padding:0 4px;color:var(--color-muted);margin-left:5px}
.tag.pend{border-color:var(--color-warning);color:var(--color-warning)}
.bank{position:relative;display:inline-flex;align-items:center;justify-content:center;flex:none;width:32px;height:32px;overflow:hidden;
  border-radius:7px;font-size:12px;font-weight:700;color:white}
.bank.plain{background:var(--color-muted);color:var(--color-canvas)}
.bank img{position:absolute;inset:0;width:100%;height:100%;object-fit:contain;background:white}
.bank:has(img){border:1px solid var(--color-line)}
.empty{color:var(--color-muted);font-size:12px;padding:14px 4px;text-align:center;font-style:italic}
#status{font-size:12px;color:var(--color-muted)}
.hold-t{font-size:12px;color:var(--color-muted);margin-left:5px}
.gain{color:var(--color-success)}.loss{color:var(--color-danger)}

/* modals */
.modal{position:fixed;inset:0;width:100%;height:100%;max-width:none;max-height:none;margin:0;border:0;
  background:rgba(0,0,0,.6);color:var(--color-ink);align-items:center;justify-content:center;padding:20px}
.modal[open]{display:flex}
.modal::backdrop{background:transparent}
.modal-foot[hidden],.ask[hidden]{display:none}
.ask{display:flex;align-items:center;justify-content:flex-end;gap:8px;padding:12px 20px 18px;border-top:1px solid var(--color-warning);margin-top:auto}
.ask b{flex:1;font-size:13px;font-weight:600}
.ask .danger{border-color:var(--color-danger);color:var(--color-danger)}
.modal-card{background:var(--color-canvas);border:1px solid var(--color-line);border-radius:13px;
  width:100%;max-width:560px;max-height:86vh;display:flex;flex-direction:column;overflow:hidden}
.modal-head{padding:18px 20px 0}
.modal-head h2{font-size:13px;font-weight:600;margin:0 0 3px;outline:none}
.modal-body{padding:12px 20px;overflow-y:auto}
.modal-foot{display:flex;justify-content:flex-end;gap:8px;padding:12px 20px 18px;
  border-top:1px solid var(--color-line);margin-top:auto}
.modal-foot .primary{background:var(--color-brand);border-color:var(--color-brand);color:var(--color-brand-ink)}
.modal-foot .primary:hover{background:var(--color-brand-hover)}
.modal .note{font-size:12px;color:var(--color-muted);line-height:1.5;margin:0 0 4px}
.limrow{display:flex;align-items:center;gap:10px;padding:9px 0;border-bottom:1px solid var(--color-line)}
.limrow:last-child{border-bottom:0}
.limrow .who{flex:1;min-width:0}
.limrow .nm{font-size:12px;color:var(--color-ink);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.limrow .sb{font-size:12px;color:var(--color-muted);margin-top:1px}
.limrow input,.limrow select{background:var(--color-page);border:1px solid var(--color-line);border-radius:6px;
  color:var(--color-ink);font-size:12px;padding:6px 8px;font-family:inherit}
.limrow input{width:110px;text-align:right;font-variant-numeric:tabular-nums}
.limrow select{width:180px}
.limrow input.nick{width:210px;text-align:left}
.limrow input:focus,.limrow select:focus{outline:none;border-color:var(--color-series-1)}
.rule-row .acts{display:flex;gap:6px;flex-shrink:0;align-items:center}
.rule-row .acts button{font-size:12px;padding:5px 9px}
.rule-row .acts button.danger{color:var(--color-danger);border-color:var(--color-danger)}
.rule-row.off .nm,.rule-row.off .sb{color:var(--color-muted)}
.rule-row .sw{display:flex;align-items:center;gap:6px;font-size:12px;color:var(--color-muted);cursor:pointer}
.rule-row .sw input{width:auto;margin:0}
.rform{display:grid;grid-template-columns:1fr 1fr;gap:10px 12px;padding:4px 0}
.rform label{display:flex;flex-direction:column;gap:4px;font-size:12px;color:var(--color-muted)}
.rform label.full{grid-column:1 / -1}
.rform label.chk{flex-direction:row;align-items:center;gap:8px;font-size:12px;color:var(--color-ink)}
.rform input:not([type=checkbox]),.rform select{background:var(--color-page);border:1px solid var(--color-line);border-radius:6px;
  color:var(--color-ink);font-size:12px;padding:7px 8px;font-family:inherit;width:100%;box-sizing:border-box}
.rform input:focus,.rform select:focus{outline:none;border-color:var(--color-series-1)}
.rprev{grid-column:1 / -1;font-size:12px;color:var(--color-muted);line-height:1.6;border-top:1px solid var(--color-line);padding-top:8px}
.rprev .ex{color:var(--color-ink);font-variant-numeric:tabular-nums}
.rwarn{font-size:12px;color:var(--color-danger);margin:6px 0 0}
#rulestatus{font-size:12px;color:var(--color-muted);margin-right:auto;align-self:center}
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
#limstatus,#catstatus,#nickstatus{font-size:12px;color:var(--color-muted);margin-right:auto;align-self:center}
.catnew{border:1px solid var(--color-line);border-radius:10px;padding:10px 12px;margin-bottom:10px}
.catnew-h{font-size:12.5px;font-weight:600;margin-bottom:6px}
#catcustom{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:8px}
#catcustom:empty{display:none}
#catcustom .pill button{background:none;border:0;min-width:24px;min-height:24px;padding:0 4px;color:var(--color-ink);font-size:12px;line-height:1;cursor:pointer}
#catcustom .tagx{font-size:12px;color:var(--color-muted);margin-left:4px}
.catnew-row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.catnew-row input[type=text],#catnew-name{flex:1 1 160px;min-width:0;background:var(--color-page);border:1px solid var(--color-line);
  border-radius:6px;color:var(--color-ink);font-size:12px;padding:6px 8px;font-family:inherit}
#catnew-name:focus{outline:none;border-color:var(--color-series-1)}
.catnew-chk{font-size:12px;color:var(--color-ink);display:flex;align-items:center;gap:5px;white-space:nowrap}

.dlt{font-size:max(12px,.92em);font-weight:500;white-space:nowrap}
.dlt.up{color:var(--color-danger)}.dlt.down{color:var(--color-success)}.dlt.flat,.dlt.new{color:var(--color-muted)}
.row-val .dlt{margin-left:6px;font-size:12px}

/* Phone layout. Desktop stays dense; under 700px every tap target is at least
   44px tall and body text sits at 14-15px so it reads without zooming. */
@media(max-width:700px){
  body{font-size:15px;padding:0 max(12px,env(safe-area-inset-right)) 28px max(12px,env(safe-area-inset-left))}
  button,a.btn{font-size:15px;padding:11px 14px;min-height:44px;text-align:center}

  .lg{display:none!important}
  .sm{display:inline-block!important}
  /* app bar: title, Sync now and Menu stay on top. The rest scrolls. */
  header{display:contents}
  .bar{display:flex;align-items:center;gap:10px;position:sticky;top:0;z-index:60;
    margin:0 calc(-1 * max(12px,env(safe-area-inset-right))) 10px calc(-1 * max(12px,env(safe-area-inset-left)));
    padding:max(8px,env(safe-area-inset-top)) max(12px,env(safe-area-inset-right)) 8px max(12px,env(safe-area-inset-left));
    background:var(--color-chrome);border-bottom:1px solid var(--color-line)}
  h1{flex:1;min-width:0;font-size:18px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .actions>button{min-height:44px;font-size:14px}
  #menu-btn{width:44px;padding:0;justify-content:center}
  #menu-btn svg{width:20px;height:20px}
  .menu button,.menu a.btn{min-height:48px;font-size:16px;justify-content:flex-start}
  .menu .who{font-size:14px}
  .menu .who a{min-height:44px}
  .health{display:block;font-size:14px;line-height:1.4;margin:0 0 10px}
  .status{font-size:14px;margin:0 0 12px}
  .pills button{min-height:44px;padding:8px 6px;font-size:14px}
  .banner{font-size:14.5px;padding:12px 14px;border-radius:13px;margin-bottom:12px}
  .banner h2{font-size:15.5px}
  .banner ul{gap:12px;margin-top:10px}
  .banner li{flex-direction:column;gap:2px}
  .banner a{padding:6px 0}
  .banner small,.hero-note{font-size:13px}

  .periodbar{gap:8px 10px;margin-bottom:12px}
  /* the period pills scroll sideways, edge to edge */
  .pseg{flex:0 0 calc(100% + 24px);margin:0 -12px;padding:0 12px;border:0;background:transparent;border-radius:0;gap:6px;overflow-x:auto;scrollbar-width:none}
  .pseg::-webkit-scrollbar{display:none}
  .pseg button{flex:none;padding:8px 16px;border-color:var(--color-line);background:var(--color-canvas)}
  .pseg button.on{background:var(--color-brand);border-color:var(--color-brand);color:var(--color-brand-ink)}
  .cmpbtn{font-size:14px;padding:8px 6px}
  .cmpbtn .box{width:18px;height:18px}
  .cmpbtn.on .box:after{left:5px;top:2px;width:5px;height:9px}
  .filterbar{gap:8px;flex:1 1 100%}
  .chip{font-size:14px;max-width:100%}
  .chip button{font-size:20px;min-width:44px;min-height:44px}

  /* one column, in the order: accounts, categories, transactions, then the rest */
  .page{flex-direction:column;flex-wrap:nowrap;align-items:stretch;gap:12px;margin-top:12px}
  .main,.side,.two{display:contents}
  #accounts{order:1}#catCard{order:2}.txcard{order:3}#recurCard{order:4}#merchCard{order:5}#holdCard{order:6}
  .two>.card{flex:none}
  .card{padding:14px}
  .ahead{min-height:44px;font-size:14px}
  .sortctl{font-size:14px}
  .sortctl .pills{flex:1;display:grid;grid-template-columns:1fr 1fr}
  .acct{min-height:56px;grid-template-columns:36px minmax(0,1fr) auto;padding:8px 6px}
  .acct .bank{width:36px;height:36px}
  .acct-sub,.acct-note{font-size:13px}
  .subs{margin-left:46px}.sub{min-height:44px;align-items:center;font-size:14px}
  .card .cap{font-size:13px;margin-bottom:10px}
  .btn-clear{font-size:13px;padding:6px 12px;min-height:36px;border-radius:8px}

  .strip{padding:0}
  .strip-grid{grid-template-columns:1fr 1fr}
  .tile{grid-column:1/-1;padding:14px}
  .hero-figure{font-size:32px}
  .kpi,.kpi.inv{display:block;padding:12px 14px;border-top:1px solid var(--color-line);border-left:0}
  .kpi .v{font-size:22px}
  .kpi.spend,.kpi.inv{border-left:1px solid var(--color-line)}
  .kpi.cash{order:1}.kpi.spend{order:2}.kpi.credit{order:3}.kpi.inv{order:4}
  .strip-foot{padding:10px 14px;font-size:13px}

  .row{padding:10px 8px;font-size:15px;min-height:44px}
  .catbox{flex-direction:column;align-items:stretch}
  .donut{width:132px;height:132px;align-self:center}
  .meta{font-size:12px;margin-top:5px}
  .badge,.tag{font-size:12px;padding:1px 5px}
  .pill{font-size:12px;padding:2px 8px}
  .pill i{width:6px;height:6px}
  button.pill{min-height:44px;font-size:13px;padding:4px 12px}
  #catmenu{inset:auto 0 0 0!important;width:auto;max-height:80vh;border-radius:16px 16px 0 0;padding-bottom:env(safe-area-inset-bottom)}
  .cm-head{padding:16px 16px 10px;font-size:13.5px}
  .cm-head b{font-size:16px}
  .cm-list button{font-size:15.5px;min-height:46px;padding:10px 12px}
  .morerow{font-size:14.5px;min-height:44px;margin:0 -8px;padding:8px;width:calc(100% + 16px)}
  .jump{display:flex;align-items:center;justify-content:space-between;width:100%;margin-top:12px;font-weight:600}
  .txcard{scroll-margin-top:72px}
  /* recurring, merchants and holdings are one row each, and open as a sheet */
  .psheet{padding:0}
  .psheet>.card-head,.psheet>.pbody{display:none}
  .prow{display:flex;align-items:center;gap:10px;width:100%;min-height:52px;padding:8px 14px;border:0;border-radius:10px;text-align:left}
  .prow b{font-size:16px;font-weight:600}
  .prow span{margin-left:auto;font-size:14px;color:var(--color-muted);text-align:right}
  .prow:after{content:"▸";color:var(--color-muted)}
  .txhead #txsearch{width:100%}
  #catsearch,#txsearch{font-size:16px;padding:11px 12px;min-height:46px;border-radius:9px}
  .hold-t{font-size:12px}

  .tx,.tx tbody{display:block}
  .tx thead,.tx .tx-row .tx-date{display:none}
  .tx .tx-day{display:block}
  .tx .tx-day th{display:block;width:auto;padding:14px 0 4px;border:0;font-size:13px;font-weight:600;color:var(--color-muted)}
  .tx-row{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:2px 12px;align-items:center;padding:10px 0;border-bottom:1px solid var(--color-line)}
  .tx .tx-row td{display:block;padding:0;border:0;min-width:0;background:none}
  .tx .tx-row .tx-main{grid-row:1/3}
  .tx .tx-row .tx-amt{grid-column:2;grid-row:1;font-size:15px}
  .tx .tx-row .tx-cat{grid-column:2;grid-row:2;text-align:right;max-width:42vw}
  .tx-name{font-size:15px;line-height:21px}
  .tx-sub{font-size:13px;margin-top:2px}
  .tx-more button{flex:1}
  .empty{font-size:14px}

  /* dialogs become bottom sheets */
  .modal{align-items:flex-end;padding:0}
  .modal-card{max-width:none;max-height:92vh;border-radius:16px 16px 0 0;border-bottom:0}
  .modal-head{padding:18px 16px 0}
  .modal-head h2{font-size:17px}
  .modal .note{font-size:13.5px}
  .modal-body{padding:10px 16px}
  .modal-foot{padding:12px 16px max(16px,env(safe-area-inset-bottom));flex-wrap:wrap}
  .ask{padding:12px 16px max(16px,env(safe-area-inset-bottom));flex-wrap:wrap}
  .ask b{flex:1 0 100%;font-size:15px}
  .modal-foot button,.ask button{flex:1 1 0}
  #limstatus,#catstatus,#nickstatus{flex:1 1 100%;font-size:13px}
  .limrow{flex-wrap:wrap;gap:8px;padding:12px 0}
  .limrow .who{flex:1 1 100%}
  .limrow .bank+.who{flex:1 1 calc(100% - 40px)}
  .limrow .nm{font-size:15px;white-space:normal}
  .limrow .sb{font-size:12.5px}
  .limrow input,.limrow select{font-size:16px;padding:11px 12px;min-height:46px;border-radius:9px}
  .limrow input,.limrow input.nick{width:auto;flex:1 1 140px}
  .limrow select{width:100%;flex:1 1 100%}
}
</style></head>
<body>
<header id="appbar">
  <div class="bar">
    <h1>Finance Overview</h1>
    <div class="actions">
      <button id="sync">Sync now</button>
      <button id="menu-btn" aria-label="Menu" aria-expanded="false" aria-controls="menu"><span class="lg">Menu</span><svg class="lg" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><path d="M3 4.5l3 3 3-3"/></svg><svg class="sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg></button>
      <div class="menu" id="menu">
        <a class="btn" href="/link"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 10l9-6 9 6M5 10v8M9.5 10v8M14.5 10v8M19 10v8M3 20h18"/></svg><span>Link a bank</span></a>
        <button id="limits"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2.5" y="5" width="19" height="14" rx="2.5"/><path d="M2.5 10h19M6 15h4"/></svg><span>Credit limits</span></button>
        <button id="nicks-btn"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 20h4L19 9a2.8 2.8 0 0 0-4-4L4 16v4z"/><path d="M13.5 6.5l4 4"/></svg><span>Account nicknames</span></button>
        <button id="cats-btn"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20.6 13.4l-7.2 7.2a2 2 0 0 1-2.8 0L3 13V3h10l7.6 7.6a2 2 0 0 1 0 2.8z"/><circle cx="7.5" cy="7.5" r="1.5"/></svg><span>Categories</span></button>
        <button id="rules-btn"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.9 1.9 0 0 0 3.4 0"/></svg><span>Alerts</span></button>
        <button id="theme"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 3v18a9 9 0 0 0 0-18z" fill="currentColor"/></svg><span id="theme-l">Light theme</span></button>
        <div class="who"><span class="em">${esc(email)}</span><a href="/logout">Sign out</a></div>
      </div>
    </div>
  </div>
  <span class="health" id="health"></span>
</header>
<div class="status" id="status" role="status"></div>

<div class="periodbar" id="periodbar">
  <div class="pills pseg" id="pseg" role="group" aria-label="Period">
    <button data-period="7d">7 days</button>
    <button data-period="month">This month</button>
    <button data-period="30d">30 days</button>
    <button data-period="6m">6 months</button>
    <button data-period="year">This year</button>
  </div>
  <button class="cmpbtn" id="cmpbtn" aria-pressed="false"><span class="box"></span>Compare</button>
  <span class="pnote" id="pnote"></span>
  <div class="filterbar" id="filterbar"></div>
</div>

<section class="banner" id="connbanner" aria-label="Bank connections" hidden></section>

<section class="card strip" aria-label="Totals">
  <div class="strip-grid">
    <div class="tile">
      <div class="hero-label" id="herolabel">Net worth</div>
      <div class="hero-figure" id="hero">—</div>
      <div class="hero-note" id="heronote"></div>
      <div class="split-bar" id="splitbar" aria-hidden="true"></div>
      <div class="split-legend" id="splitlegend"></div>
    </div>
    <div id="kpis"></div>
  </div>
  <p class="strip-foot" id="stripfoot"></p>
</section>

<button class="jump" id="jump"><span>Jump to transactions</span><span id="jumpn"></span></button>

<div class="page">
  <div class="main">
    <div class="card" id="catCard">
      <div class="card-head"><h2>Spending by category</h2><button class="btn-clear" id="clearCat" data-clear="category">Clear</button></div>
      <div class="cap" id="capCat"></div><div id="cats"></div>
    </div>
    <div class="two">
      <div class="card psheet" id="recurCard">
        <button class="prow" data-sheet="recurCard" aria-haspopup="dialog"><b>Recurring</b><span id="recurSum"></span></button>
        <div class="card-head"><h2>Recurring</h2></div>
        <div class="pbody"><div class="cap" id="capRecur"></div><div id="recur"></div></div>
      </div>
      <div class="card psheet" id="merchCard">
        <button class="prow" data-sheet="merchCard" aria-haspopup="dialog"><b>Top merchants</b><span id="merchSum"></span></button>
        <div class="card-head"><h2>Top merchants</h2><button class="btn-clear" id="clearMerch" data-clear="merchant">Clear</button></div>
        <div class="pbody"><div class="cap" id="capMerch"></div><div id="merch"></div></div>
      </div>
    </div>
    <div class="card txcard" id="txcard">
      <div class="card-head txhead"><h2 id="hTx" tabindex="-1">Transactions</h2><button class="btn-clear" id="clearTx" data-clear="all">Clear all</button>
        <input id="txsearch" type="search" placeholder="Search transactions" aria-label="Search transactions by name, account, category or amount"></div>
      <div class="cap" id="capTx" role="status"></div>
      <div id="txwrap"></div>
    </div>
  </div>

  <div class="side">
    <section class="card" id="accounts" aria-labelledby="hAcct">
      <div class="card-head"><h2 id="hAcct">Accounts</h2><button class="btn-clear" id="clearAcct" data-clear="account">Clear</button></div>
      <div class="cap"><span id="subtitle"></span>. <span>Click one to filter the page.</span></div>
      <div class="sortctl" id="sortctl"><span id="sortlabel">Sort by</span><div class="pills" role="group" aria-labelledby="sortlabel"><button data-sort="amount">Amount</button><button data-sort="bank">Bank</button></div></div>
      <div id="assets"></div><div id="cards"></div><div id="invest"></div><div id="loans"></div>
    </section>
    <div class="card psheet" id="holdCard">
      <button class="prow" data-sheet="holdCard" aria-haspopup="dialog"><b>Holdings</b><span id="holdSum"></span></button>
      <div class="card-head"><h2>Holdings</h2><b class="holdtotal" id="holdTotal"></b></div>
      <div class="pbody"><div class="cap" id="capHold"></div><div id="holds"></div></div>
    </div>
  </div>
</div>

<dialog class="modal" id="sheet" aria-labelledby="sheettitle">
  <div class="modal-card">
    <div class="modal-head"><h2 id="sheettitle" tabindex="-1" autofocus></h2></div>
    <div class="modal-body" id="sheetbody"></div>
    <div class="modal-foot"><button id="sheetclose">Close</button></div>
  </div>
</dialog>

<dialog class="modal" id="limmodal" aria-labelledby="limtitle">
  <div class="modal-card">
    <div class="modal-head"><h2 id="limtitle">Credit limits</h2>
      <p class="note">Some issuers do not report a credit line through Plaid. Enter it here and
      utilisation is calculated against your figure. Leave blank to use whatever the bank reports.</p></div>
    <div class="modal-body" id="limrows"></div>
    <div class="modal-foot"><span id="limstatus" role="status"></span>
      <button id="limcancel">Cancel</button><button id="limsave" class="primary">Save</button></div>
  </div>
</dialog>

<dialog class="modal" id="nickmodal" aria-labelledby="nicktitle">
  <div class="modal-card">
    <div class="modal-head"><h2 id="nicktitle" tabindex="-1" autofocus>Account nicknames</h2>
      <p class="note">A nickname shows instead of the bank's name, next to the last 4 digits, here and in
      Slack alerts. Leave blank to use the bank's name.</p></div>
    <div class="modal-body" id="nickrows"></div>
    <div class="modal-foot"><span id="nickstatus" role="status"></span>
      <button id="nickcancel">Cancel</button><button id="nicksave" class="primary">Save</button></div>
  </div>
</dialog>

<dialog class="modal" id="catmodal" aria-labelledby="cattitle">
  <div class="modal-card">
    <div class="modal-head"><h2 id="cattitle" tabindex="-1" autofocus>Categories</h2>
      <p class="note">The banks guess a category and sometimes get it wrong. Set one here and every
      transaction from that merchant uses it, past and future. Automatic keeps the bank's guess.
      Add your own categories when none of the built-in ones fit.</p></div>
    <div class="modal-body">
      <div class="catnew">
        <div class="catnew-h">Your categories</div>
        <div id="catcustom"></div>
        <div class="catnew-row">
          <input id="catnew-name" maxlength="40" placeholder="New category, e.g. Loans" aria-label="New category name">
          <label class="catnew-chk"><input type="checkbox" id="catnew-spend" checked> Counts as spending</label>
          <button id="catnew-add">Add</button>
        </div>
      </div>
      <input id="catsearch" type="search" placeholder="Search merchants" aria-label="Search merchants">
      <div id="catrows"></div>
    </div>
    <div class="modal-foot"><span id="catstatus" role="status"></span>
      <button id="catcancel">Cancel</button><button id="catsave" class="primary">Save</button></div>
  </div>
</dialog>

<dialog class="modal" id="rulemodal" aria-labelledby="ruletitle">
  <div class="modal-card">
    <div class="modal-head"><h2 id="ruletitle">Alerts</h2>
      <p class="note" id="rulenote">Each rule posts to Slack when a new transaction matches it.
      Empty fields match anything. Rules check transactions from three days before you create them onward.</p></div>
    <div class="modal-body" id="rulebody"></div>
    <div class="modal-foot"><span id="rulestatus" role="status"></span>
      <button id="rulecancel">Close</button><button id="ruleadd" class="primary">Add rule</button></div>
  </div>
</dialog>

<div id="catmenu" popover role="dialog" aria-label="Change category"></div>

<script id="data" type="application/json">${payload}</script>
<script>
const DATA = JSON.parse(document.getElementById('data').textContent);
// The raw rows, in whatever currency the bank reported. Nothing renders from
// these directly. applyView() derives the converted views below, so the entire
// dashboard downstream works in dollars and never has to add a euro to a dollar
// by accident.
const ALL_ACCOUNTS = DATA.accounts, ALL_TX = DATA.tx, ALL_HOLDINGS = DATA.holdings || [];
const OVERRIDES = Object.assign(Object.create(null), DATA.overrides);
// Same function the Worker runs, injected from its source.
${merchantKey.toString()}
for(const t of ALL_TX) t.merch = merchantKey(t.name);

// The totals are in dollars. FX_RATES holds units per dollar for every stored
// currency, so a euro balance joins them at its real value.
const HOME = "USD";
const FX_RATES = Object.assign({}, DATA.rates, {USD: 1});
const SYM = {USD:"$", EUR:"\u20AC", GBP:"\u00A3", CAD:"CA$"};
const sym = c => SYM[c] || (c + " ");
let ACCOUNTS = [], TX = [], HOLDINGS = [], byId = {};

function conv(amount, from, to){
  if(from === to || amount == null) return amount;
  if(FX_RATES[from] && FX_RATES[to]) return amount / FX_RATES[from] * FX_RATES[to];
  // No rate. Callers check usable() first, so a 1:1 figure never joins a total.
  return 0;
}
// Can this row join a dollar total?
const usable = x => x.cur === HOME || x.rated;
const NO_RATE = "no rate, not in total";
// The bank's own figure, for rows that stay out of the totals.
const nativeMoney = (n, cur) => (n < 0 ? "\u2212" : "") + sym(cur) + money(Math.abs(n));

function applyView(){
  // An unrated row keeps its native figure and counts as zero everywhere else.
  ACCOUNTS = ALL_ACCOUNTS.map(a => ({...a,
    out: !usable(a), native: a.bal,
    bal: conv(a.bal, a.cur, HOME),
    limit: a.limit == null ? null : conv(a.limit, a.cur, HOME),
    reported: a.reported == null ? null : conv(a.reported, a.cur, HOME)
  }));

  const ids = new Set(ACCOUNTS.map(a => a.id));
  TX = ALL_TX.filter(t => ids.has(t.account))
             .map(t => ({...t, out: !usable(t), native: t.amount, amount: conv(t.amount, t.cur, HOME)}));
  HOLDINGS = ALL_HOLDINGS.filter(h => ids.has(h.account))
             .map(h => ({...h, out: !usable(h), native: h.value, value: conv(h.value, h.cur, HOME),
                               cost: h.cost == null ? null : conv(h.cost, h.cur, HOME)}));
  byId = Object.fromEntries(ACCOUNTS.map(a => [a.id, a]));

  // A filter left pointing at something that is gone would empty every panel
  // and look like a broken page, so drop it on the way in.
  if(state.account && !ids.has(state.account)) state.account = null;
  if(state.merchant && !TX.some(t => t.merch === state.merchant)) state.merchant = null;
  if(state.category && !TX.some(t => t.category === state.category)) state.category = null;
}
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
// Your own categories join the built-in ones everywhere: pills, filters,
// the Categories dialog and alert rules. Not-spending ones are left out of
// spend totals the same way transfers are.
function addCustomCat(c){
  LABEL[c.key]=c.label; CAT_COLOR[c.key]=c.color;
  if(!CATS.includes(c.key)) CATS.push(c.key);
  if(c.spending) XFER.delete(c.key); else XFER.add(c.key);
}
let CUSTOM_CATS=(DATA.customCats||[]).slice();
CUSTOM_CATS.forEach(addCustomCat);
// The kit's chart colours, navy first. Past the sixth, and for Other, muted.
const SERIES=["series-1","series-3","series-5","series-4","series-1-soft","series-2"].map(n=>"var(--color-"+n+")");
const MUTED="var(--color-muted)";
const money=n=>n.toLocaleString("en-US",{minimumFractionDigits:2,maximumFractionDigits:2});

// Every figure on the page is already in dollars. The minus sign goes in front
// of the symbol.
const whole=n=>Math.round(n).toLocaleString("en-US");
const signed=(n,cur,fmt)=>(n<0&&/[1-9]/.test(fmt(n))?"\u2212":"")+sym(cur)+fmt(Math.abs(n));
const money0=n=>signed(n,HOME,whole);
const money2=n=>signed(n,HOME,money);
const moneyText=money0;
const plural=(n,w)=>n+" "+w+(n===1?"":"s");
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
// A name in its own direction: markup, or invisible marks where only text fits.
const bdi=s=>'<bdi>'+esc(s)+'</bdi>';
const iso=s=>"\u2068"+s+"\u2069";
const pill=c=>'<span class="pill" style="--c:'+catColor(c)+'"><i></i>'+esc(LABEL[c]||c)+'</span>';
// On a transaction the pill is a button that opens the category menu.
const pillBtn=t=>'<button class="pill" data-recat="'+esc(t.merch)+'" style="--c:'+catColor(t.category)+'" aria-haspopup="dialog" aria-label="Category '+
  esc(LABEL[t.category]||t.category)+', change for '+esc(t.merch)+'"><span>'+esc(LABEL[t.category]||t.category)+'</span></button>';
let state={account:null,category:null,merchant:null};
let catsOpen=false, txQuery="";

/* ---- time frame ----
   Balances are always today's. Only the flow panels (spend, categories,
   merchants, transactions) follow the period. Recurring keeps the full
   history, because it needs months of data to see a pattern at all. */
const PERIODS={"7d":"Last 7 days","month":"This month","30d":"Last 30 days","6m":"Last 6 months","year":"This year"};
let PERIOD={key:"month",compare:false};
try{ const sp=JSON.parse(localStorage.getItem("fin-period")||"null");
  if(sp&&PERIODS[sp.key]) PERIOD={key:sp.key,compare:!!sp.compare}; }catch(e){}
function savePeriod(){ try{ localStorage.setItem("fin-period",JSON.stringify(PERIOD)); }catch(e){} }

const pad2=n=>String(n).padStart(2,"0");
const isoD=d=>d.getFullYear()+"-"+pad2(d.getMonth()+1)+"-"+pad2(d.getDate());
const addDays=(d,n)=>{ const x=new Date(d); x.setDate(x.getDate()+n); return x; };
const lastDayOf=(y,m)=>new Date(y,m+1,0).getDate();
// Same day-of-month n months away, clamped (31 Mar minus one month is 28/29 Feb).
const addMonths=(d,n)=>{ const y=d.getFullYear(), m=d.getMonth()+n;
  const t=new Date(y,m,1); t.setDate(Math.min(d.getDate(),lastDayOf(t.getFullYear(),t.getMonth()))); return t; };

function periodRange(key){
  const today=new Date(); today.setHours(0,0,0,0);
  const t=isoD(today);
  let from,to=t,end=t,pFrom,pTo;
  if(key==="7d"||key==="30d"){
    const n=key==="7d"?7:30;
    const f=addDays(today,-(n-1)); from=isoD(f);
    pFrom=isoD(addDays(f,-n)); pTo=isoD(addDays(f,-1));
  } else if(key==="month"){
    const y=today.getFullYear(), m=today.getMonth();
    from=isoD(new Date(y,m,1)); end=isoD(new Date(y,m+1,0));
    const pm=new Date(y,m-1,1);
    pFrom=isoD(pm); pTo=isoD(new Date(pm.getFullYear(),pm.getMonth(),Math.min(today.getDate(),lastDayOf(pm.getFullYear(),pm.getMonth()))));
  } else if(key==="6m"){
    const f=addDays(addMonths(today,-6),1); from=isoD(f);
    pFrom=isoD(addMonths(f,-6)); pTo=isoD(addDays(f,-1));
  } else {
    const y=today.getFullYear();
    from=y+"-01-01"; end=y+"-12-31";
    pFrom=(y-1)+"-01-01";
    pTo=isoD(new Date(y-1,today.getMonth(),Math.min(today.getDate(),lastDayOf(y-1,today.getMonth()))));
  }
  // "to" is today. "end" also lets in future-dated installments that fall inside
  // a calendar month or year, so this month's pending plan payments still show.
  return {from,to,end,pFrom,pTo};
}

// When the history really starts. A card opened last month has its first
// transaction last month, so the earliest date of any one account says nothing.
// The second-earliest start among accounts with real activity is when at least
// two sources were feeding in, which skips a lone early straggler.
const HISTORY_START=(()=>{
  const first={}, n={};
  for(const t of ALL_TX){ n[t.account]=(n[t.account]||0)+1;
    if(!first[t.account]||t.date<first[t.account]) first[t.account]=t.date; }
  const ds=Object.keys(first).filter(id=>n[id]>=10).map(id=>first[id]).sort();
  return ds.length>1?ds[1]:(ds[0]||null);
})();

let PTX=[], PREV=null, PRIOR=null, RANGE=null, CMP_BLOCK=null;
function applyPeriod(){
  RANGE=periodRange(PERIOD.key);
  PTX=TX.filter(t=>t.date>=RANGE.from&&t.date<=RANGE.end&&(t.date<=RANGE.to||t.pending));
  // PRIOR feeds the "vs last month" line on every view, PREV the Compare switch.
  PREV=null; CMP_BLOCK=null;
  const cs=HISTORY_START, known=!!cs&&RANGE.pFrom>=cs;
  PRIOR=known?TX.filter(t=>t.date>=RANGE.pFrom&&t.date<=RANGE.pTo):null;
  if(PERIOD.compare){ PREV=PRIOR; if(!known) CMP_BLOCK=cs; }
}
// The comparison counts only what has happened, never future-dated installments,
// so both sides cover the same number of elapsed days.
const curForCmp=list=>list.filter(t=>t.date<=RANGE.to);

// One date format: day first, like the list.
const fmtDay=(s,withYear)=>new Date(s+"T00:00:00").toLocaleDateString("en-GB",
  withYear?{month:"short",day:"numeric",year:"numeric"}:{month:"short",day:"numeric"});
function rangeLabel(a,b){ const y=a.slice(0,4)!==b.slice(0,4)||a.slice(0,4)!==String(new Date().getFullYear());
  return a===b?fmtDay(a,y):fmtDay(a,y)+" – "+fmtDay(b,y); }

// Spending up is shown in the debt colour, down in green.
function delta(cur,prev,big,shown){
  if(prev==null) return "";
  // A net refund on either side has no meaningful percentage.
  if(cur<0||prev<0) return "";
  // Only upcoming installments so far: nothing has happened yet to compare.
  if(cur===0&&shown>0) return '<span class="dlt flat">upcoming</span>';
  if(prev===0&&cur===0) return "";
  if(prev===0) return '<span class="dlt new">new</span>';
  const p=(cur-prev)/prev*100;
  if(Math.abs(p)<0.5) return '<span class="dlt flat">'+(big?"flat":"=")+'</span>';
  return '<span class="dlt '+(p>0?"up":"down")+'">'+(p>0?"▲":"▼")+Math.abs(p).toFixed(0)+"%</span>";
}
// The one rule for spend, used by the tile, both panels and Compare. Money out
// counts. Money back in a real spending category is a refund and lowers spend in
// the month it arrives. Income, OTHER and rows with no category never do, or an
// unlabelled deposit would hide real spending.
const isRefund=t=>t.amount>0&&!XFER.has(t.category)&&!!t.category&&t.category!=="OTHER"&&t.category!=="INCOME";
const isBuy=t=>t.amount<0&&!XFER.has(t.category);
const inSpend=t=>isBuy(t)||isRefund(t);
// Drops float noise, so that a purchase and its refund cancel to exactly zero.
const tidy=n=>Math.round(n*1e4)/1e4||0;
// Zero or less is a net refund, never a negative figure.
const spendText=(n,refunds)=>n>0||!refunds?money0(n):"net refund"+(n<0?" "+money0(-n):"");
function spendOf(list,f){ let s=0;
  for(const t of list){ if(!inSpend(t)) continue;
    if(f.account&&t.account!==f.account) continue;
    if(f.category&&t.category!==f.category) continue;
    if(f.merchant&&t.merch!==f.merchant) continue;
    s+=-t.amount; }
  return tidy(s); }

const press=(b,on)=>{ b.classList.toggle("on",on); b.setAttribute("aria-pressed",String(on)); };
function paintPeriod(){
  for(const b of document.querySelectorAll("#pseg [data-period]")) press(b,b.dataset.period===PERIOD.key);
  const cb=document.getElementById("cmpbtn");
  cb.classList.toggle("on",PERIOD.compare); cb.setAttribute("aria-pressed",PERIOD.compare?"true":"false");
  const note=document.getElementById("pnote");
  note.classList.toggle("warn",!!(PERIOD.compare&&!PREV));
  if(PERIOD.compare&&!PREV){
    note.textContent=CMP_BLOCK
      ? "No data before "+fmtDay(CMP_BLOCK,true)+", so "+rangeLabel(RANGE.pFrom,RANGE.pTo)+" can't be compared"
      : "No history to compare against";
  } else if(PERIOD.compare){
    note.textContent=rangeLabel(RANGE.from,RANGE.to)+" vs "+rangeLabel(RANGE.pFrom,RANGE.pTo);
  } else note.textContent=rangeLabel(RANGE.from,RANGE.to);
}

// What each period is measured against: spend against the dates Compare uses,
// cash against the balance when the period began.
const VS_SPEND={"7d":"the 7 days before","month":"last month","30d":"the 30 days before","6m":"the 6 months before","year":"last year"};
const VS_CASH={"7d":"7 days ago","month":"last month","30d":"30 days ago","6m":"6 months ago","year":"last year"};
// The arrow never stands alone: the direction is in the text too.
function versus(cur,prev,name,upGood){
  if(prev==null||prev<=0||cur<0) return '<div class="vs">No comparison yet</div>';
  const p=(cur-prev)/prev*100, up=p>0;
  if(Math.abs(p)<0.5) return '<div class="vs">No change vs '+name+'</div>';
  return '<div class="vs"><span class="'+(up===upGood?"good":"bad")+'">'+(up?"↑ Up":"↓ Down")+' <b>'+Math.abs(p).toFixed(0)+'%</b></span> vs '+name+'</div>';
}
// Cash when the period began: today's balance less what has moved on those
// accounts since. A pending row is not in the bank's balance yet, so it stays out.
function cashAtStart(list,cash){
  const cs=HISTORY_START, ids=new Set(list.map(a=>a.id));
  if(!list.length||(cs&&RANGE.from<cs)) return null;
  return tidy(cash-TX.filter(t=>ids.has(t.account)&&!t.pending&&t.date>=RANGE.from&&t.date<=RANGE.to).reduce((s,t)=>s+t.amount,0));
}

const matches=(t,f)=>(!f.account||t.account===f.account)&&(!f.category||t.category===f.category)&&
  (!f.merchant||t.merch===f.merchant);
const acctHasCat=(id,cat)=>!cat||PTX.some(t=>t.account===id&&t.category===cat);

function spendByCategory(acct,list){
  const m={};
  for(const t of (list||PTX)){
    if(!inSpend(t)) continue;
    if(acct&&t.account!==acct) continue;
    const x=m[t.category]=m[t.category]||{spent:0,n:0,refunds:0};
    x.spent-=t.amount; if(t.amount<0) x.n++; else x.refunds++;
  }
  return Object.entries(m).map(([cat,v])=>({cat,...v,spent:tidy(v.spent)})).sort((a,b)=>b.spent-a.spent);
}
function recurring(){
  // By full name on purpose: an installment plan ends, so it is not a subscription.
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
    const last=dates[dates.length-1], newest=close.reduce((a,b)=>b.date>a.date?b:a);
    out.push({name,n:close.length,amount:med,avgGap,cat:close[0].category,
      last:isoD(last),monthly:avgGap>=24&&avgGap<=35,state:recurState(newest.account,last,avgGap)});
  }
  return out.sort((a,b)=>b.amount*b.n-a.amount*a.n);
}
// Has a repeating charge ended? Measured from the last good sync of the account
// it came from, since a bank that stopped syncing hides every later charge.
// One and a half intervals of silence, and at least a week over, is the limit.
function recurState(account,last,gap){
  const a=byId[account]||{}, c=(CONNECTIONS||[]).find(x=>x.id===a.conn);
  const lastOk=(c&&c.lastOk)||a.upd||null;
  const syncing=!!CONNECTIONS&&!(c&&c.status!=="ok")&&!isOld(lastOk);
  const limit=Math.max(gap*1.5,gap+7);
  const quiet=(Number(syncing?new Date(lastOk):new Date())-Number(last))/86400000;
  return quiet<=limit?"active":syncing?"stopped":"unknown";
}
function topMerchants(f,list,all){
  const m={};
  for(const t of (list||PTX)){
    if(!inSpend(t)) continue;
    if(f.account&&t.account!==f.account) continue;
    if(f.category&&t.category!==f.category) continue;
    const x=m[t.merch]=m[t.merch]||{spent:0,n:0,refunds:0,cat:t.category};
    x.spent-=t.amount; if(t.amount<0) x.n++; else x.refunds++;
  }
  const r=Object.entries(m).map(([name,v])=>({name,...v,spent:tidy(v.spent)})).sort((a,b)=>b.spent-a.spent);
  return all?r:r.slice(0,6);
}
function dayLabel(d){
  const today=new Date(); today.setHours(0,0,0,0);
  const dt=new Date(d+"T00:00:00");
  const diff=Math.round((today-dt)/86400000);
  if(diff===0) return "Today";
  if(diff===1) return "Yesterday";
  return dt.toLocaleDateString("en-GB",{weekday:"short",day:"numeric",month:"long"});
}

/* ---- sync health ----
   A balance is old after 36 hours. Old balances stay in every total and carry
   their age. Nothing here ever says all is well when the status is unknown. */
const ISSUES=${issuesForPage()};
const issueOf=c=>Object.prototype.hasOwnProperty.call(ISSUES,c)?ISSUES[c]:ISSUES.OTHER;
const CONNECTIONS=DATA.connections;
const isOld=upd=>!upd||Date.now()-Date.parse(upd)>36*3600000;
const shortDay=d=>d.toLocaleDateString("en-GB",d.getFullYear()===new Date().getFullYear()
  ?{day:"numeric",month:"short"}:{day:"numeric",month:"short",year:"numeric"});
function ageText(upd){
  if(!upd) return "no sync on record";
  const n=Math.floor((Date.now()-Date.parse(upd))/86400000);
  return n===1?"1 day old":n+" days old";
}
// Local time: "today 06:31", "yesterday 06:31", then a date.
function whenText(iso){
  const d=new Date(iso), now=new Date();
  const hm=pad2(d.getHours())+":"+pad2(d.getMinutes());
  if(isoD(d)===isoD(now)) return "today "+hm;
  if(isoD(d)===isoD(addDays(now,-1))) return "yesterday "+hm;
  return shortDay(d);
}
function paintHealth(){
  const old=ACCOUNTS.filter(a=>isOld(a.upd));
  const broken=(CONNECTIONS||[]).filter(c=>c.status!=="ok");
  const newest=ACCOUNTS.map(a=>a.upd||"").sort().pop();

  const bits=[newest?"Last good sync "+whenText(newest):"No sync on record"];
  if(old.length) bits.push(old.length+" of "+plural(ACCOUNTS.length,"account")+" out of date");
  else if(broken.length) bits.push(broken.length+" not syncing");
  if(!CONNECTIONS) bits.push("connection status unknown");
  const h=document.getElementById("health");
  h.textContent=bits.join(" · ");
  h.classList.toggle("warn",!newest||!!old.length||!!broken.length||!CONNECTIONS);

  const oldest=old.map(a=>a.upd||"").filter(Boolean).sort()[0];
  const out=ACCOUNTS.filter(a=>a.out).length;
  document.getElementById("heronote").textContent=[
    oldest?"as of "+shortDay(new Date(oldest))+", the oldest balance":"",
    out?out+(out===1?" account":" accounts")+" not in total, no rate":""].filter(Boolean).join(" · ");

  const box=document.getElementById("connbanner");
  if(!CONNECTIONS){
    box.hidden=false;
    box.innerHTML='<h2>Connection status unknown</h2><ul><li>The status check failed. Some banks may have stopped syncing. <a href="/link">Open Link a bank</a></li></ul>';
    return;
  }
  box.hidden=!broken.length;
  if(!broken.length){ box.innerHTML=""; return; }
  box.innerHTML='<h2>'+plural(broken.length,"bank")+' stopped syncing</h2><ul>'+broken.map(c=>{
    const x=issueOf(c.code);
    return '<li><b>'+bdi(c.institution)+'</b><span>'+esc(x.text)+(x.showCode?' <small>'+esc(c.code)+'</small>':'')+'</span>'+
      '<span>'+(c.lastOk?'Last good sync '+esc(whenText(c.lastOk)):'No sync on record')+'</span>'+
      '<a href="/link">'+esc(x.step)+'</a></li>';
  }).join("")+'</ul>';
}
/* ---- bank badges ----
   The logo Plaid sends, otherwise letters on the bank's colour. */
// White letters need 4.5 to 1, so a light colour is darkened until they pass.
function badgeColor(hex){
  let c=[1,3,5].map(i=>parseInt(hex.slice(i,i+2),16));
  const lum=()=>{ const [r,g,b]=c.map(v=>(v/=255)<=.04045?v/12.92:((v+.055)/1.055)**2.4); return .2126*r+.7152*g+.0722*b; };
  while(1.05/(lum()+.05)<4.5) c=c.map(v=>Math.floor(v*.94));
  return "#"+c.map(v=>v.toString(16).padStart(2,"0")).join("");
}
const words=s=>String(s||"").trim().split(/[\\s_-]+/).filter(Boolean);
const connOfAcct=a=>(CONNECTIONS||[]).find(c=>c.id===a.conn);
const bankName=a=>String(a.src||"Bank");
function badge(a){
  const c=connOfAcct(a), color=c&&c.brandColor;
  const letters=words(a.src).slice(0,2).map(w=>[...w][0]).join("").toUpperCase()||"··";
  return '<span class="bank'+(color?"":" plain")+'" aria-hidden="true"'+(color?' style="background:'+badgeColor(color)+'"':"")+'>'+esc(letters)+
    (c&&c.logo?'<img src="/api/logo/'+encodeURIComponent(c.id)+'" alt="" loading="lazy">':"")+'</span>';
}
// A logo that does not load leaves the letters under it.
document.addEventListener("error",e=>{ if(e.target.matches&&e.target.matches(".bank img")) e.target.remove(); },true);
const LAST4=/(?:••|··|\\*{2,4}|\\.{3}|x{2,4})\\s?(\\d{4})(?!\\d)/i;
const last4=a=>(LAST4.exec(a.bankName)||[])[1]||"";

const isDebt=a=>a.type==="credit card"||a.type==="loan";
const ageTag=list=>{ const o=list.filter(a=>isOld(a.upd)).map(a=>a.upd||"").sort();
  return o.length?'<span class="age">'+ageText(o[0])+'</span>':""; };

// The list draws 300 rows at a time. Any change of filter or period starts over.
const TX_STEP=300;
const PERIOD_IN={"7d":"in the last 7 days","month":"this month","30d":"in the last 30 days","6m":"in the last 6 months","year":"this year"};
let txShown=TX_STEP, txKey="";
// The search narrows this list only. The totals follow the filters.
function paintTx(){
  const key=JSON.stringify([PERIOD.key,state,txQuery]);
  if(key!==txKey){ txKey=key; txShown=TX_STEP; }
  const on=state.account||state.category||state.merchant||txQuery;
  const hay=t=>[t.name,t.merch,byId[t.account]?byId[t.account].name+" "+byId[t.account].bankName:"",LABEL[t.category]||t.category,money(Math.abs(t.native))].join("\\n").toLowerCase();
  const shown=PTX.filter(t=>matches(t,state)&&(!txQuery||hay(t).includes(txQuery)));
  document.getElementById("capTx").textContent=!PTX.length?"":on
    ? shown.length+" of "+PTX.length+" match." : plural(PTX.length,"transaction")+", "+PERIODS[PERIOD.key].toLowerCase()+". Transfers dimmed.";
  let rows="", lastDay="";
  for(const t of shown.slice(0,txShown)){
    if(t.date!==lastDay){ lastDay=t.date; rows+='<tr class="tx-day"><th colspan="4">'+esc(dayLabel(t.date))+'</th></tr>'; }
    const a=byId[t.account], x=XFER.has(t.category);
    rows+='<tr class="tx-row'+(x?" xfer":"")+'">'+
      '<td class="tx-date">'+esc(fmtDay(t.date,t.date.slice(0,4)!==RANGE.to.slice(0,4)))+'</td>'+
      '<td class="tx-main"><div class="tx-line"><span class="tx-name" dir="auto" title="'+esc(t.name)+'">'+esc(t.name)+'</span>'+
      (t.pending?'<span class="tag pend">pending</span>':"")+
      (x?'<span class="tag">transfer</span>':"")+'</div>'+
      '<div class="tx-sub" dir="auto">'+(a?bdi(bankName(a))+" · "+bdi(a.name):"—")+(t.out?' · <span class="age">'+NO_RATE+'</span>':"")+'</div></td>'+
      '<td class="tx-cat">'+pillBtn(t)+'</td>'+
      '<td class="tx-amt'+(t.native<0?"":" pos")+'">'+(t.native<0?"\u2212":"+")+
        (t.out?esc(sym(t.cur))+money(Math.abs(t.native)):sym(HOME)+money(Math.abs(t.amount)))+'</td></tr>';
  }
  let html='<table class="tx" aria-labelledby="hTx"><thead><tr><th scope="col">Date</th><th scope="col">Name</th><th scope="col">Category</th><th scope="col" class="tx-amt">Amount</th></tr></thead><tbody>'+rows+'</tbody></table>';
  if(shown.length>txShown) html+='<div class="tx-more"><span>Showing '+txShown+' of '+shown.length+'</span><button data-more>Show more</button></div>';
  document.getElementById("txwrap").innerHTML=shown.length?html:'<div class="empty">'+(PTX.length?"No match":"No transactions "+PERIOD_IN[PERIOD.key])+'.</div>';
  document.getElementById("clearTx").classList.toggle("on",!!on);
}
// One ring, drawn as one dash per slice. The list beside it carries every figure.
function donut(slices,total){
  let at=0;
  const R=15.9155, rings=slices.filter(x=>x[0]>0).map(([pct,color],_,all)=>{
    const gap=all.length>1?Math.min(0.8,pct/2):0;
    const c='<circle cx="21" cy="21" r="'+R+'" style="stroke:'+color+'" stroke-dasharray="'+(pct-gap).toFixed(2)+' '+(100-pct+gap).toFixed(2)+
      '" stroke-dashoffset="'+(25-at).toFixed(2)+'"/>';
    at+=pct; return c; }).join("");
  return '<svg class="donut" viewBox="0 0 42 42" role="img" aria-label="Total spending '+esc(signed(total,HOME,whole))+'">'+
    '<circle class="ring" cx="21" cy="21" r="'+R+'"/>'+rings+
    '<text class="dl" x="21" y="18.6">Total</text><text x="21" y="24.4">'+esc(signed(total,HOME,whole))+'</text></svg>';
}

/* ---- the accounts panel ---- */
const PHONE=matchMedia("(max-width:700px)");
PHONE.addEventListener("change",()=>render());
// Accounts and cards by amount, or by bank with the largest first inside each.
let acctSort="amount";
try{ if(localStorage.getItem("fin-acct-sort")==="bank") acctSort="bank"; }catch(e){}
const byChoice=(bank,amount)=>(x,y)=>(acctSort==="bank"?bank(x).localeCompare(bank(y)):0)||amount(y)-amount(x);
const sortAccts=l=>l.slice().sort(byChoice(bankName,a=>a.bal));
const opened={cash:false,card:false,invest:false};
// A bank that holds money in more than one currency (Wise, or a dollar account
// next to a euro one) folds into one row. The row shows the dollar total. Each
// account is a sub-row in its own money with the converted figure beside it,
// and filters on its own. Other banks keep one row per account.
function foldCurrencies(list){
  const groups=[], bySrc={};
  for(const a of list) (bySrc[a.src]=bySrc[a.src]||[]).push(a);
  for(const l of Object.values(bySrc)){
    if(new Set(l.map(a=>a.cur)).size<2){ for(const a of l) groups.push({name:a.name,total:a.bal,members:[a]}); continue; }
    // Dollars first, then the largest balance.
    l.sort((x,y)=>(y.cur===HOME)-(x.cur===HOME)||y.bal-x.bal);
    groups.push({name:bankName(l[0]),total:l.reduce((n,a)=>n+a.bal,0),members:l});
  }
  return groups.sort(byChoice(g=>bankName(g.members[0]),g=>g.total));
}
const acctVal=a=>a.out?esc(nativeMoney(a.native,a.cur)):money0(a.bal);
function acctRow(a,o){
  const list=o.members||[a], d=last4(a), name=o.name||a.name;
  // The line below carries the digits, so the name does not repeat them.
  const shown=(d&&name.replace(LAST4,"").replace(/\\s{2,}/g," ").trim())||name;
  return '<button class="acct'+(o.sel?" sel":"")+(o.dim?" dim":"")+'" data-acct="'+esc(a.id)+'" aria-pressed="'+!!o.sel+'">'+badge(a)+
    '<span class="row-name" dir="auto">'+esc(shown)+'</span>'+
    '<span class="row-val">'+o.val+'</span>'+
    (o.note?'<span class="acct-note">'+o.note+'</span>':"")+
    '<span class="acct-sub">'+[list.length>1?plural(list.length,"account"):bdi(bankName(a)),d&&list.length===1?"··"+d:"",ageTag(list)].filter(Boolean).join(" · ")+'</span></button>';
}
const noRateTag='<span class="age">'+NO_RATE+'</span>';
// The currency names a sub-row, unless you named it or two share a currency.
const subLabel=(m,list)=>m.nick||list.filter(x=>x.cur===m.cur).length>1?m.name+" · "+m.cur:m.cur;
function cashRow(g){
  const multi=g.members.length>1, head=g.members[0];
  const picked=g.members.some(m=>m.id===state.account);
  const dim=!picked&&!g.members.some(m=>acctHasCat(m.id,state.category));
  const row=acctRow(head,{name:g.name,members:g.members,dim,sel:multi?picked:state.account===head.id,
    val:multi?money0(g.total):acctVal(head),note:!multi&&head.out?noRateTag:""});
  return multi?row+'<div class="subs">'+g.members.map(m=>{
    const cv=m.out?'<span class="sub-conv age">'+NO_RATE+'</span>':m.cur!==HOME?'<span class="sub-conv">'+signed(m.bal,HOME,whole)+'</span>':"";
    return '<button class="sub'+(state.account===m.id?" sel":"")+'" data-acct="'+esc(m.id)+'" aria-pressed="'+(state.account===m.id)+'">'+
      '<span class="sub-cur">'+esc(subLabel(m,g.members))+'</span><span class="sub-val">'+esc(signed(m.native,m.cur,money))+cv+'</span></button>';
  }).join("")+'</div>':row;
}
function cardRow(a){
  const sel=state.account===a.id;
  return acctRow(a,{sel,dim:!sel&&!acctHasCat(a.id,state.category),val:acctVal(a),
    note:a.out?noRateTag:a.bal<0?"in credit":a.limit?(a.bal===0?"Paid off":(a.bal/a.limit*100).toFixed(1)+"% of "+money0(a.limit))+(a.manual?", your limit":""):"No limit reported"});
}
const kindOf=a=>a.type==="credit card"?"card":a.type==="loan"?"loan":a.type==="brokerage"?"invest":"cash";
const KIND_LABEL={cash:"Bank account",card:"Card",invest:"Investments",loan:"Loan"};
const CASH_FIRST=3;
// Would closing this group hide the account the page is filtered to?
function pickedInside(key){
  const a=byId[state.account];
  if(!a||kindOf(a)!==key) return false;
  return key!=="cash"||foldCurrencies(ACCOUNTS.filter(x=>kindOf(x)==="cash")).slice(CASH_FIRST).some(g=>g.members.some(m=>m.id===a.id));
}
function paintAccounts(cards,loans,cash,brokers){
  for(const b of document.querySelectorAll("#sortctl [data-sort]")) press(b,b.dataset.sort===acctSort);

  // On a phone a long list starts short: three bank accounts, cards and investments closed.
  const group=(box,key,title,n,total,rows,first)=>{
    const el=document.getElementById(box);
    if(!n){ el.innerHTML=""; return; }
    const closable=PHONE.matches&&key in opened&&(first===0||rows.length>first);
    const open=!closable||opened[key]||rows.slice(first).some(r=>r.on);
    const label='<span>'+title+'</span> <span class="n">'+n+'</span><span class="t">'+money0(total)+'</span>';
    el.innerHTML='<div class="agroup" role="group" aria-label="'+title+'"><h3 class="'+(closable&&first===0?"ahold":"ahead")+'">'+
      (closable&&first===0?'<button class="ahead" data-agroup="'+key+'" aria-expanded="'+open+'">'+label+'</button>':label)+'</h3>'+
      (open?rows:rows.slice(0,first)).map(r=>r.html).join("")+
      (closable&&first>0?'<button class="morerow" data-agroup="'+key+'" aria-expanded="'+open+'"><span>'+(open?"Show fewer":"Show "+(rows.length-first)+" more")+'</span></button>':"")+'</div>';
  };
  const on=a=>a.id===state.account, sum=l=>l.reduce((s,a)=>s+a.bal,0);
  const fold=l=>foldCurrencies(l).map(g=>({html:cashRow(g),on:g.members.some(on)}));
  group("assets","cash","Checking and savings",cash.length,sum(cash),fold(cash),CASH_FIRST);
  group("cards","card","Credit cards",cards.length,sum(cards),sortAccts(cards).map(a=>({html:cardRow(a),on:on(a)})),0);
  group("invest","invest","Investments",brokers.length,sum(brokers),fold(brokers),0);
  group("loans","loan","Loans",loans.length,sum(loans),sortAccts(loans).map(a=>({on:on(a),
    html:acctRow(a,{sel:on(a),dim:!on(a)&&!acctHasCat(a.id,state.category),val:acctVal(a),note:a.out?noRateTag:"loan"})})),0);
  if(!ACCOUNTS.length) document.getElementById("assets").innerHTML='<div class="empty">Nothing linked yet.</div>';
}
function render(){
  applyView();
  applyPeriod();
  paintPeriod();
  const assets=ACCOUNTS.filter(a=>!isDebt(a));
  const cards=ACCOUNTS.filter(a=>a.type==="credit card");
  const loans=ACCOUNTS.filter(a=>a.type==="loan");
  const A=assets.reduce((s,a)=>s+a.bal,0), L=cards.concat(loans).reduce((s,a)=>s+a.bal,0);
  const insts=new Set(ACCOUNTS.map(a=>a.src)).size;

  document.getElementById("subtitle").textContent =
    plural(ACCOUNTS.length,"account")+" · "+plural(insts,"institution")+" · "+plural(TX.length,"transaction");
  paintHealth();

  document.getElementById("hero").innerHTML=money2(A-L);
  const wA=Math.max(A,0), wL=Math.max(L,0), tot=(wA+wL)||1;
  document.getElementById("splitbar").innerHTML=
    '<div class="split-seg a" style="width:'+(wA/tot*100).toFixed(1)+'%"></div>'+
    '<div class="split-seg d" style="width:'+(wL/tot*100).toFixed(1)+'%"></div>';
  document.getElementById("splitlegend").innerHTML=
    '<span><i class="dot a"></i>Assets '+money0(A)+'</span>'+
    '<span><i class="dot d"></i>Debt '+money0(L)+'</span>';

  const shown=PTX.filter(t=>matches(t,state));
  const buys=shown.filter(isBuy), refunds=shown.filter(isRefund).length;
  const spend=spendOf(PTX,state);
  const cash=assets.filter(a=>a.type!=="brokerage").reduce((s,a)=>s+a.bal,0);
  const invest=assets.filter(a=>a.type==="brokerage").reduce((s,a)=>s+a.bal,0);
  const brokers=ACCOUNTS.filter(a=>a.type==="brokerage");
  const known=cards.filter(a=>!a.out&&a.limit!=null&&a.limit>0);
  const noLimit=cards.filter(a=>!a.out&&!(a.limit!=null&&a.limit>0));
  const knownLimit=known.reduce((s,a)=>s+a.limit,0);
  const knownDebt=known.reduce((s,a)=>s+a.bal,0);
  const hiddenDebt=noLimit.reduce((s,a)=>s+a.bal,0);
  const util=knownLimit?knownDebt/knownLimit*100:null;
  const on=state.account||state.category||state.merchant;
  const pend=buys.filter(t=>t.pending).length;

  const cashAccts=assets.filter(a=>a.type!=="brokerage");
  const label=PERIODS[PERIOD.key].toLowerCase();

  document.getElementById("kpis").innerHTML=
    '<div class="kpi cash"><div class="k">Cash &amp; savings</div><div class="v">'+money0(cash)+
      '</div><div class="d">'+plural(cashAccts.length,"account")+'</div>'+
      versus(cash,cashAtStart(cashAccts,cash),VS_CASH[PERIOD.key],true)+'</div>'+
    '<div class="kpi inv"><div class="k">Investments</div><div class="v">'+money0(invest)+
      '</div><div class="d">'+(HOLDINGS.length?plural(HOLDINGS.length,"position"):(invest?plural(brokers.length,"account")+", no positions":"No positions"))+'</div></div>'+
    '<div class="kpi spend"><div class="k">Spend'+(on?", filtered":"")+' · '+esc(label)+'</div><div class="v">'+spendText(spend,refunds)+
      (PREV?' '+delta(spendOf(curForCmp(PTX),state),spendOf(PREV,state),true,spend):'')+
      '</div><div class="d">'+plural(buys.length,'purchase')+(refunds?', '+plural(refunds,'refund'):'')+(pend?', '+pend+' pending':'')+
      (PREV?'<br>'+spendText(spendOf(PREV,state),PREV.some(t=>isRefund(t)&&matches(t,state)))+' the period before'+
        (()=>{ const up=spend-spendOf(curForCmp(PTX),state); return up>0.5?', '+money0(up)+' upcoming not compared':''; })():
        (PERIOD.compare?'<br>No earlier data to compare':''))+'</div>'+
      // Compare says the same with more detail, so only one of the two shows.
      (PERIOD.compare?'':versus(spendOf(curForCmp(PTX),state),PRIOR?spendOf(PRIOR,state):null,VS_SPEND[PERIOD.key],false))+'</div>'+
    '<div class="kpi credit"><div class="k">Credit used</div><div class="v">'+(util==null?"—":util.toFixed(1)+"%")+
      '</div><div class="d">'+(util==null?'No limits known':money0(knownDebt)+' used of '+money0(knownLimit))+'</div>'+
      (util==null?'':'<div class="track" aria-hidden="true"><div class="fill" style="width:'+Math.min(Math.max(util,0),100).toFixed(1)+'%;background:var(--color-series-1)"></div></div>')+'</div>';

  // What the figures above leave out. Each part shows only when there is some.
  const moved=shown.filter(t=>t.amount<0&&(t.category==="TRANSFER_OUT"||t.category==="LOAN_PAYMENTS")).reduce((s,t)=>s-t.amount,0);
  const noRate=[...new Set(ACCOUNTS.filter(a=>a.out).map(a=>a.cur))];
  const left=[moved>0.5?moneyText(moved)+" in transfers and card payments between your own accounts":"",
    hiddenDebt>0?moneyText(hiddenDebt)+" of debt on cards with no known limit, left out of Credit used":"",
    noRate.length?"balances in "+noRate.join(", ")+", which "+(noRate.length===1?"has":"have")+" no exchange rate":""].filter(Boolean);
  document.getElementById("stripfoot").textContent=left.length?"Not counted: "+left.join(" · "):"";

  paintAccounts(cards,loans,cashAccts,brokers);

  const cats=spendByCategory(state.account), maxC=cats.length?cats[0].spent:0;
  const prevCat=PREV?Object.fromEntries(spendByCategory(state.account,PREV).map(c=>[c.cat,c.spent])):null;
  const curCat=PREV?Object.fromEntries(spendByCategory(state.account,curForCmp(PTX)).map(c=>[c.cat,c.spent])):null;
  document.getElementById("capCat").innerHTML=state.account
    ? "Inside "+bdi(byId[state.account].name)+"." : "Transfers excluded. Click to filter.";
  const rest=cats.slice(6), open=catsOpen||rest.some(c=>c.cat===state.category);
  // A net refund has no slice and no share. The shares are of what was spent.
  const spentAll=cats.reduce((n,c)=>n+Math.max(c.spent,0),0);
  const share=n=>n>0&&spentAll?n/spentAll*100:0;
  const shareText=n=>n<=0?"":share(n)<1?"<1%":share(n).toFixed(0)+"%";
  const colorAt=(c,i)=>i<6&&c.cat!=="OTHER"?SERIES[i]:MUTED;
  const catRow=(c,i)=>{
    const sel=state.category===c.cat;
    return '<button class="row cat'+(sel?" sel":"")+'" data-cat="'+esc(c.cat)+'" aria-pressed="'+sel+'">'+
      '<span class="row-name"><i style="background:'+colorAt(c,i)+'"></i>'+esc(LABEL[c.cat]||c.cat)+'</span>'+
      '<span class="share">'+esc(shareText(c.spent))+'</span>'+
      '<span class="row-val">'+spendText(c.spent,c.refunds)+(prevCat?delta(curCat[c.cat]||0,prevCat[c.cat]||0,false,c.spent):'')+'</span>'+
      '<span class="track"><span class="fill" style="display:block;width:'+(c.spent>0?c.spent/maxC*100:0).toFixed(1)+
      '%;background:'+colorAt(c,i)+'"></span></span></button>';
  };
  const restSum=tidy(rest.reduce((n,c)=>n+c.spent,0)), total=tidy(cats.reduce((n,c)=>n+c.spent,0));
  document.getElementById("cats").innerHTML=cats.length?'<div class="catbox">'+
    donut(cats.slice(0,6).map((c,i)=>[share(c.spent),colorAt(c,i)]).concat([[rest.reduce((n,c)=>n+share(c.spent),0),MUTED]]),total)+
    '<div class="catlist">'+cats.slice(0,6).map(catRow).join("")+(rest.length?
    '<button class="morerow" data-morecats aria-expanded="'+open+'"><span>'+rest.length+' more, '+
      spendText(restSum,true)+'</span></button>'+(open?rest.map((c,i)=>catRow(c,i+6)).join(""):""):"")+'</div></div>'
    :'<div class="empty">No spending here.</div>';

  const merch=topMerchants(state), maxM=merch.length?merch[0].spent:0;
  const prevM=PREV?Object.fromEntries(topMerchants(state,PREV,true).map(m=>[m.name,m.spent])):null;
  const curM=PREV?Object.fromEntries(topMerchants(state,curForCmp(PTX),true).map(m=>[m.name,m.spent])):null;
  document.getElementById("capMerch").textContent=
    state.category?("Inside "+(LABEL[state.category]||state.category)+"."):"Click one to filter.";
  const found=topMerchants(state,null,true).length;
  document.getElementById("merchSum").textContent=found?plural(found,"merchant"):"None";
  document.getElementById("merch").innerHTML=merch.length?merch.map(m=>{
    const sel=state.merchant===m.name;
    return '<button class="row'+(sel?" sel":"")+'" data-merch="'+esc(m.name)+'" aria-pressed="'+sel+'">'+
      '<span class="row-top"><span class="row-name" dir="auto">'+esc(m.name)+'</span>'+
      '<span class="row-val">'+spendText(m.spent,m.refunds)+(prevM?delta(curM[m.name]||0,prevM[m.name]||0,false,m.spent):'')+'</span></span>'+
      '<span class="track" style="display:block"><span class="fill" style="display:block;width:'+(m.spent>0?m.spent/maxM*100:0).toFixed(1)+'%"></span></span>'+
      '<span class="meta">'+m.n+'x'+(m.refunds?' · '+plural(m.refunds,'refund'):'')+'</span></button>';
  }).join(""):'<div class="empty">No spending here.</div>';
  document.getElementById("clearMerch").classList.toggle("on",!!state.merchant);

  const holdCard=document.getElementById("holdCard");
  document.getElementById("holdTotal").innerHTML=money0(invest);
  document.getElementById("holdSum").textContent=moneyText(invest)+(HOLDINGS.length?", "+plural(HOLDINGS.length,"position"):"");
  if(!HOLDINGS.length){
    // Hiding the panel outright looks like the feature is missing. Say what is
    // wrong instead: the balance is known, the positions behind it are not.
    if(!brokers.length){ holdCard.style.display="none"; }
    else{
      holdCard.style.display="";
      document.getElementById("capHold").textContent=
        moneyText(brokers.reduce((s,a)=>s+a.bal,0))+" across "+plural(brokers.length,"account")+", positions not shared yet";
      document.getElementById("holds").innerHTML='<div class="empty">'+
        'Positions need investments access, which the bank grants separately. '+
        'Open <a href="/link">Link a bank</a>, press Add investments on '+bdi(brokers[0].bankName)+
        ', then Sync now.</div>';
    }
  }
  else{
    holdCard.style.display="";
    const total=HOLDINGS.reduce((s,h)=>s+h.value,0);
    const cost=HOLDINGS.reduce((s,h)=>s+(h.cost!=null?h.cost:0),0);
    const gain=cost>0?total-cost:null;
    document.getElementById("capHold").textContent=plural(HOLDINGS.length,"position")+
      (gain!=null?(gain>=0?", up ":", down ")+moneyText(Math.abs(gain)):"");
    const maxH=Math.max(...HOLDINGS.map(h=>h.value));
    document.getElementById("holds").innerHTML=HOLDINGS.slice(0,6).map(h=>{
      const pct=total?h.value/total*100:0;
      const g=(h.cost!=null&&h.cost>0)?h.value-h.cost:null;
      return '<div class="row">'+
        '<div class="row-top"><span class="row-name" dir="auto">'+esc(h.ticker||h.name)+
        (h.ticker?'<span class="hold-t">'+esc(h.name)+'</span>':"")+'</span>'+
        '<span class="row-val">'+(h.out?esc(nativeMoney(h.native,h.cur)):money0(h.value))+'</span></div>'+
        '<div class="track"><div class="fill" style="width:'+(maxH?h.value/maxH*100:0).toFixed(1)+
        '%"></div></div>'+
        '<div class="meta">'+(h.out?'<span class="age">'+NO_RATE+'</span>':pct.toFixed(1)+'%')+
        (g!=null?' <span class="'+(g>=0?"gain":"loss")+'">'+(g>=0?"+":"−")+money0(Math.abs(g))+'</span>':"")+
        '</div></div>';
    }).join("");
  }

  const all=recurring(), rec=all.filter(r=>r.state!=="stopped").concat(all.filter(r=>r.state==="stopped"));
  const spanDays=(()=>{ if(!TX.length) return 0;
    const ds=TX.map(t=>new Date(t.date+"T00:00:00")); return (Math.max(...ds)-Math.min(...ds))/86400000; })();
  document.getElementById("capRecur").textContent=rec.length
    ? moneyText(rec.filter(r=>r.monthly&&r.state!=="stopped").reduce((s,r)=>s+r.amount,0))+" a month"
    : (spanDays<70 ? "Needs a few months. "+Math.round(spanDays)+" days so far." : "Nothing repeating.");
  document.getElementById("recurSum").textContent=rec.length?document.getElementById("capRecur").textContent:"None";
  document.getElementById("recur").innerHTML=rec.length?rec.slice(0,6).map(r=>
    '<button class="row" data-merch="'+esc(r.name)+'">'+
    '<span class="row-top"><span class="row-name" dir="auto">'+esc(r.name)+'</span>'+
    '<span class="row-val">'+money0(r.amount)+'</span></span>'+
    '<span class="meta">'+(r.monthly?'Monthly, ':'Every '+plural(Math.round(r.avgGap),'day')+', ')+plural(r.n,'charge')+
      (r.state==="stopped"?' · stopped, last '+esc(shortDay(new Date(r.last+"T00:00:00"))):
       r.state==="unknown"?' · <span class="age">unknown, bank not syncing</span>':"")+'</span></button>').join("")
    :'<div class="empty">None detected.</div>';

  document.getElementById("jumpn").textContent=shown.length+" ↓";
  paintTx();

  document.getElementById("clearAcct").classList.toggle("on",!!state.account);
  document.getElementById("clearCat").classList.toggle("on",!!state.category);

  const chips=[], chip=(k,n)=>'<span class="chip">'+bdi(n)+'<button data-clear="'+k+'" aria-label="Remove '+esc(n)+' filter">×</button></span>';
  if(state.account) chips.push(chip("account",byId[state.account].name));
  if(state.category) chips.push(chip("category",LABEL[state.category]||state.category));
  if(state.merchant) chips.push(chip("merchant",state.merchant));
  document.getElementById("filterbar").innerHTML=chips.length
    ? chips.join("")+'<button class="clearall" data-clear="all">Clear all</button>' : "";
}

document.getElementById("sortctl").addEventListener("click",e=>{
  const b=e.target.closest("[data-sort]"); if(!b) return;
  acctSort=b.dataset.sort; try{ localStorage.setItem("fin-acct-sort",acctSort); }catch(x){}
  render();
});
document.getElementById("periodbar").addEventListener("click",e=>{
  const p=e.target.closest("[data-period]");
  if(p){ PERIOD.key=p.dataset.period; savePeriod(); render(); return; }
  if(e.target.closest("#cmpbtn")){ PERIOD.compare=!PERIOD.compare; savePeriod(); render(); }
});

/* ---- dialogs ---- */
// Escape, an outside click, Cancel and Back all go through leaveDlg(). With
// unsaved edits it asks inside the dialog first. shutDlg() closes at once.
const DLGS=new Map();
// Everything typed or picked. Search boxes and the rule on/off switches save nothing.
const dlgFields=d=>JSON.stringify([...d.querySelectorAll("input,select")]
  .filter(i=>i.type!=="search"&&!i.matches("[data-rtoggle]")&&i.id!=="catnew-spend").map(i=>i.type==="checkbox"?i.checked:i.value.trim()));
const markDlg=d=>{ DLGS.get(d).base=dlgFields(d); };
function setupDlg(d,back){
  const foot=d.querySelector(".modal-foot"), ask=document.createElement("div"); let down=false;
  ask.className="ask"; ask.hidden=true;
  ask.innerHTML='<b id="'+d.id+'-ask">Discard changes?</b><button data-keep aria-describedby="'+d.id+'-ask">Keep editing</button><button class="danger" data-discard>Discard</button>';
  d.querySelector(".modal-card").append(ask);
  DLGS.set(d,{base:"",ask,foot,back,opener:null,from:null});
  ask.querySelector("[data-keep]").onclick=()=>askDlg(d,false);
  ask.querySelector("[data-discard]").onclick=()=>{ askDlg(d,false); back(); };
  // Escape on a keyboard, then the back gesture on a phone.
  d.addEventListener("keydown",e=>{ if(e.key==="Escape"&&!e.isComposing){ e.preventDefault(); leaveDlg(d); } });
  d.addEventListener("cancel",e=>{ if(e.target===d){ e.preventDefault(); leaveDlg(d); } });
  // Only a press that also started outside, so dragging over text never closes it.
  d.addEventListener("pointerdown",e=>{ down=e.target===d; });
  d.addEventListener("click",e=>{ if(e.target===d&&down) leaveDlg(d); });
  d.addEventListener("close",()=>{ const x=DLGS.get(d); askDlg(d,false); focusBack(x.opener); x.opener=null; });
}
// The buttons that open a dialog sit in the menu, which is closed by now.
function focusBack(el){ if(!el) return; el.focus(); if(document.activeElement!==el) document.getElementById("menu-btn").focus(); }
function askDlg(d,on){
  const x=DLGS.get(d); if(x.ask.hidden===!on) return;
  if(on) x.from=document.activeElement;
  x.ask.hidden=!on; x.foot.hidden=on;
  if(on) x.ask.querySelector("[data-keep]").focus(); else if(x.from&&x.from.isConnected) x.from.focus();
}
function openDlg(d,opener){ DLGS.get(d).opener=opener; markDlg(d); if(!d.open) d.showModal(); }
const shutDlg=d=>d.close();
function leaveDlg(d){
  const x=DLGS.get(d);
  if(!x.ask.hidden) return askDlg(d,false);
  if(dlgFields(d)!==x.base) return askDlg(d,true);
  x.back();
}

/* ---- phone sheets ----
   Recurring, Top merchants and Holdings are one row each on a phone. The panel
   itself moves into the sheet and back, so there is one copy of it. */
const sheet=document.getElementById("sheet"), sheetBody=document.getElementById("sheetbody");
let sheetFrom=null;
setupDlg(sheet,()=>shutDlg(sheet));
function openSheet(btn){
  sheetFrom=document.getElementById(btn.dataset.sheet);
  document.getElementById("sheettitle").textContent=btn.querySelector("b").textContent;
  sheetBody.append(sheetFrom.querySelector(".pbody"));
  openDlg(sheet,btn);
}
sheet.addEventListener("close",()=>{ if(sheetFrom) sheetFrom.append(sheetBody.querySelector(".pbody")); sheetFrom=null; });
document.getElementById("sheetclose").onclick=()=>leaveDlg(sheet);
PHONE.addEventListener("change",()=>{ if(sheet.open) shutDlg(sheet); });

/* ---- credit limits modal ---- */
const limModal=document.getElementById("limmodal");
setupDlg(limModal,()=>shutDlg(limModal));
function openLimits(){
  // The raw accounts, not the converted view: a limit is stored in the card's
  // own currency.
  const cards=ALL_ACCOUNTS.filter(a=>a.type==="credit card");
  document.getElementById("limrows").innerHTML=cards.length?cards.map(a=>{
    const src=a.manual?"your figure":a.reported!=null?"reported by "+bdi(a.src):"not reported by "+bdi(a.src);
    return '<div class="limrow"><div class="who"><div class="nm" dir="auto">'+esc(a.name)+'</div>'+
      '<div class="sb">'+esc(signed(Math.abs(a.bal),a.cur,money))+(a.bal<0?' in credit · ':' owed · ')+src+'</div></div>'+
      '<input type="number" min="1" step="100" placeholder="No limit" value="'+(a.limit!=null?a.limit:"")+
      '" data-lim="'+esc(a.id)+'"></div>';
  }).join(""):'<div class="empty">No cards linked.</div>';
  document.getElementById("limstatus").textContent="";
  openDlg(limModal,document.getElementById("limits"));
  const f=limModal.querySelector("input"); if(f){f.focus();f.select();}
}
async function saveLimits(){
  const changed=[];
  for(const i of [...limModal.querySelectorAll("[data-lim]")]){
    const a=ALL_ACCOUNTS.find(x=>x.id===i.dataset.lim), raw=i.value.trim();
    if(!a) continue;
    const next=raw===""?null:Number(raw), now=a.limit!=null?Number(a.limit):null;
    if(next!==now) changed.push({a,next});
  }
  if(!changed.length){ shutDlg(limModal); return; }
  const status=document.getElementById("limstatus"); status.textContent="Saving...";
  for(const {a,next} of changed){
    const res=await fetch("/api/limit",{method:"POST",headers:{"content-type":"application/json"},
      body:JSON.stringify({account_id:a.id,limit:next})});
    const body=await res.json().catch(()=>({}));
    if(!res.ok){ status.textContent="Failed on "+iso(a.name)+": "+(body.error||res.status); return; }
    a.manual=next!==null;
    a.limit=next!==null?next:(a.reported!=null?a.reported:null);
  }
  shutDlg(limModal); render();
}

/* ---- account nicknames modal ---- */
const nickModal=document.getElementById("nickmodal");
setupDlg(nickModal,()=>shutDlg(nickModal));
function openNicks(){
  const list=ALL_ACCOUNTS.slice().sort((x,y)=>bankName(x).localeCompare(bankName(y))||x.bankName.localeCompare(y.bankName));
  document.getElementById("nickrows").innerHTML=list.length?list.map(a=>{ const d=last4(a);
    return '<div class="limrow">'+badge(a)+'<div class="who"><div class="nm" dir="auto">'+esc(a.bankName)+'</div>'+
      '<div class="sb">'+[bdi(bankName(a)),KIND_LABEL[kindOf(a)],esc(a.cur)].join(" · ")+'</div></div>'+
      '<input class="nick" type="text" dir="auto" maxlength="${NICKNAME_MAX}" autocomplete="off" placeholder="Nickname" value="'+esc(a.nick)+
      '" data-nick="'+esc(a.id)+'" aria-label="Nickname for '+esc(a.bankName)+(d&&!a.bankName.includes(d)?" "+d:"")+'"></div>'; }).join("")
    :'<div class="empty">Nothing linked yet.</div>';
  document.getElementById("nickstatus").textContent="";
  openDlg(nickModal,document.getElementById("nicks-btn"));
}
async function saveNicks(){
  const clean=v=>v.trim().replace(/\\s+/g," ");
  const changed=[...nickModal.querySelectorAll("[data-nick]")].map(i=>({a:ALL_ACCOUNTS.find(a=>a.id===i.dataset.nick),next:clean(i.value)}))
    .filter(x=>x.a&&x.a.nick!==x.next);
  if(!changed.length){ shutDlg(nickModal); return; }
  const status=document.getElementById("nickstatus"); status.textContent="Saving...";
  for(const {a,next} of changed){
    let why="";
    try{ const res=await fetch("/api/nickname",{method:"POST",headers:{"content-type":"application/json"},
        body:JSON.stringify({account_id:a.id,nickname:next})});
      if(!res.ok){ const b=await res.json().catch(()=>({})); why=String(b.error||res.status); } }
    catch(e){ why="no connection"; }
    // The ones before this are saved and shown. The rest stay in the form.
    if(why){ status.textContent="Failed on "+iso(a.bankName)+": "+why; render(); return; }
    a.nick=next; a.name=next||a.bankName;
  }
  shutDlg(nickModal); render();
}

/* ---- categories modal ---- */
const catModal=document.getElementById("catmodal");
setupDlg(catModal,()=>shutDlg(catModal));
function openCats(){
  document.getElementById("catsearch").value=document.getElementById("catnew-name").value="";
  document.getElementById("catnew-spend").checked=true;
  paintCats();
  openDlg(catModal,document.getElementById("cats-btn"));
}
function paintCats(){
  const m=Object.create(null);
  for(const t of TX){ const x=m[t.merch]=m[t.merch]||{out:0,into:0,n:0,cat:t.category};
    if(t.amount<0) x.out-=t.amount; else x.into+=t.amount; x.n++; }
  const list=Object.entries(m).map(([name,v])=>({name,...v})).sort((a,b)=>Math.max(b.out,b.into)-Math.max(a.out,a.into));
  document.getElementById("catrows").innerHTML=list.length?list.map(x=>{
    const cur=OVERRIDES[x.name]||"";
    return '<div class="limrow" data-merchrow="'+esc(x.name.toLowerCase())+'"><div class="who"><div class="nm" dir="auto">'+esc(x.name)+'</div>'+
      '<div class="sb">'+(x.out?money(x.out):money(x.into)+" in")+' · '+x.n+(x.n===1?' row':' rows')+' · now '+esc(LABEL[x.cat]||x.cat)+(cur?' · set by you':"")+'</div></div>'+
      '<select data-cat-for="'+esc(x.name)+'" aria-label="Category for '+esc(x.name)+'"><option value="">Automatic</option>'+
      CATS.map(c=>'<option value="'+c+'"'+(cur===c?" selected":"")+'>'+(LABEL[c]||c)+'</option>').join("")+
      '</select></div>';
  }).join("")+'<div class="empty" id="catnone" hidden>No merchant with that name.</div>':'<div class="empty">No transactions yet.</div>';
  filterCats();
  document.getElementById("catstatus").textContent="";
  paintCustomCats();
}
// Hides rows instead of rebuilding them, so unsaved choices survive a search.
function filterCats(){
  const q=document.getElementById("catsearch").value.trim().toLowerCase();
  let n=0;
  for(const r of document.querySelectorAll("[data-merchrow]")){
    const on=r.dataset.merchrow.includes(q); r.hidden=!on; if(on) n++; }
  const none=document.getElementById("catnone"); if(none) none.hidden=n>0;
}
document.getElementById("catsearch").addEventListener("input",filterCats);
function paintCustomCats(){
  document.getElementById("catcustom").innerHTML=CUSTOM_CATS.map(c=>
    '<span class="pill" style="--c:'+c.color+'"><i></i>'+esc(c.label)+
    (c.spending?'':'<span class="tagx">not spending</span>')+
    '<button data-del-cat="'+c.key+'" aria-label="Delete '+esc(c.label)+'" title="Delete">×</button></span>').join("");
}
// Rebuild the merchant list with the new option, keeping unsaved choices.
function reopenCats(){
  const keep={}; catModal.querySelectorAll("[data-cat-for]").forEach(s=>keep[s.dataset.catFor]=s.value);
  paintCats(); markDlg(catModal);
  catModal.querySelectorAll("[data-cat-for]").forEach(s=>{ if(s.dataset.catFor in keep && [...s.options].some(o=>o.value===keep[s.dataset.catFor])) s.value=keep[s.dataset.catFor]; });
}
document.getElementById("catnew-add").onclick=async()=>{
  const name=document.getElementById("catnew-name"), status=document.getElementById("catstatus");
  const label=name.value.trim();
  if(!label){ name.focus(); return; }
  status.textContent="Adding...";
  const res=await fetch("/api/categories/custom",{method:"POST",headers:{"content-type":"application/json"},
    body:JSON.stringify({label,spending:document.getElementById("catnew-spend").checked})});
  const b=await res.json().catch(()=>({}));
  if(!res.ok){ status.textContent=b.error||("Failed ("+res.status+")"); return; }
  CUSTOM_CATS.push(b.category); addCustomCat(b.category);
  name.value=""; reopenCats();
  status.textContent=b.category.label+" added. Pick it for any merchant below, then Save.";
};
document.getElementById("catnew-name").addEventListener("keydown",e=>{ if(e.key==="Enter") document.getElementById("catnew-add").click(); });
document.getElementById("catcustom").addEventListener("click",async e=>{
  const btn=e.target.closest("[data-del-cat]"); if(!btn) return;
  const c=CUSTOM_CATS.find(x=>x.key===btn.dataset.delCat); if(!c) return;
  const status=document.getElementById("catstatus");
  // Two-step instead of a browser confirm box: the first click arms it.
  if(btn.dataset.armed!=="1"){ btn.dataset.armed="1"; btn.textContent="delete?"; status.textContent="Click again to delete "+c.label+". Merchants set to it go back to automatic."; return; }
  status.textContent="Deleting...";
  const res=await fetch("/api/categories/custom/delete",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({key:c.key})});
  if(!res.ok){ const b=await res.json().catch(()=>({})); status.textContent=b.error||("Failed ("+res.status+")"); return; }
  // Their original categories are only on the server, so reload to show them.
  status.textContent="Deleted. Reloading..."; setTimeout(()=>location.reload(),600);
});
async function saveCats(){
  const sels=[...catModal.querySelectorAll("[data-cat-for]")];
  const changed=sels.filter(s=>(OVERRIDES[s.dataset.catFor]||"")!==s.value);
  if(!changed.length){ shutDlg(catModal); return; }
  const status=document.getElementById("catstatus"); status.textContent="Saving...";
  let reverted=false;
  for(const s of changed){
    const merchant=s.dataset.catFor, err=await setCategory(merchant,s.value);
    if(err){ status.textContent="Failed on "+iso(merchant)+": "+err; return; }
    if(!s.value) reverted=true;
  }
  // Back to Automatic: the original category is only on the server.
  if(reverted){ status.textContent="Saved. Reloading..."; location.reload(); return; }
  shutDlg(catModal); state.category=null; render();
}
// Saves one merchant's category. Returns an error text, or nothing when it worked.
async function setCategory(merchant,category){
  let res;
  try{ res=await fetch("/api/category",{method:"POST",headers:{"content-type":"application/json"},
    body:JSON.stringify({merchant,category:category||null})}); }
  catch(e){ return "no connection"; }
  if(!res.ok){ const b=await res.json().catch(()=>({})); return String(b.error||res.status); }
  // ALL_TX, not TX. The view is rebuilt from the raw rows on every render,
  // so a change written only to the view would vanish on the next repaint.
  if(category){ OVERRIDES[merchant]=category; ALL_TX.forEach(t=>{ if(t.merch===merchant) t.category=category; }); }
  else delete OVERRIDES[merchant];
}

/* ---- category menu on a transaction ---- */
const catMenu=document.getElementById("catmenu");
function openCatMenu(btn){
  const merchant=btn.dataset.recat, n=ALL_TX.filter(t=>t.merch===merchant).length, cur=OVERRIDES[merchant]||"";
  const item=(v,l)=>'<button data-setcat="'+esc(v)+'"'+(cur===v?' aria-pressed="true" autofocus':' aria-pressed="false"')+'>'+l+'</button>';
  catMenu.dataset.merchant=merchant;
  catMenu.innerHTML='<div class="cm-head"><b dir="auto">'+esc(merchant)+'</b><span>'+
    (n===1?"Applies to the 1 row from this merchant":"Applies to all "+n+" rows from this merchant")+'</span></div>'+
    '<div class="cm-list">'+item("","Automatic, the bank's guess")+
    CATS.map(c=>item(c,'<i style="--c:'+catColor(c)+'"></i>'+esc(LABEL[c]||c))).join("")+'</div><div class="cm-status" id="cmstatus" role="status"></div>';
  catMenu.showPopover();
  // Under the pill, or above it when there is no room. Phones get a bottom sheet from the CSS.
  const r=btn.getBoundingClientRect(), h=catMenu.offsetHeight, w=catMenu.offsetWidth;
  catMenu.style.left=Math.max(8,Math.min(r.right-w,innerWidth-w-8))+"px";
  catMenu.style.top=(r.bottom+h+8<innerHeight?r.bottom+4:Math.max(8,r.top-h-4))+"px";
}
catMenu.addEventListener("click",async e=>{
  const b=e.target.closest("[data-setcat]"); if(!b) return;
  const merchant=catMenu.dataset.merchant, v=b.dataset.setcat, st=document.getElementById("cmstatus");
  if((OVERRIDES[merchant]||"")===v){ catMenu.hidePopover(); return; }
  st.textContent="Saving...";
  const err=await setCategory(merchant,v);
  if(err){ st.textContent="Not saved: "+err; return; }
  // Back to Automatic: the original category is only on the server.
  if(!v){ st.textContent="Saved. Reloading..."; location.reload(); return; }
  catMenu.hidePopover(); render();
});

/* ---- alert rules modal ---- */
// Same function the Worker runs, injected from its source.
${ruleMatches.toString()}
const ruleModal=document.getElementById("rulemodal");
const ruleBody=document.getElementById("rulebody"), ruleStatus=document.getElementById("rulestatus");
const ruleAdd=document.getElementById("ruleadd"), ruleCancel=document.getElementById("rulecancel");
let RULES=[], RULE_DEFAULT_HOOK=false, ruleEditing=null;
const CUR_OPTS=[["","Any currency"],["!USD","Foreign currency (not USD)"],
  ["USD","USD"],["EUR","EUR"],["GBP","GBP"],["CAD","CAD"]];
const ruleAcct=id=>ALL_ACCOUNTS.find(a=>a.id===id);
function ruleSummary(r){
  const p=[];
  p.push(r.direction==="in"?"Money in":r.direction==="out"?"Money out":"Any transaction");
  if(r.account_id){ const a=ruleAcct(r.account_id); p.push(a?iso(a.name):"a removed account"); }
  if(r.currency){ const o=CUR_OPTS.find(c=>c[0]===r.currency); p.push(o?o[1]:r.currency); }
  if(r.min_amount!=null) p.push("from "+Number(r.min_amount).toLocaleString()+" USD");
  if(r.category) p.push(LABEL[r.category]||r.category);
  if(r.match) p.push('name has "'+iso(r.match)+'"');
  if(r.include_pending) p.push("incl. pending");
  p.push(r.webhook_tail?"own channel ··"+r.webhook_tail:"default channel");
  return p.join(" · ");
}
let ruleLoad=0;
// Loads and shows the list, or says what failed with a Try again button.
async function loadRules(done){
  const n=++ruleLoad; let why="", b=null;
  ruleEditing=null; ruleAdd.disabled=true; ruleStatus.textContent="Loading...";
  try{ const res=await fetch("/api/rules"); b=await res.json().catch(()=>null);
    if(res.status===401) why="You are signed out. Reload the page.";
    else if(!res.ok||!b||!b.rules) why=(b&&b.error)||"The server answered "+res.status+"."; }
  catch(e){ why="No connection."; }
  if(n!==ruleLoad) return;
  if(why){
    ruleHead("Alerts",false);
    ruleBody.innerHTML='<div class="empty" role="alert"><p>'+(done?esc(done)+". ":"")+'Could not load your alerts. '+esc(why)+'</p><button data-rretry>Try again</button></div>';
    ruleStatus.textContent=""; markDlg(ruleModal); return;
  }
  RULES=b.rules; RULE_DEFAULT_HOOK=!!b.default_webhook; ruleAdd.disabled=false;
  showRuleList(); ruleStatus.textContent=done||"";
}
function ruleHead(title,form){
  document.getElementById("ruletitle").textContent=title;
  document.getElementById("rulenote").hidden=form;
  ruleAdd.textContent=form?"Save":"Add rule"; ruleCancel.textContent=form?"Back":"Close";
}
function showRuleList(){
  ruleEditing=null;
  ruleHead("Alerts",false);
  const warn=RULE_DEFAULT_HOOK?"":'<p class="rwarn">No default Slack webhook is set, so only rules with their own webhook will post.</p>';
  ruleBody.innerHTML=warn+(RULES.length?RULES.map(r=>
    '<div class="limrow rule-row'+(r.enabled?"":" off")+'"><div class="who"><div class="nm" dir="auto">'+esc(r.name)+'</div>'+
    '<div class="sb">'+esc(ruleSummary(r))+'</div></div><div class="acts">'+
    '<label class="sw"><input type="checkbox" data-rtoggle="'+r.id+'"'+(r.enabled?" checked":"")+'>On</label>'+
    '<button data-rtest="'+r.id+'">Test</button><button data-redit="'+r.id+'">Edit</button>'+
    '<button class="danger" data-rdel="'+r.id+'">Delete</button></div></div>').join("")
    :'<div class="empty">No rules yet. Add one to get a Slack message when a transaction matches.</div>');
  markDlg(ruleModal);
  // The button that had the focus is gone with the old content.
  if(ruleModal.open&&!ruleModal.contains(document.activeElement)) ruleAdd.focus();
}
function opt(v,l,cur){ return '<option value="'+esc(v)+'"'+(cur===v?" selected":"")+'>'+esc(l)+'</option>'; }
function showRuleForm(r){
  ruleEditing=r||{};
  const x=ruleEditing;
  ruleHead(r?"Edit rule":"New rule",true); ruleStatus.textContent="";
  const accts=ALL_ACCOUNTS.slice().sort((a,b)=>a.name.localeCompare(b.name));
  ruleBody.innerHTML='<div class="rform">'+
    '<label class="full">Name<input id="rf-name" maxlength="80" placeholder="Foreign currency deposit" value="'+esc(x.name||"")+'"></label>'+
    '<label class="full">Money<select id="rf-dir">'+opt("","In or out",x.direction||"")+opt("in","Money in",x.direction||"")+opt("out","Money out",x.direction||"")+'</select></label>'+
    '<label class="full">Account<select id="rf-acct">'+opt("","Any account",x.account_id||"")+
      accts.map(a=>opt(a.id,iso(a.name)+" ("+a.cur+")",x.account_id||"")).join("")+'</select></label>'+
    '<label>Currency<select id="rf-cur">'+CUR_OPTS.map(c=>opt(c[0],c[1],x.currency||"")).join("")+'</select></label>'+
    '<label>Minimum amount, USD<input id="rf-min" type="number" min="0" step="any" placeholder="Any" value="'+(x.min_amount!=null?x.min_amount:"")+'"></label>'+
    '<label>Category<select id="rf-cat">'+opt("","Any",x.category||"")+CATS.map(c=>opt(c,LABEL[c]||c,x.category||"")).join("")+'</select></label>'+
    '<label>Name contains<input id="rf-match" maxlength="80" placeholder="Any" value="'+esc(x.match||"")+'"></label>'+
    '<label class="full">Slack webhook for this rule<input id="rf-hook" placeholder="'+
      (x.webhook_tail?"Keeps the saved one (··"+esc(x.webhook_tail)+")":RULE_DEFAULT_HOOK?"Blank uses the default channel":"https://hooks.slack.com/services/...")+'"></label>'+
    (x.webhook_tail?'<label class="chk full"><input type="checkbox" id="rf-clearhook">Remove the webhook on this rule and use the default channel</label>':"")+
    '<label class="chk full"><input type="checkbox" id="rf-pend"'+(x.include_pending?" checked":"")+'>Include pending transactions (a pending item that posts later alerts twice)</label>'+
    '<div class="rprev" id="rf-prev"></div></div>';
  ruleBody.querySelectorAll("input,select").forEach(el=>{ el.oninput=previewRule; el.onchange=previewRule; });
  previewRule(); markDlg(ruleModal);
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
  const hits=ALL_TX.filter(t=>t.date>=since && ruleMatches(r,
    {amount:t.amount,currency:t.cur,category:t.category,name:t.name,pending:t.pending,date:t.date},
    ruleAcct(t.account)||{id:t.account}, FX_RATES));
  const box=document.getElementById("rf-prev");
  box.innerHTML='<b>'+hits.length+'</b> transaction'+(hits.length===1?"":"s")+' in the last 90 days would have matched.'+
    (hits.length?'<br>'+hits.slice(0,4).map(t=>'<span class="ex">'+esc(shortDay(new Date(t.date+"T00:00:00")))+' · '+
      (t.amount>0?"+":"\u2212")+Math.abs(t.amount).toLocaleString("en-US")+' '+esc(t.cur)+'</span> '+bdi(t.name)).join("<br>"):"")+
    (hits.length>30?'<br>That is a lot of messages. Add a minimum amount or narrow the account.':"");
}
setupDlg(ruleModal,()=>{ if(ruleEditing){ ruleStatus.textContent=""; showRuleList(); } else shutDlg(ruleModal); });
function openRules(){
  ruleBody.innerHTML=""; ruleHead("Alerts",false);
  openDlg(ruleModal,document.getElementById("rules-btn"));
  return loadRules();
}
async function rulePost(url,body){
  let res;
  try{ res=await fetch(url,{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify(body)}); }
  catch(e){ throw new Error("No connection. Try again."); }
  const b=await res.json().catch(()=>({}));
  if(!res.ok) throw new Error(b.error||"The server answered "+res.status+". Try again.");
  return b;
}
ruleAdd.onclick=async()=>{
  if(!ruleEditing) return showRuleForm(null);
  const f=readRuleForm();
  ruleStatus.textContent="Saving...";
  try{ await rulePost("/api/rules",f); }catch(err){ ruleStatus.textContent=err.message; return; }
  await loadRules("Saved");
};
ruleCancel.onclick=()=>leaveDlg(ruleModal);
ruleModal.addEventListener("click",async e=>{
  if(e.target.closest("[data-rretry]")) return loadRules();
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
    await loadRules("Deleted");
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
  if(e.target.closest("[data-more]")){ txShown+=TX_STEP; return paintTx(); }
  const mc=e.target.closest("[data-morecats]");
  if(mc){
    // Closing while a hidden category is the filter would reopen it at once.
    catsOpen=mc.getAttribute("aria-expanded")!=="true";
    if(!catsOpen&&spendByCategory(state.account).slice(6).some(c=>c.cat===state.category)) state.category=null;
    render(); document.querySelector("[data-morecats]").focus(); return;
  }
  const ps=e.target.closest("[data-sheet]");
  if(ps) return openSheet(ps);
  const ag=e.target.closest("[data-agroup]");
  if(ag){
    const key=ag.dataset.agroup, open=ag.getAttribute("aria-expanded")!=="true";
    opened[key]=open;
    // The picked account would hold its group open.
    if(!open&&pickedInside(key)) state.account=null;
    render(); document.querySelector('[data-agroup="'+key+'"]').focus(); return;
  }
  const rc=e.target.closest("[data-recat]");
  if(rc) return openCatMenu(rc);
  const c=e.target.closest("[data-clear]");
  if(c){ const w=c.dataset.clear;
    if(w==="all"){ state={account:null,category:null,merchant:null}; txQuery=""; document.getElementById("txsearch").value=""; } else state[w]=null;
    return render(); }
  const r=e.target.closest("[data-acct],[data-cat],[data-merch]");
  if(r){
    if(r.dataset.acct) state.account=state.account===r.dataset.acct?null:r.dataset.acct;
    else if(r.dataset.merch) state.merchant=state.merchant===r.dataset.merch?null:r.dataset.merch;
    else state.category=state.category===r.dataset.cat?null:r.dataset.cat;
    // A pick inside a sheet filters the page behind it, so the sheet goes.
    if(sheet.open) shutDlg(sheet);
    return render();
  }
});
document.getElementById("txsearch").addEventListener("input",e=>{ txQuery=e.target.value.trim().toLowerCase(); paintTx(); });
// Not a #link: the hash holds the open tab.
document.getElementById("jump").onclick=()=>{
  document.getElementById("txcard").scrollIntoView({block:"start"});
  document.getElementById("hTx").focus({preventScroll:true});
};
document.getElementById("limits").onclick=openLimits;
document.getElementById("limcancel").onclick=()=>leaveDlg(limModal);
document.getElementById("limsave").onclick=saveLimits;
document.getElementById("nicks-btn").onclick=openNicks;
document.getElementById("nickcancel").onclick=()=>leaveDlg(nickModal);
document.getElementById("nicksave").onclick=saveNicks;
document.getElementById("cats-btn").onclick=openCats;
document.getElementById("catcancel").onclick=()=>leaveDlg(catModal);
document.getElementById("catsave").onclick=saveCats;

const tb=document.getElementById("theme");
function applyTheme(t){
  document.documentElement.setAttribute("data-theme",t);
  // the label names the theme a press switches to
  document.getElementById("theme-l").textContent=t==="light"?"Dark theme":"Light theme";
  const m=document.querySelector('meta[name="theme-color"]'); if(m) m.content=t==="light"?"#f6f8fb":"#303030";
}
applyTheme(document.documentElement.getAttribute("data-theme")==="light"?"light":"dark");
tb.onclick=()=>{ const next=document.documentElement.getAttribute("data-theme")==="light"?"dark":"light";
  applyTheme(next); try{ localStorage.setItem("fin-theme",next); }catch(e){} };

// One menu at every width. A press on an item, outside it, or Escape closes it.
const appbar=document.getElementById("appbar"), menuBtn=document.getElementById("menu-btn");
function setMenu(open){ appbar.classList.toggle("open",open); menuBtn.setAttribute("aria-expanded",String(open)); }
menuBtn.onclick=e=>{ e.stopPropagation(); setMenu(!appbar.classList.contains("open")); };
document.addEventListener("click",e=>{
  if(!appbar.classList.contains("open")) return;
  if(!e.target.closest("#menu") || e.target.closest("button,a")) setMenu(false);
});
document.addEventListener("keydown",e=>{
  if(e.key!=="Escape"||!appbar.classList.contains("open")) return;
  setMenu(false); menuBtn.focus();
});

// Failures only. A bank without investments is healthy, so holdings notes stay out.
function syncIssues(list){
  const out=(list||[]).filter(i=>i.kind!=="holdings").map(i=>i.kind==="fx"
    ?"Exchange rates not refreshed, using the stored ones."
    :i.institution+": "+issueOf(i.code).text);
  return out.length?" · "+out.join(" "):"";
}
document.getElementById("sync").onclick=async e=>{
  const btn=e.currentTarget, st=document.getElementById("status");
  btn.disabled=true; st.textContent="Syncing...";
  try{
    const res=await fetch("/sync/run",{method:"POST"});
    const body=await res.json();
    if(!res.ok) throw new Error(body.error||res.status);
    st.textContent=plural(body.accounts,"account")+", "+plural(body.transactions,"transaction")+
      (body.holdings?", "+plural(body.holdings,"holding"):"")+syncIssues(body.issues)+" · Reloading...";
    setTimeout(()=>location.reload(),1500);
  }catch(err){ st.textContent="Sync failed. "+err.message; btn.disabled=false; }
};

render();
</script>
</body></html>`);
}

function loginPage(error) {
  return `<!doctype html>
<html><head><meta charset="utf-8"><meta name="robots" content="noindex, nofollow"><title>Finance Overview</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml"><link rel="apple-touch-icon" href="/apple-touch-icon.png"><meta name="theme-color" content="#303030">
<meta name="viewport" content="width=device-width,initial-scale=1">
${THEME_SCRIPT}
<style>
${TOKENS_CSS}
body{font-family:Inter,system-ui,sans-serif;background:var(--color-page);color:var(--color-ink);margin:0;
  height:100vh;display:flex;align-items:center;justify-content:center}
.card{background:var(--color-canvas);border:1px solid var(--color-line);border-radius:12px;padding:32px 40px;text-align:center;min-width:280px}
h1{font-size:18px;font-weight:500;margin:0 0 4px}
.sub{color:var(--color-muted);font-size:13px;margin-bottom:24px}
.error{color:var(--color-danger);font-size:13px;margin-bottom:16px}
a.google{display:inline-flex;align-items:center;gap:10px;background:var(--color-page);color:var(--color-ink);border:1px solid var(--color-line);
  text-decoration:none;font-size:14px;font-weight:500;padding:10px 18px;border-radius:8px}
a.google:hover{border-color:var(--color-muted)}
svg{width:18px;height:18px}
@media(max-width:700px){
  body{padding:16px;box-sizing:border-box}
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

export default {
  async scheduled(controller, env, ctx) {
    ctx.waitUntil(
      syncNow(env)
        .then((r) => console.log("Scheduled sync:", JSON.stringify(r)))
        .catch((err) => console.error("Scheduled sync failed:", err.message))
    );
  },

  // Every response carries a noindex header. This is a private dashboard and must
  // never appear in search results. robots.txt stays open so crawlers can read the header.
  async fetch(request, env, ctx) {
    const res = await handleFetch(request, env, ctx);
    if (res.status === 101 || res.webSocket) return res;
    const out = new Response(res.body, res);
    out.headers.set("x-robots-tag", "noindex, nofollow, noarchive, nosnippet");
    // HSTS, nosniff, Referrer-Policy and a base HTML CSP (@mtn/worker-security).
    return withSecurityHeaders(out);
  }
};

async function handleFetch(request, env, ctx) {
  {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/robots.txt") {
      return new Response("User-agent: *\nAllow: /\n", { headers: { "content-type": "text/plain; charset=utf-8" } });
    }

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
    if (session) await ensureItemColumns(env);

    // A bank's logo. The id must be a connection in the database, nothing else is read.
    const logoPath = /^\/api\/logo\/([\w-]{1,120})$/.exec(path);
    if (logoPath && request.method === "GET") {
      if (!session) return json({ error: "Not signed in" }, 401);
      const row = await env.DB.prepare("SELECT logo FROM plaid_items WHERE item_id = ?").bind(logoPath[1]).first().catch(() => null);
      if (!row || !isLogo(row.logo)) return new Response("Not found", { status: 404, headers: { "cache-control": "no-store" } });
      return serveStored(Uint8Array.from(atob(row.logo), (c) => c.charCodeAt(0)),
        { type: "image/png", filename: "logo.png", inline: true, cacheControl: "private, max-age=86400" });
    }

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
          const row = await env.DB.prepare("SELECT access_token, last_error FROM plaid_items WHERE item_id = ?")
            .bind(String(body.item_id)).first();
          if (!row) return json({ error: "Unknown item" }, 404);
          params.access_token = row.access_token;
          // The bank stopped sharing every account, so the person has to pick
          // them again. Decided from the stored error, never from the request.
          // https://plaid.com/docs/errors/item/#no_accounts
          if (row.last_error === "NO_ACCOUNTS") params.update = { account_selection_enabled: true };
          // Adding a product to an Item already linked. The bank asks for the
          // extra consent, the access_token still does not change.
          // https://plaid.com/docs/link/update-mode/#requesting-additional-consented-products
          if (body.investments) params.additional_consented_products = ["investments"];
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
        let institution = "plaid", look = null;
        try {
          look = await lookupInstitution(env, ex.access_token);
          institution = (look && look.name) || institution;
        } catch {
          // Name lookup is cosmetic. Keep the connection either way.
        }

        await env.DB.prepare(
          `INSERT INTO plaid_items (item_id, access_token, institution, added_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(item_id) DO UPDATE SET
             access_token=excluded.access_token, institution=excluded.institution`
        ).bind(ex.item_id, ex.access_token, institution, new Date().toISOString()).run();
        // After the connection is safe, and never a reason to lose it.
        if (look && (look.logo || look.color)) await saveLogo(env, ex.item_id, look).catch(() => {});

        return json({ ok: true, institution });
      } catch (err) {
        return plaidError(err);
      }
    }

    if (path === "/api/categories/custom" && request.method === "POST") {
      if (!session) return json({ error: "Not signed in" }, 401);
      const body = await request.json().catch(() => ({}));
      const label = String(body.label || "").trim().replace(/\s+/g, " ");
      if (!label || label.length > 40) return json({ error: "Give the category a name of up to 40 characters" }, 400);
      const existing = await listCustomCategories(env);
      if (existing.some((c) => c.label.toLowerCase() === label.toLowerCase())) {
        return json({ error: "You already have a category with that name" }, 409);
      }
      // A key that can never collide with the built-in ones, which are all caps words.
      const key = "C_" + crypto.randomUUID().replace(/-/g, "").slice(0, 10);
      const color = CUSTOM_COLORS[existing.length % CUSTOM_COLORS.length];
      const spending = body.spending === false ? 0 : 1;
      await env.DB.prepare(
        "INSERT INTO custom_categories (key, label, spending, color, created_at) VALUES (?, ?, ?, ?, ?)"
      ).bind(key, label, spending, color, new Date().toISOString()).run();
      return json({ ok: true, category: { key, label, spending: !!spending, color } });
    }

    if (path === "/api/categories/custom/delete" && request.method === "POST") {
      if (!session) return json({ error: "Not signed in" }, 401);
      const body = await request.json().catch(() => ({}));
      const key = String(body.key || "");
      if (!/^C_[a-f0-9]{10}$/.test(key)) return json({ error: "Unknown category" }, 400);
      await env.DB.prepare(CUSTOM_CATS_DDL).run();
      // Merchants set to it go back to the automatic category.
      const moved = await env.DB.prepare("DELETE FROM category_overrides WHERE category = ?").bind(key).run();
      await env.DB.prepare("DELETE FROM custom_categories WHERE key = ?").bind(key).run();
      return json({ ok: true, key, merchantsReset: (moved.meta && moved.meta.changes) || 0 });
    }

    if (path === "/api/category" && request.method === "POST") {
      if (!session) return json({ error: "Not signed in" }, 401);
      const body = await request.json().catch(() => ({}));
      const merchant = merchantKey(body.merchant).slice(0, 300);
      if (!merchant) return json({ error: "Missing merchant" }, 400);
      const category = body.category ? String(body.category) : null;
      if (category && !/^(C_[a-f0-9]{10}|[A-Z][A-Z_]{1,39})$/.test(category)) return json({ error: "Unknown category" }, 400);
      // Choices saved per installment, "Sofa (3/12)", give way to the one for the merchant.
      const saved = (await env.DB.prepare("SELECT merchant FROM category_overrides").all()).results || [];
      for (const r of saved) {
        if (r.merchant !== merchant && merchantKey(r.merchant) === merchant) {
          await env.DB.prepare("DELETE FROM category_overrides WHERE merchant = ?").bind(r.merchant).run();
        }
      }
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

    // Your own name for an account. An empty one goes back to the bank's name.
    if (path === "/api/nickname" && request.method === "POST") {
      if (!session) return json({ error: "Not signed in" }, 401);
      const body = await request.json().catch(() => ({}));
      const id = String(body.account_id || "");
      if (!id) return json({ error: "Missing account_id" }, 400);
      const nickname = String(body.nickname ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").trim().replace(/\s+/g, " ");
      if (nickname.length > NICKNAME_MAX) return json({ error: `A nickname has ${NICKNAME_MAX} characters at most` }, 400);
      if (!(await env.DB.prepare("SELECT 1 FROM accounts WHERE id = ?").bind(id).first())) return json({ error: "Unknown account" }, 404);
      await env.DB.prepare(NICKNAMES_DDL).run();
      if (nickname) {
        await env.DB.prepare(
          `INSERT INTO account_nicknames (account_id, nickname, updated_at) VALUES (?, ?, ?)
           ON CONFLICT(account_id) DO UPDATE SET nickname=excluded.nickname, updated_at=excluded.updated_at`
        ).bind(id, nickname, new Date().toISOString()).run();
      } else {
        await env.DB.prepare("DELETE FROM account_nicknames WHERE account_id = ?").bind(id).run();
      }
      return json({ ok: true, account_id: id, nickname: nickname || null });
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

      await env.DB.prepare(NICKNAMES_DDL).run();
      for (let i = 0; i < ids.length; i += 40) {
        const c = ids.slice(i, i + 40);
        const ph = c.map(() => "?").join(",");
        await env.DB.prepare(`DELETE FROM transactions WHERE account_id IN (${ph})`).bind(...c).run();
        await env.DB.prepare(`DELETE FROM accounts WHERE id IN (${ph})`).bind(...c).run();
        await env.DB.prepare(`DELETE FROM account_nicknames WHERE account_id IN (${ph})`).bind(...c).run();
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
}
