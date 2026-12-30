// node --test test/dashboard.test.mjs
process.env.TZ = "America/New_York";
import { test, mock } from "node:test";
import assert from "node:assert/strict";
import { makeApp, withFetch } from "./app.mjs";
import { openPage, tick } from "./dom.mjs";
import { NOW, TOKEN_MARKER } from "./demo.mjs";

mock.timers.enable({ apis: ["Date"], now: NOW });
const open = async (app = makeApp()) => openPage(await app.html("/"), { now: NOW,
  fetch: (url, init = {}) => app.call(url, { method: init.method, body: init.body && JSON.parse(init.body) }) });
const set = (app, account_id, nickname) => app.json("/api/nickname", { method: "POST", body: { account_id, nickname } });
const row = (p, id) => p.document.querySelector(`[data-acct="${id}"]`);

test("the dashboard renders, and no page carries an access token", async () => {
  const app = makeApp(), p = await open(app);
  assert.match(p.$("hero").textContent, /^\$\d/);
  assert.match(p.$("health").textContent, /Last good sync/);
  for (const path of ["/", "/link", "/api/link/list"]) assert.ok(!(await app.html(path)).includes(TOKEN_MARKER), path);
});

test("the menu holds every action, and each dialog opens", async () => {
  const p = await open();
  assert.deepEqual(p.$("menu").querySelectorAll("button,a").map((b) => b.textContent.trim()),
    ["Link a bank", "Credit limits", "Account nicknames", "Categories", "Alerts", "Light theme", "Sign out"]);
  for (const [btn, dlg] of [["limits", "limmodal"], ["nicks-btn", "nickmodal"], ["cats-btn", "catmodal"], ["rules-btn", "rulemodal"]]) {
    p.$(btn).click(); await tick(10);
    assert.equal(p.$(dlg).open, true, dlg);
    p.key("Escape", p.$(dlg)); assert.equal(p.$(dlg).open, false, dlg);
  }
});

test("periods, Compare, filters and search all draw", async () => {
  const p = await open();
  for (const key of ["7d", "month", "30d", "6m", "year"]) {
    p.document.querySelector(`[data-period="${key}"]`).click();
    assert.doesNotMatch(p.$("kpis").textContent + p.$("cats").textContent, /NaN|undefined/, key);
  }
  p.document.querySelector('[data-period="30d"]').click(); p.$("cmpbtn").click();
  assert.match(p.$("pnote").textContent, / vs /);
  row(p, "plat").click();
  assert.match(p.$("filterbar").textContent, /Platinum Card/);
  p.input(p.$("txsearch"), "delta");
  assert.match(p.$("capTx").textContent, /match/);
});

test("a bank with two currencies is one row in dollars, with a sub-row per account", async () => {
  const p = await open();
  assert.match(row(p, "wusd").textContent, /Wise\$2,830/);
  assert.match(p.document.querySelector('.sub[data-acct="weur"]').textContent, /^EUR€920\.00\$1,000$/);
});

test("a currency with no rate stays out of the total and says so", async () => {
  const app = makeApp();
  app.DB.raw.exec("DELETE FROM fx_rates");
  const p = await open(app);
  assert.match(row(p, "wusd").textContent, /\$1,830/);
  assert.match(p.$("stripfoot").textContent, /EUR, which has no exchange rate/);
});

test("a nickname replaces the bank's name, keeps the last four digits, and an empty one gives it back", async () => {
  const app = makeApp(), p = await open(app);
  p.$("nicks-btn").click();
  p.input(p.document.querySelector('[data-nick="plat"]'), " Travel  card ");
  p.input(p.document.querySelector('[data-nick="weur"]'), "Hosting");
  p.$("nicksave").click(); await tick(20);
  assert.equal(p.$("nickmodal").open, false);
  assert.match(row(p, "plat").textContent, /Travel card.*··0021/);
  assert.match((await open(app)).$("txwrap").textContent, /Travel card/);
  assert.match(p.document.querySelector('.sub[data-acct="weur"]').textContent, /Hosting · EUR/);
  await set(app, "plat", "");
  assert.match(row(await open(app), "plat").textContent, /Platinum Card/);
});

test("the nickname route refuses no session, an unknown account and a long name, and markup stays text", async () => {
  const app = makeApp(), post = async (body, signedIn = true) => (await app.call("/api/nickname", { method: "POST", body, signedIn })).status;
  assert.equal(await post({ account_id: "chk", nickname: "x" }, false), 401);
  assert.equal(await post({ account_id: "nobody", nickname: "x" }), 404);
  assert.equal(await post({ account_id: "chk", nickname: "x".repeat(41) }), 400);
  await set(app, "chk", "<img src=x onerror=1>");
  const p = await open(app); p.$("nicks-btn").click();
  assert.equal(p.document.querySelectorAll('img[src="x"]').length, 0);
});

test("an alert rule saves, and its minimum is in dollars", async () => {
  const app = makeApp();
  assert.equal((await app.json("/api/rules", { method: "POST", body: { name: "Big", direction: "out", min_amount: 24 } })).ok, true);
  assert.equal((await app.json("/api/rules")).rules[0].min_amount, 24);
  const p = await open(app);
  const m = (amount, currency) => p.eval(`ruleMatches({min_amount:24},{amount:${amount},currency:"${currency}",date:"2026-12-01"},null,FX_RATES)`);
  assert.equal(m(-22.5, "EUR"), true); assert.equal(m(-22.5, "USD"), false);
});

test("a sync on a database from the first schema adds the missing columns, stores rates and keeps nicknames", async () => {
  const app = makeApp();
  app.DB.raw.exec("DROP TABLE fx_rates; DROP TABLE custom_categories; ALTER TABLE plaid_items DROP COLUMN last_error; ALTER TABLE plaid_items DROP COLUMN logo; ALTER TABLE plaid_items DROP COLUMN brand_color; DELETE FROM plaid_items WHERE item_id <> 'cap'");
  // A fresh copy of the module, the way a new isolate starts.
  const { default: worker } = await import("../worker.js?fresh");
  const { sessionCookie } = await import("./app.mjs");
  await set(app, "chk", "Bills");
  const { result } = await withFetch((url) => {
    if (url.endsWith("/accounts/balance/get")) return { body: { accounts: [{ account_id: "chk", name: "360 Checking", type: "depository", subtype: "checking", balances: { current: 99, iso_currency_code: "USD" } }] } };
    if (url.endsWith("/transactions/get")) return { body: { transactions: [], total_transactions: 0 } };
    if (url.includes("frankfurter")) return { body: { rates: { EUR: 0.5, GBP: 0.8 } } };
  }, async () => (await worker.fetch(new Request("https://fin.example/sync/run", { method: "POST", headers: { cookie: sessionCookie() } }), app.env, { waitUntil() {} })).json());
  assert.equal(result.ok, true); assert.equal(result.accounts, 1);
  assert.deepEqual(app.DB.raw.prepare("SELECT pair, rate FROM fx_rates").all().map((r) => ({ ...r })), [{ pair: "USD_EUR", rate: 0.5 }]);
  assert.equal(app.DB.raw.prepare("SELECT last_error FROM plaid_items").get().last_error, null);
  assert.match(row(await open(app), "chk").textContent, /Bills.*\$99/);
});

test("every signed-in route refuses a missing session", async () => {
  const app = makeApp();
  assert.equal((await app.call("/link", { signedIn: false })).status, 302);
  assert.equal((await app.call("/api/logo/cap", { signedIn: false })).status, 401);
  for (const path of ["/api/link/list", "/api/rules"]) assert.equal((await app.call(path, { signedIn: false })).status, 401, path);
  for (const path of ["link/token", "link/exchange", "link/remove", "categories/custom", "categories/custom/delete", "category", "rules", "rules/toggle", "rules/delete", "rules/test", "limit", "nickname"]) {
    assert.equal((await app.call("/api/" + path, { method: "POST", body: {}, signedIn: false })).status, 401, path);
  }
  assert.equal((await app.call("/sync/run", { method: "POST", signedIn: false })).status, 401);
  assert.ok(!(await (await app.call("/", { signedIn: false })).text()).includes("360 Checking"));
});

test("accounts and cards sort by amount or by bank, and the choice survives a reload", async () => {
  const app = makeApp(), storage = {};
  // Chase now holds the largest and the smallest card.
  app.DB.raw.exec("UPDATE accounts SET balance = 9000 WHERE id = 'saph'");
  const html = await app.html("/"), p = openPage(html, { now: NOW, storage });
  const cards = (q) => q.$("cards").querySelectorAll(".acct").map((r) => r.dataset.acct);
  assert.deepEqual(cards(p), ["saph", "plat", "vx", "free"]);
  p.document.querySelector('[data-sort="bank"]').click();
  for (const q of [p, openPage(html, { now: NOW, storage })]) assert.deepEqual(cards(q), ["plat", "vx", "saph", "free"]);
  p.document.querySelector('[data-sort="amount"]').click();
  assert.deepEqual(cards(p), ["saph", "plat", "vx", "free"]);
});
