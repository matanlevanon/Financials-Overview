// Demo data for the tests and the local demo server. Every balance, account and
// transaction here is invented.
const DAY = 86400000;
export const TOKEN_MARKER = "access-token-marker-NEVER-ON-A-PAGE";
export const NOW = Date.parse("2026-12-15T09:31:00.000Z");
const iso = (ms) => new Date(ms).toISOString();

export function seed(DB, now = NOW) {
  const db = DB.raw, fresh = iso(now - 3 * 3600000);
  const day = (n) => iso(now - n * DAY).slice(0, 10);

  const item = db.prepare("INSERT INTO plaid_items (item_id, access_token, institution, added_at, brand_color) VALUES (?,?,?,?,?)");
  for (const [id, name, color] of [["cap", "Capital One", "#004977"], ["amx", "American Express", "#006fcf"], ["chs", "Chase", "#117aca"],
    ["etr", "E*TRADE", "#6633cc"], ["wse", "Wise", "#2f6f3e"]]) item.run(id, `${TOKEN_MARKER}-${id}`, name, iso(now - 200 * DAY), color);

  const acct = db.prepare(`INSERT INTO accounts (id, item_id, source, name, type, currency, balance, credit_limit, updated_at) VALUES (?,?,?,?,?,?,?,?,?)`);
  const A = (id, itemId, src, name, type, bal, limit = null, cur = "USD") => acct.run(id, itemId, src, name, type, cur, bal, limit, fresh);
  A("chk", "cap", "Capital One", "360 Checking ··8871", "checking", 12480);
  A("sav", "cap", "Capital One", "High Yield Savings ··3390", "savings", 41221);
  A("wusd", "wse", "Wise", "Wise USD", "checking", 1830);
  A("weur", "wse", "Wise", "Wise EUR", "checking", 920, null, "EUR");
  A("brk", "etr", "E*TRADE", "Individual Brokerage ··0934", "brokerage", 18140);
  A("vx", "cap", "Capital One", "Venture X ··1234", "credit card", 2150);
  A("plat", "amx", "American Express", "Platinum Card ··0021", "credit card", 4822, 50000);
  A("saph", "chs", "Chase", "Sapphire Reserve ··9902", "credit card", 1290, 11100);
  A("free", "chs", "Chase", "Freedom Unlimited ··4410", "credit card", 641, 7800);
  db.prepare("INSERT INTO fx_rates (pair, rate, fetched_at) VALUES ('USD_EUR', 0.92, ?)").run(fresh);

  const hold = db.prepare("INSERT INTO holdings (id, account_id, ticker, name, type, quantity, cost_basis, value, currency, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)");
  for (const [t, name, cost, value] of [["VOO", "Vanguard S&P 500 ETF", 6100, 7420], ["AAPL", "Apple Inc.", 3400, 4121], ["MSFT", "Microsoft Corporation", 2900, 3181],
    ["NVDA", "NVIDIA Corporation", 1500, 2010], ["BND", "Vanguard Total Bond Market ETF", 760, 820], ["TSLA", "Tesla Inc.", 700, 588]]) {
    hold.run("brk:" + t, "brk", t, name, "equity", 10, cost, value, "USD", fresh);
  }

  const tx = db.prepare("INSERT INTO transactions (id, account_id, date, name, amount, currency, category, pending, synced_at) VALUES (?,?,?,?,?,?,?,?,?)");
  let n = 0;
  const T = (account, ago, name, amount, category, pending = 0, cur = "USD") => tx.run(`tx-${++n}`, account, day(ago), name, amount, cur, category, pending, fresh);
  const shops = [["Delta Air Lines", "TRAVEL", 310, "plat"], ["Trader Joe's", "FOOD_AND_DRINK", 84, "saph"], ["Uber", "TRANSPORTATION", 19, "free"],
    ["Whole Foods", "FOOD_AND_DRINK", 61, "plat"], ["Apple", "GENERAL_MERCHANDISE", 129, "vx"], ["CVS Pharmacy", "MEDICAL", 38, "free"],
    ["IKEA", "HOME_IMPROVEMENT", 212, "vx"], ["Shell", "TRANSPORTATION", 57, "vx"], ["Hilton Hotels", "TRAVEL", 268, "saph"],
    ["Sweetgreen", "FOOD_AND_DRINK", 17, "free"], ["Amazon", "GENERAL_MERCHANDISE", 46, "saph"], ["Steam", "ENTERTAINMENT", 30, "vx"], ["Warby Parker", "PERSONAL_CARE", 95, "plat"]];
  // Same rows every run: no random numbers.
  for (let i = 0; i < 390; i++) {
    const [name, cat, base, acctId] = shops[(i * 5 + (i >> 3)) % shops.length];
    T(acctId, i % 178, name, -(base * (0.55 + ((i * 37) % 90) / 100)).toFixed(2), cat, i % 178 === 0 && i < 178 ? 1 : 0);
  }
  for (let m = 0; m < 6; m++) {
    const at = 3 + m * 30;
    T("saph", at, "Netflix", -15.49, "ENTERTAINMENT");
    T("vx", at + 1, "Spotify", -11.99, "ENTERTAINMENT");
    T("chk", at + 2, "Equinox", -185, "PERSONAL_CARE");
    T("chk", at + 4, "Con Edison", -(118 + m * 3), "RENT_AND_UTILITIES");
    T("chk", at + 6, "Acme Corp Payroll", 6400, "INCOME");
    T("sav", at + 8, "AMEX EPAYMENT ACH PMT", -2211.19, "LOAN_PAYMENTS");
    T("plat", at + 8, "AMEX EPAYMENT ACH PMT", 2211.19, "LOAN_PAYMENTS");
    T("weur", at + 9, "Hetzner Online", -22.5, "GENERAL_SERVICES", 0, "EUR");
  }
}
