# Finance Overview

A self-hosted dashboard for your own bank accounts. You deploy your own copy. Your financial data stays inside your Cloudflare account and reaches nobody else.

**[See the landing page](https://matanlevanon.github.io/Financials-Overview/)**

![Dashboard](docs/dashboard.png)

## What this is

One page showing every account you own. Net worth, balances, credit cards, loans, spending by category, top merchants, recurring charges, investment holdings, and a transaction list you search and filter by clicking.

The totals sit in one strip on top. Spending, recurring charges, merchants and transactions fill the main column, with accounts and holdings beside it. On a phone everything stacks into one column under a fixed top bar. The Menu holds the actions and a light/dark switch that remembers your choice.

Everything runs on Cloudflare's free tier. A daily cron job pulls fresh data from your banks through Plaid, writes to a private D1 database, and the dashboard reads from there. Sign-in uses Google, restricted to an email allowlist you control.

All screenshots on this page use demo data.

## What this is not

- Not a hosted service. There is no account to sign up for. You run your own instance.
- Not a budgeting app. No envelopes, goals, or forecasts.
- Not affiliated with Plaid or any bank.
- Not for non-technical users. Setup needs a Cloudflare account, a Plaid developer account, and a Google OAuth client. Budget an hour.

## Screenshots

Every account, category and merchant row is a filter. Filters combine, so one card plus one category shows only that spending on that card. The chips at the top show what is on, and each block clears on its own.

![Two filters active, one card and one category](docs/filtered.png)

Pick a period: 7 days, this month, 30 days, 6 months or this year. **Compare** puts each figure next to the same number of days before it. Balances are always today's.

Sort accounts and cards by amount or by bank. The page remembers your choice.

Give any account or card a nickname. It replaces the bank's name across the page and in Slack alerts, next to the last 4 digits. Leave it blank to go back to the bank's name.

![The account nicknames dialog](docs/nicknames.png)

Plaid guesses a category for each merchant and sometimes gets it wrong. Set the category once, from the dialog or from the transaction itself, and every transaction from that merchant follows, past and future. Add your own categories when none of the built-in ones fit.

![The categories dialog](docs/categories.png)

Some issuers do not report a credit line through Plaid. Enter yours and utilisation calculates against your figure.

![Credit limits](docs/limits.png)

Alert rules post to Slack when a new transaction matches. Match on money in or out, account, currency, minimum amount, category and merchant text. Each rule can post to its own channel, and the dialog shows how many of your last 90 days of transactions would have matched before you save.

![The alerts dialog with three rules](docs/alerts.png)

![A new rule with the 90-day match preview](docs/alerts-form.png)

Sign-in is restricted to the email addresses you allowlist.

<img src="docs/login.png" alt="Sign in" width="520">

On a phone the columns stack into one, and Sync now and the menu stay on top. The menu holds Link a bank, Credit limits, Account nicknames, Categories, Alerts and the light/dark switch. Recurring, merchants and holdings open as sheets. Tap targets are sized for a thumb and the text reads without zooming. Same data, same filters.

<p>
  <img src="docs/mobile.png" alt="Mobile layout in dark mode" width="250">
  <img src="docs/mobile-menu.png" alt="Mobile menu open" width="250">
  <img src="docs/mobile-light.png" alt="Mobile layout in light mode" width="250">
</p>

## What you need

| Requirement | Notes |
|---|---|
| Cloudflare account | Free tier covers Workers, D1, and cron triggers |
| Plaid account | Trial plan, free, 10 linked institutions |
| Google Cloud project | For an OAuth 2.0 Web client, free |
| Node and Wrangler | To deploy |

Plaid's Trial plan is open to developers in the US and Canada, with no business registration and no contract. Approval is usually automatic. Moving from Trial to a paid Production plan is a one-way change you do not need for personal use.

## Cost

Zero at this scale. Cloudflare Workers, D1, and cron triggers sit inside the free tier for one user. Plaid's Trial plan is free for 10 institutions.

## Quick start

Full walkthrough in [SETUP.md](SETUP.md). Short version:

```bash
git clone https://github.com/matanlevanon/Financials-Overview.git
cd Financials-Overview

wrangler d1 create finance-overview
# paste the printed database_id into wrangler.toml
wrangler d1 execute finance-overview --remote --file=schema.sql

wrangler secret put PLAID_CLIENT_ID
wrangler secret put PLAID_SECRET
wrangler secret put SESSION_SECRET
wrangler secret put GOOGLE_LOGIN_CLIENT_ID
wrangler secret put GOOGLE_LOGIN_CLIENT_SECRET
wrangler secret put ALLOWED_EMAILS

wrangler deploy
```

Open the deployed URL, sign in, and click Link a bank. Plaid Link runs in the browser and handles two-factor prompts. Your bank credentials go to Plaid and never touch this app.

## Try it with demo data

No accounts and no Cloudflare login needed. Node 22.13 or newer:

```bash
node test/serve.mjs
```

Open the address it prints. Every figure is invented. Syncing and linking are off.

## Updating an existing copy

Pull and run `wrangler deploy`. The Worker adds the tables and columns it needs on first use, so there is no database step. If your `wrangler.toml` has your own `database_id` in it, keep that and add the `[assets]` block from this one, or the fonts do not load.

The minimum amount on an alert rule is now in dollars. Before, it was compared in the transaction's own currency.

## Investment holdings

Brokerage accounts break out position by position, with value, share of the portfolio, and gain against cost basis.

Consent is granted per product when you link, so a bank linked before you asked for investments returns a balance and no positions. The Holdings panel says so rather than hiding itself. Open **Link a bank**, press **Add investments** on that connection, walk through the consent, then press **Sync now**. Anything you link from now on asks for it up front.

Not every institution offers the investments product. When one declines, the sync status line names the institution and the reason.

## How the numbers are calculated

Most of the work here went into not showing confident numbers that are wrong. The decisions worth knowing:

**Net worth subtracts card debt and loans.** A credit card balance is money you owe. Summing every account balance into one figure adds your debt to your assets. The headline nets them.

**Card payments are excluded from spending.** Paying a card off appears twice in Plaid data, once leaving the bank account and once arriving at the card. Counted as spending, one monthly payment cycle dwarfs real purchases. Transfers are tagged and stripped from every spending calculation.

**Refunds lower spending in the month they arrive.** Money back in a spending category counts against it. Income and uncategorised deposits never do.

**Totals are in dollars.** Balances in another currency are converted at the European Central Bank's daily rate and shown next to the bank's own figure. A currency with no rate stays out of every total, and the page says so.

**Old balances are marked.** A balance older than 36 hours carries its age, and a banner names each bank that stopped syncing, since when, and how to fix it.

**Utilisation ignores cards with unknown limits.** Some issuers report a credit line, some do not. Substituting the balance, or any other stand-in, invents a denominator. Cards without a known limit are left out of the percentage and reported separately, so you see what the number excludes.

**Alert rules only look forward.** A sync re-sends the last `SYNC_DAYS` of transactions every time. A new rule therefore only matches transactions dated from three days before you created it, or the first sync after saving would post months of history. Each rule fires once per transaction, and a post Slack rejects is retried on the next sync.

**Pending transactions are replaced, not duplicated.** When a pending charge posts, Plaid issues a new transaction ID and points `pending_transaction_id` at the old one. Ignore that and both copies survive, so every pending purchase counts twice. The sync deletes the superseded row.

## Security

- Your data lives in your own Cloudflare D1 database.
- Bank credentials go directly to Plaid. This app never sees them.
- The dashboard requires Google sign-in, limited to `ALLOWED_EMAILS`.
- Session cookies are HMAC signed, HttpOnly, Secure, SameSite=Lax.
- Plaid access tokens are stored in D1 rather than as Worker secrets, because they are created at runtime when you link a bank and a running Worker cannot write its own secrets. Anyone with access to your Cloudflare account can read them. Treat Cloudflare account access as read access to your linked accounts.
- No analytics, no telemetry, no third-party scripts beyond Plaid Link. The fonts are served by your own Worker.
- Exchange rates come from frankfurter.app, with open.er-api.com as the fallback. Nothing about your accounts is sent.

Review the code before you deploy it. This handles your bank data.

## Known limits

- Single user per deployment. No multi-tenant mode.
- Plaid Trial caps you at 10 linked institutions. Removing one does not free a slot.
- US and Canadian banks only, through Plaid.
- Totals are in dollars only. A bank that holds several currencies shows one row in dollars, with a line per account in its own money.
- Bank logos come from Plaid. A bank Plaid has no logo for shows its initials.
- Capital One does not report credit limits or available credit through Plaid. Enter those in the Credit limits dialog.
- Chase and Capital One are OAuth institutions and need `PLAID_REDIRECT_URI`. Chase also requires a security questionnaire before granting OAuth access, and approval takes time.
- Transaction history is limited to `SYNC_DAYS`, default 180.
- Recurring charges need a few months of history before they show anything useful.
- An optional OpenFinance path exists in `worker.js`, dormant unless `OPENFINANCE_API_KEY` is set. Plaid is the supported provider.

## Files

| File | Purpose |
|---|---|
| `worker.js` | The whole application. Routes, sync, alerts, dashboard. |
| `schema.sql` | D1 tables. Run once. |
| `wrangler.toml` | Worker config, D1 binding, cron schedule. |
| `public/` | The Inter font and its licence. Cloudflare serves it without calling the Worker. |
| `vendor/` | Security helpers: headers, constant-time compare, safe error messages. |
| `test/` | Demo data, a local demo server and the tests. Run them with `node --test test/dashboard.test.mjs`. |
| `favicon.svg` | Icon, served from `/favicon.svg`. |
| `SETUP.md` | Step by step setup. |
| `docs/` | Landing page and screenshots. Published with GitHub Pages. |

## Licence

MIT. See [LICENSE](LICENSE). The Inter font in `public/fonts` is under the SIL Open Font License, included next to it.
