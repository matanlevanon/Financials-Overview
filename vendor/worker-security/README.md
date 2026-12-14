# @mtn/worker-security

The shared security kit for MTN's Cloudflare Workers. It holds the code that `Files/Security_Baseline.md` asks every app to have, so no app writes it again. The code comes from Ledger run R80 (14 Dec 2026), copied, adapted and tested again here.

No runtime dependencies. Hono is an optional peer: every helper has a plain `Request`/`Response` form, and the middleware takes any context with `c.req.raw` and `c.res`.

| Module | Import | What it does |
|---|---|---|
| headers | `@mtn/worker-security/headers` | HSTS, nosniff, Referrer-Policy, CSP for pages and apps |
| files | `@mtn/worker-security/files` | Upload checks by content, safe headers for stored files |
| attempts | `@mtn/worker-security/attempts` | Atomic attempt counters, cooldowns, daily caps in D1 |
| tokens | `@mtn/worker-security/tokens` | Random tokens, sha256, constant-time compare, signed links |
| inbound | `@mtn/worker-security/inbound` | Webhook signatures, verified mail senders, ZIP limits |
| output | `@mtn/worker-security/output` | CSV and spreadsheet cells, public error messages |
| rate-limit | `@mtn/worker-security/rate-limit` | Workers Rate Limiting binding or a D1 window |
| pdf | `@mtn/worker-security/pdf` | Lock down a puppeteer page before it renders a PDF |

Everything is also exported from `@mtn/worker-security`.

## Install

An app inside MTN Planning:

```json
"@mtn/worker-security": "file:../worker-security"
```

Use the right number of `../` for the app's depth. Then `npm install`.

An app built by Cloudflare Workers Builds from git, or one in another repo, gets a copy:

```
node "<MTN Planning>/worker-security/scripts/sync-to.mjs" "<app folder>"
```

This writes `<app folder>/vendor/worker-security` (dist, src, package.json, README) and replaces what was there. In the app's package.json:

```json
"@mtn/worker-security": "file:./vendor/worker-security"
```

Commit the copy in the app's repo, so its build never reaches outside it. After the kit changes, run the script again and commit again. Never edit the vendored copy. Edit the kit here and sync.

Apps load `dist/`: ES modules with type declarations, built from `src/` by `npm run build`. They work in wrangler, Vite and plain Node tests alike. A TypeScript app reads the declarations, which need TypeScript 5.7 or later unless the app has `skipLibCheck`.

## headers

```ts
import { securityHeaders, withSecurityHeaders, buildCsp, cspForHtml } from '@mtn/worker-security/headers';

app.use('*', securityHeaders());                       // Hono
return withSecurityHeaders(response);                  // plain Worker
app.use('*', securityHeaders({ htmlCsp: buildCsp({ extra: { 'connect-src': ['https://api.example.com'] } }) }));
```

- Every response gets `Strict-Transport-Security`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: strict-origin-when-cross-origin`, unless the app set them.
- HTML gets a CSP when it has none. The default, `WORKER_PAGE_CSP`, stops framing, plugins and base-tag tricks and allows inline scripts. It fits small Worker pages.
- An app (a SPA, a site) should pass a full CSP. `DEFAULT_APP_CSP` is the Ledger's. `cspForHtml(html)` adds a `sha256` hash for each inline script, so `'unsafe-inline'` is not needed.
- Static assets served by Workers Static Assets skip the Worker. Put the same headers in `public/_headers` for them.
- Before committing a CSP, run the built app with the console open and fix every violation.
- 101 responses (WebSockets) pass through untouched.

## files

```ts
import { allowUpload, serveStored } from '@mtn/worker-security/files';

const check = allowUpload(bytes, file.type, ['image/png', 'image/jpeg', 'application/pdf'], { maxBytes: 10 * 1024 * 1024 });
if (!check.ok) return c.json({ error: check.reason }, 400);
await env.BUCKET.put(key, bytes, { httpMetadata: { contentType: check.type } });

return serveStored(object.body, { type: object.httpMetadata?.contentType, filename, inline: true });
```

- `allowUpload` trusts the bytes, not the claimed type. It knows PNG, JPEG, WebP, GIF, PDF, ZIP (and Office files inside) and old Office files.
- SVG, HTML, XHTML, XML and JavaScript are refused always, even when the allowlist names them. Text and CSV are refused when they start with `<` or hold a NUL byte.
- `serveStored` sends active types as `application/octet-stream` attachments. Inline is for images, PDF and plain text only. Every stored file gets `nosniff` and a sandbox CSP (`FILE_CSP`).
- Inline PDFs get no sandbox CSP by default, because browser PDF viewers don't load under one. Pass `sandboxPdf: true` when the PDF can be a download instead. Better still, serve user files from a separate domain.
- File names go out as `filename*=UTF-8''...`, so Hebrew names survive.

## attempts

```ts
import { attemptTable, bumpAttempt, limitTable, insertWithLimits } from '@mtn/worker-security/attempts';

const CODES = attemptTable({ table: 'login_codes', where: 'used_at IS NULL' });
const n = await bumpAttempt(env.DB, CODES, codeId, 5);
if (n === null) return locked();          // used up, used, or no such row
if (!safeEqual(given, stored)) return wrong();

const SENDS = limitTable({ table: 'login_codes', subject: 'email' });
const r = await insertWithLimits(env.DB, SENDS, email, { code_hash }, { cooldownSeconds: 60, dailyMax: 10 });
if (!r.inserted) return tooMany(r.reason);
```

- Count the attempt first, in one `UPDATE ... WHERE attempts < max RETURNING`, then compare. Twenty parallel wrong guesses get five tries, not twenty.
- `insertWithLimits` checks the cooldown and the daily cap inside the `INSERT ... SELECT`, so two parallel sends can't both pass. The table needs an integer `id` primary key and an ISO time column (`created_at` by default).
- Table and column names go through an allowlist (letters, digits, underscores). Never build them from request input. The `where` text is fixed SQL from the app's code.

## tokens

```ts
import { randomToken, sha256Hex, safeEqual, signLink, verifyLink } from '@mtn/worker-security/tokens';

const token = randomToken();                       // 256 bits, base64url
await env.DB.prepare('INSERT INTO sessions (token_hash, ...) VALUES (?, ...)').bind(await sha256Hex(token)).run();

const link = await signLink({ purpose: 'share-pdf', subject: docId, exp: Math.floor(Date.now() / 1000) + 7 * 86400 }, env.LINK_SECRET);
const payload = await verifyLink(link, env.LINK_SECRET, 'share-pdf');
```

- Store only the hash of a token. Compare secrets with `safeEqual`.
- A signed link carries a purpose and an expiry. A link made for one purpose fails for another. Add `v` and bump it in the database to revoke every link for one subject.
- The secret lives in a Worker secret. `signLink` throws without one, and `verifyLink` returns null.

## inbound

### Webhooks

```ts
const r = await verifyWebhook(c.req.raw, env.WEBHOOK_SECRET, { maxBytes: 256 * 1024, seen: (sig) => notSeenBefore(sig) });
if (!r.ok) return c.json({ error: r.reason }, r.status);
const event = JSON.parse(new TextDecoder().decode(r.body));
```

- The sender signs `<unix seconds>.<hex sha256 of body>` with HMAC-SHA256 and sends `x-signature` and `x-timestamp`. `signWebhook` makes the same signature for a sender or a test.
- Checks run cheapest first: headers, timestamp within 300 seconds, Content-Length, a capped read, then the HMAC. The body is never read past `maxBytes`.
- `seen` is the replay check. Keep each signature for twice the tolerance, in KV or D1.
- A provider with its own scheme (Stripe, Paddle, GitHub) keeps its own verifier. Use `safeEqual` and `readCapped` in it.

### Mail through Cloudflare Email Routing

```ts
async email(message, env) {
  const raw = await new Response(message.raw).arrayBuffer();
  const check = senderVerified({ raw, from: message.from }, ['vendor.example']);
  if (!check.verified) return; // drop it, or keep it as unverified
}
```

What Cloudflare passes to the Worker, from Ledger R80 (source: https://developers.cloudflare.com/email-routing/email-workers/runtime-api/, read 14 Dec 2026):

- Cloudflare checks SPF, DKIM and DMARC as the receiving MX, then puts one `Authentication-Results: mx.cloudflare.net; ...` field at the top of the raw message before the Worker sees it.
- Read only the FIRST such field, from the raw MIME. Never read `message.headers`: Headers joins repeated fields, so a sender could add a field of their own below Cloudflare's.
- Only authserv-id `mx.cloudflare.net` counts. Anything else reads as no result.
- A pass needs an aligned result on the sender's domain: DKIM `header.d`, SPF `smtp.mailfrom` (a `smtp.helo` result does not count), or DMARC `header.from`. Aligned means the same domain, or one a subdomain of the other.
- The format comes from the docs. Real headers are visible in Cloudflare, Email, Email Routing, Activity log. [VERIFY] against a real message before relying on DMARC alone.
- A gateway that forwards the raw message as Cloudflare received it keeps the field, so the same check works behind it.
- `allowedDomains` limits which senders count at all. Pass an empty list to accept any verified sender.

### ZIP files

```ts
import { unzipSync } from 'fflate';
if (zipBytes.byteLength > 20 * 1024 * 1024) return tooLarge();
const z = zipFilter({ names: /(INI|BKMVDATA)\.TXT$/i, maxFileBytes: 50 * 1024 * 1024, maxTotalBytes: 100 * 1024 * 1024 });
const files = unzipSync(zipBytes, { filter: z.filter });
if (z.tooLarge()) return tooLarge();
```

- The filter takes only named entries and refuses one whose stated size, or the running total, passes the cap. fflate bounds its output to the stated size, so a lying header can't inflate past it.
- Cap the ZIP itself before unzipping.

## output

```ts
import { csvRow, toCsv, safeCellText, publicError, publicErrorResponse } from '@mtn/worker-security/output';

const csv = toCsv([['Name', 'Amount'], ...rows.map((r) => [r.name, r.amount])]);
app.onError((err) => publicErrorResponse(err, { expose: (e) => (e instanceof ValidationError ? e.message : null) }));
```

- A text cell that starts with `=`, `+`, `-`, `@`, tab or CR gets a leading apostrophe, so a spreadsheet shows it as text. A plain number such as `-120.50` stays a number. Use `safeCellText` for XLSX text cells too.
- Fixed-format legal files (a tax authority's spec) are exempt. Their format wins.
- `publicError` gives `Something went wrong. Error id 1a2b3c4d.` and logs the detail with the same id. The caller never sees a stack, a SQL error or a file path. `expose` lets messages the app wrote for users through.

## rate-limit

```ts
// wrangler.toml
// [[ratelimits]]
// name = "LOGIN_LIMIT"
// namespace_id = "1001"
// simple = { limit = 10, period = 60 }

app.use('/auth/*', rateLimit((c) => ({ binding: c.env.LOGIN_LIMIT, key: `login:${email}` })));
const r = await checkRateLimit({ db: env.DB, key: `code:${email}`, limit: 5, periodSeconds: 3600 });
```

Which one to use (Rate Limiting binding docs, https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/, read 14 Dec 2026):

| Need | Use |
|---|---|
| Broad abuse limit on sign-in pages, public forms, API bursts. Period of 10 or 60 seconds | The binding. No D1 write. Counts are approximate and per Cloudflare location |
| A count that must hold: codes per address per day, anything past 60 seconds | D1 window (`checkRateLimit` with `db`). One write per request. Run `RATE_LIMIT_TABLE_SQL` in a migration and `pruneRateLimits` on a schedule |
| One counter that must never go over (guesses on one code) | `bumpAttempt` in attempts, or a Durable Object |

- Key on an account, an address or a token. An IP alone blocks shared networks and misses rotating ones.
- The binding's `namespace_id` is an integer, as a string, unique within the account.
- Without a binding or a table, an app can add a Cloudflare WAF rate-limiting rule in the dashboard instead.

## pdf

```ts
const page = await browser.newPage();
await lockDownPage(page);
await page.setContent(html, { waitUntil: 'load' });
await page.evaluate('document.fonts.ready.then(() => true)');
```

- Turns page scripts off and aborts every request that is not `data:` or `about:blank`. Text a user typed can't fetch a URL or run code while the PDF is made.
- Put fonts, logos and signatures in the HTML as data URIs. Use `waitUntil: 'load'`, not `networkidle0`.
- `page.evaluate` still runs through DevTools with page scripts off. The Ledger checked 24 renders before and after: same pages, same text, same print.

## Work on the kit

```
cd "<MTN Planning>/worker-security"
npm install
npm run typecheck
npm run build
npm test
```

Commit `dist/` with every change to `src/`. A test fails when `dist/` is behind `src/`.

Tests run in Node with a fake D1 over `node:sqlite`. Every export has a test, including the R80 cases: parallel wrong guesses, SVG refused, forged sender dropped, formula cells escaped, zip bomb filtered.
