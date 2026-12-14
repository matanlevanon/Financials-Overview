import { hex, readCapped, toBytes } from './shared.js';
import { hmacSha256, safeEqual, sha256Hex } from './tokens.js';

/**
 * What comes in from outside (Security_Baseline section 4). From Ledger R80 tasks 4 and 7.
 * - verifyWebhook: size cap, timestamp window and HMAC over `<timestamp>.<sha256 of body>`.
 * - senderVerified: was the mail really sent by an allowed domain, per Cloudflare Email Routing.
 * - zipFilter: an fflate filter that takes only named entries under a size cap.
 */

// ---------- Webhooks ----------

export interface WebhookOptions {
  /** Largest body accepted, in bytes. Default 1 MB. */
  maxBytes?: number;
  /** How far the signed timestamp may be from now, in seconds. Default 300. */
  toleranceSeconds?: number;
  /** Header with the hex HMAC. Default `x-signature`. */
  header?: string;
  /** Header with the Unix timestamp in seconds. Default `x-timestamp`. */
  timestampHeader?: string;
  /** Return false when this signature was seen before (replay). Store it with a TTL of 2 x tolerance. */
  seen?: (signature: string) => Promise<boolean> | boolean;
  now?: number;
}

export type WebhookResult = { ok: true; body: Uint8Array } | { ok: false; status: 400 | 401 | 413; reason: 'missing' | 'stale' | 'too_large' | 'bad_signature' | 'replay' };

/** The signature a sender computes: hex HMAC-SHA256 of `<timestamp>.<hex sha256 of body>`. */
export async function signWebhook(body: string | Uint8Array, secret: string, timestamp: number): Promise<string> {
  return hex(await hmacSha256(secret, `${timestamp}.${await sha256Hex(body)}`));
}

export async function verifyWebhook(request: Request, secret: string, options: WebhookOptions = {}): Promise<WebhookResult> {
  const maxBytes = options.maxBytes ?? 1024 * 1024;
  const tolerance = options.toleranceSeconds ?? 300;
  const sig = request.headers.get(options.header ?? 'x-signature')?.trim().toLowerCase();
  const tsText = request.headers.get(options.timestampHeader ?? 'x-timestamp')?.trim();
  if (!secret || !sig || !tsText || !/^\d{1,12}$/.test(tsText)) return { ok: false, status: 401, reason: 'missing' };
  const ts = Number(tsText);
  const now = Math.floor((options.now ?? Date.now()) / 1000);
  if (Math.abs(now - ts) > tolerance) return { ok: false, status: 401, reason: 'stale' };
  const declared = Number(request.headers.get('content-length') ?? '0');
  if (declared > maxBytes) return { ok: false, status: 413, reason: 'too_large' };
  const body = await readCapped(request.body, maxBytes);
  if (!body) return { ok: false, status: 413, reason: 'too_large' };
  const want = await signWebhook(body, secret, ts);
  if (!safeEqual(sig, want)) return { ok: false, status: 401, reason: 'bad_signature' };
  if (options.seen && (await options.seen(sig)) === false) return { ok: false, status: 401, reason: 'replay' };
  return { ok: true, body };
}

// ---------- Inbound mail (Cloudflare Email Routing) ----------

export const CLOUDFLARE_AUTHSERV_ID = 'mx.cloudflare.net';

export interface AuthResult {
  method: string;
  result: string;
  props: Record<string, string>;
}

export type SenderCheck = { verified: true; by: 'dkim' | 'spf' | 'dmarc'; domain: string } | { verified: false; reason: 'no_results' | 'other_authserv' | 'failed' | 'not_allowed' };

/** The header block of a raw message, unfolded, as [lowercase name, value] pairs in order. */
export function headerFields(raw: ArrayBuffer | Uint8Array | string): [string, string][] {
  const text = typeof raw === 'string' ? raw : new TextDecoder('latin1').decode(toBytes(raw));
  const end = text.search(/\r?\n\r?\n/);
  const block = end >= 0 ? text.slice(0, end) : text;
  const out: [string, string][] = [];
  for (const line of block.split(/\r?\n/)) {
    if (/^[ \t]/.test(line) && out.length > 0) {
      out[out.length - 1]![1] += ` ${line.trim()}`;
      continue;
    }
    const colon = line.indexOf(':');
    if (colon <= 0) continue;
    out.push([line.slice(0, colon).trim().toLowerCase(), line.slice(colon + 1).trim()]);
  }
  return out;
}

const stripComments = (value: string): string => {
  let out = '';
  let depth = 0;
  for (const ch of value) {
    if (ch === '(') depth++;
    else if (ch === ')') depth = Math.max(0, depth - 1);
    else if (depth === 0) out += ch;
  }
  return out;
};

/** RFC 8601: authserv-id, then `method=result prop=value ...` units separated by semicolons. */
export function parseAuthenticationResults(value: string): { authservId: string; results: AuthResult[] } {
  const parts = stripComments(value).split(';').map((p) => p.trim());
  const authservId = (parts.shift() ?? '').split(/\s+/)[0]!.toLowerCase();
  const results: AuthResult[] = [];
  for (const part of parts) {
    const tokens = part.split(/\s+/).filter(Boolean);
    const head = tokens.shift();
    if (!head || !head.includes('=')) continue;
    const [method, result] = head.split('=') as [string, string];
    const props: Record<string, string> = {};
    for (const t of tokens) {
      const eq = t.indexOf('=');
      if (eq > 0) props[t.slice(0, eq).toLowerCase()] = t.slice(eq + 1).replace(/^"|"$/g, '').toLowerCase();
    }
    results.push({ method: method.toLowerCase(), result: (result ?? '').toLowerCase(), props });
  }
  return { authservId, results };
}

export const domainOf = (value: string): string => {
  const v = value.trim().toLowerCase().replace(/^<|>$/g, '');
  return (v.includes('@') ? v.slice(v.lastIndexOf('@') + 1) : v).replace(/\.$/, '');
};

const aligned = (a: string, b: string): boolean => Boolean(a && b) && (a === b || a.endsWith(`.${b}`) || b.endsWith(`.${a}`));

/** The first Authentication-Results field of the raw message, when Cloudflare added it. */
export function cloudflareResults(raw: ArrayBuffer | Uint8Array | string): AuthResult[] | 'none' | 'other' {
  const field = headerFields(raw).find(([name]) => name === 'authentication-results');
  if (!field) return 'none';
  const parsed = parseAuthenticationResults(field[1]);
  if (parsed.authservId !== CLOUDFLARE_AUTHSERV_ID) return 'other';
  return parsed.results;
}

/** Does the envelope sender's domain pass, by Cloudflare's own results? */
export function checkSender(raw: ArrayBuffer | Uint8Array | string, envelopeFrom: string): SenderCheck {
  const results = cloudflareResults(raw);
  if (results === 'none') return { verified: false, reason: 'no_results' };
  if (results === 'other') return { verified: false, reason: 'other_authserv' };
  const domain = domainOf(envelopeFrom);
  if (!domain) return { verified: false, reason: 'failed' };
  for (const r of results) {
    if (r.result !== 'pass') continue;
    if (r.method === 'dkim' && aligned(domainOf(r.props['header.d'] ?? r.props['header.i'] ?? ''), domain)) return { verified: true, by: 'dkim', domain };
    // SPF for the MAIL FROM. A HELO-only result (smtp.helo) does not count.
    if (r.method === 'spf' && !r.props['smtp.helo'] && aligned(domainOf(r.props['smtp.mailfrom'] ?? envelopeFrom), domain)) return { verified: true, by: 'spf', domain };
    if (r.method === 'dmarc' && aligned(domainOf(r.props['header.from'] ?? ''), domain)) return { verified: true, by: 'dmarc', domain };
  }
  return { verified: false, reason: 'failed' };
}

/**
 * The message as an Email Worker gets it: `raw` is the full MIME (bytes or stream already read),
 * `from` the envelope sender. Verified only when Cloudflare's results pass for the sender's domain
 * and that domain (or a parent) is in `allowedDomains`. Pass an empty list to accept any verified sender.
 */
export function senderVerified(message: { raw: ArrayBuffer | Uint8Array | string; from: string }, allowedDomains: readonly string[]): SenderCheck {
  const domain = domainOf(message.from);
  if (allowedDomains.length && !allowedDomains.some((d) => domain === d.toLowerCase() || domain.endsWith(`.${d.toLowerCase()}`))) {
    return { verified: false, reason: 'not_allowed' };
  }
  return checkSender(message.raw, message.from);
}

// ---------- ZIP ----------

/** The entry info fflate passes to a filter. */
export interface ZipEntryInfo {
  name: string;
  size: number;
  originalSize: number;
  compression: number;
}

export interface ZipFilterOptions {
  /** Entry names to keep. A RegExp tests the full path; strings match the file name, case ignored. */
  names: RegExp | readonly string[];
  /** Largest uncompressed entry. */
  maxFileBytes: number;
  /** Largest uncompressed total over kept entries. */
  maxTotalBytes: number;
}

/**
 * For fflate's `unzipSync(bytes, { filter })`. fflate bounds the output to originalSize, so a
 * lying header can't inflate past the cap. Check `tooLarge()` after unzipping: when true, refuse
 * the file. Also cap the ZIP itself before unzipping.
 */
export function zipFilter(options: ZipFilterOptions): { filter: (file: ZipEntryInfo) => boolean; tooLarge: () => string | null } {
  let total = 0;
  let tooLarge: string | null = null;
  const wanted = (name: string): boolean => {
    if (options.names instanceof RegExp) return options.names.test(name);
    const base = name.slice(name.lastIndexOf('/') + 1).toLowerCase();
    return options.names.some((n) => n.toLowerCase() === base);
  };
  return {
    filter: (file) => {
      if (tooLarge || !wanted(file.name)) return false;
      if (file.originalSize > options.maxFileBytes || total + file.originalSize > options.maxTotalBytes) {
        tooLarge = file.name;
        return false;
      }
      total += file.originalSize;
      return true;
    },
    tooLarge: () => tooLarge,
  };
}
