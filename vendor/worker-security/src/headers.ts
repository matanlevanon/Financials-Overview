import type { MiddlewareLike } from './shared.js';

/**
 * Security headers on every response (Security_Baseline section 2). From Ledger R80 task 2.
 *
 * - Every response: HSTS, nosniff and a referrer policy.
 * - App HTML: a CSP built here, with a sha256 hash for each inline script.
 * - Other HTML the Worker renders: no framing, no plugins, no base change.
 */

export const BASE_SECURITY_HEADERS: Readonly<Record<string, string>> = {
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
};

/** For HTML the Worker builds with inline styles and scripts of its own. */
export const WORKER_PAGE_CSP = "frame-ancestors 'none'; object-src 'none'; base-uri 'self'";

export type CspDirectives = Record<string, string[]>;

/** The app CSP the Ledger ships. Sources only from the app's own origin. */
export const DEFAULT_APP_CSP: Readonly<CspDirectives> = {
  'default-src': ["'self'"],
  'script-src': ["'self'"],
  'style-src': ["'self'", "'unsafe-inline'"],
  'img-src': ["'self'", 'data:', 'blob:'],
  'font-src': ["'self'", 'data:'],
  'connect-src': ["'self'"],
  'worker-src': ["'self'", 'blob:'],
  'frame-src': ["'self'", 'blob:'],
  'manifest-src': ["'self'"],
  'frame-ancestors': ["'none'"],
  'object-src': ["'none'"],
  'base-uri': ["'self'"],
  'form-action': ["'self'"],
};

export interface CspOptions {
  /** Extra sources per directive, added to the defaults. For example { 'connect-src': ['https://api.example.com'] }. */
  extra?: CspDirectives;
  /** Inline script hashes, "sha256-..." without quotes. */
  scriptHashes?: readonly string[];
  /** Replace the defaults entirely. */
  base?: CspDirectives;
}

/** A CSP string from the defaults, the extra sources and the script hashes. */
export function buildCsp(options: CspOptions = {}): string {
  const policy: CspDirectives = {};
  for (const [name, values] of Object.entries(options.base ?? DEFAULT_APP_CSP)) policy[name] = [...values];
  for (const [name, values] of Object.entries(options.extra ?? {})) policy[name] = [...new Set([...(policy[name] ?? []), ...values])];
  if (options.scriptHashes?.length) policy['script-src'] = [...(policy['script-src'] ?? ["'self'"]), ...options.scriptHashes.map((h) => `'${h}'`)];
  return Object.entries(policy)
    .map(([name, values]) => (values.length ? `${name} ${values.join(' ')}` : name))
    .join('; ');
}

/** The inline <script> bodies of a page: scripts with no src attribute and some content. */
export function inlineScripts(html: string): string[] {
  const out: string[] = [];
  const re = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  for (let m = re.exec(html); m; m = re.exec(html)) {
    if (/\ssrc\s*=/i.test(m[1] ?? '')) continue;
    if ((m[2] ?? '').length > 0) out.push(m[2]!);
  }
  return out;
}

export async function sha256Base64(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  let binary = '';
  for (const b of new Uint8Array(digest)) binary += String.fromCharCode(b);
  return btoa(binary);
}

/** The CSP for one HTML page, hashing each inline script in it. */
export async function cspForHtml(html: string, options: Omit<CspOptions, 'scriptHashes'> = {}): Promise<string> {
  const hashes = await Promise.all(inlineScripts(html).map(async (s) => `sha256-${await sha256Base64(s)}`));
  return buildCsp({ ...options, scriptHashes: hashes });
}

export interface SecurityHeaderOptions {
  /** The CSP for HTML responses that have none. Defaults to WORKER_PAGE_CSP. */
  htmlCsp?: string;
}

/**
 * A copy of the response with the base headers, and a CSP on HTML that has none. Headers the
 * response already set win. A 101 (WebSocket) response is returned as is.
 */
export function withSecurityHeaders(response: Response, options: SecurityHeaderOptions = {}): Response {
  if (response.status === 101) return response;
  const res = new Response(response.body, response);
  for (const [name, value] of Object.entries(BASE_SECURITY_HEADERS)) if (!res.headers.has(name)) res.headers.set(name, value);
  if ((res.headers.get('content-type') ?? '').includes('text/html') && !res.headers.has('Content-Security-Policy')) {
    res.headers.set('Content-Security-Policy', options.htmlCsp ?? WORKER_PAGE_CSP);
  }
  return res;
}

/** Hono middleware: withSecurityHeaders on every response. Register it first. */
export function securityHeaders(options: SecurityHeaderOptions = {}): MiddlewareLike {
  return async (c, next) => {
    await next();
    const res = withSecurityHeaders(c.res, options);
    if (res === c.res) return;
    // Hono merges headers into a set response, so clear it before setting the new one.
    c.res = undefined as unknown as Response;
    c.res = res;
  };
}
