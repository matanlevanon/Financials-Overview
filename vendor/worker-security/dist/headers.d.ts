import type { MiddlewareLike } from './shared.js';
/**
 * Security headers on every response (Security_Baseline section 2). From Ledger R80 task 2.
 *
 * - Every response: HSTS, nosniff and a referrer policy.
 * - App HTML: a CSP built here, with a sha256 hash for each inline script.
 * - Other HTML the Worker renders: no framing, no plugins, no base change.
 */
export declare const BASE_SECURITY_HEADERS: Readonly<Record<string, string>>;
/** For HTML the Worker builds with inline styles and scripts of its own. */
export declare const WORKER_PAGE_CSP = "frame-ancestors 'none'; object-src 'none'; base-uri 'self'";
export type CspDirectives = Record<string, string[]>;
/** The app CSP the Ledger ships. Sources only from the app's own origin. */
export declare const DEFAULT_APP_CSP: Readonly<CspDirectives>;
export interface CspOptions {
    /** Extra sources per directive, added to the defaults. For example { 'connect-src': ['https://api.example.com'] }. */
    extra?: CspDirectives;
    /** Inline script hashes, "sha256-..." without quotes. */
    scriptHashes?: readonly string[];
    /** Replace the defaults entirely. */
    base?: CspDirectives;
}
/** A CSP string from the defaults, the extra sources and the script hashes. */
export declare function buildCsp(options?: CspOptions): string;
/** The inline <script> bodies of a page: scripts with no src attribute and some content. */
export declare function inlineScripts(html: string): string[];
export declare function sha256Base64(text: string): Promise<string>;
/** The CSP for one HTML page, hashing each inline script in it. */
export declare function cspForHtml(html: string, options?: Omit<CspOptions, 'scriptHashes'>): Promise<string>;
export interface SecurityHeaderOptions {
    /** The CSP for HTML responses that have none. Defaults to WORKER_PAGE_CSP. */
    htmlCsp?: string;
}
/**
 * A copy of the response with the base headers, and a CSP on HTML that has none. Headers the
 * response already set win. A 101 (WebSocket) response is returned as is.
 */
export declare function withSecurityHeaders(response: Response, options?: SecurityHeaderOptions): Response;
/** Hono middleware: withSecurityHeaders on every response. Register it first. */
export declare function securityHeaders(options?: SecurityHeaderOptions): MiddlewareLike;
