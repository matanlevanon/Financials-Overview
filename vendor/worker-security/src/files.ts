import { toBytes } from './shared.js';

/**
 * Files people upload and files the Worker serves back (Security_Baseline section 1). From Ledger
 * R80 task 1.
 *
 * - The stored type comes from the first bytes and an allowlist, never from the browser.
 * - SVG, HTML and XML are refused as uploads and never served inline.
 * - serveStored sets a fixed type, nosniff, a sandbox CSP and `filename*=UTF-8''`.
 */

export const OOXML_TYPES = [
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation',
] as const;
export const OLE_TYPES = ['application/msword', 'application/vnd.ms-excel', 'application/vnd.ms-powerpoint'] as const;
export const TEXT_TYPES = ['text/plain', 'text/csv'] as const;

/** Types that can run script in a browser. Never accepted, never inline. */
export const ACTIVE_TYPES = new Set([
  'image/svg+xml',
  'text/html',
  'application/xhtml+xml',
  'text/xml',
  'application/xml',
  'text/javascript',
  'application/javascript',
]);

export type SniffedType =
  | 'image/png'
  | 'image/jpeg'
  | 'image/webp'
  | 'image/gif'
  | 'application/pdf'
  | 'application/zip'
  | 'application/x-ole-storage';

const starts = (b: Uint8Array, sig: number[], at = 0) => b.length >= at + sig.length && sig.every((v, i) => b[at + i] === v);

/** What the first bytes are. Office files show as their container: zip (docx, xlsx, pptx) or OLE (doc, xls). */
export function sniffType(input: ArrayBuffer | ArrayBufferView): SniffedType | null {
  const b = toBytes(input);
  if (starts(b, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return 'image/png';
  if (starts(b, [0xff, 0xd8, 0xff])) return 'image/jpeg';
  if (starts(b, [0x52, 0x49, 0x46, 0x46]) && starts(b, [0x57, 0x45, 0x42, 0x50], 8)) return 'image/webp';
  if (starts(b, [0x47, 0x49, 0x46, 0x38, 0x37, 0x61]) || starts(b, [0x47, 0x49, 0x46, 0x38, 0x39, 0x61])) return 'image/gif';
  if (starts(b, [0x25, 0x50, 0x44, 0x46, 0x2d])) return 'application/pdf';
  if (starts(b, [0x50, 0x4b, 0x03, 0x04]) || starts(b, [0x50, 0x4b, 0x05, 0x06])) return 'application/zip';
  if (starts(b, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) return 'application/x-ole-storage';
  return null;
}

export function baseType(type: string | null | undefined): string {
  const t = (type ?? '').split(';')[0]!.trim().toLowerCase();
  return t === 'image/jpg' ? 'image/jpeg' : t;
}

/** Text that a browser could read as markup: starts with `<` after whitespace or a BOM, or holds a NUL byte. */
function looksLikeMarkupOrBinary(b: Uint8Array): boolean {
  let i = b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf ? 3 : 0;
  while (i < b.length && (b[i] === 0x20 || b[i] === 0x09 || b[i] === 0x0a || b[i] === 0x0d)) i++;
  if (b[i] === 0x3c) return true;
  return b.subarray(0, 8192).includes(0);
}

export type UploadCheck = { ok: true; type: string } | { ok: false; reason: 'not_allowed' | 'active_content' | 'mismatch' | 'too_large' | 'empty' };

export interface AllowUploadOptions {
  /** Largest file accepted, in bytes. */
  maxBytes?: number;
}

/**
 * Whether an upload may be stored, and the type to store it under. The claimed type only picks
 * between formats that share a container (docx and xlsx are both zip). Everything else comes from
 * the bytes.
 */
export function allowUpload(
  input: ArrayBuffer | ArrayBufferView,
  claimedType: string | null | undefined,
  allowlist: readonly string[],
  options: AllowUploadOptions = {},
): UploadCheck {
  const bytes = toBytes(input);
  if (bytes.byteLength === 0) return { ok: false, reason: 'empty' };
  if (options.maxBytes !== undefined && bytes.byteLength > options.maxBytes) return { ok: false, reason: 'too_large' };
  const claimed = baseType(claimedType);
  if (ACTIVE_TYPES.has(claimed)) return { ok: false, reason: 'active_content' };
  const allowed = new Set(allowlist.map(baseType).filter((t) => !ACTIVE_TYPES.has(t)));
  const sniffed = sniffType(bytes);
  if (sniffed === 'application/zip') {
    if ((OOXML_TYPES as readonly string[]).includes(claimed) && allowed.has(claimed)) return { ok: true, type: claimed };
    return allowed.has('application/zip') ? { ok: true, type: 'application/zip' } : { ok: false, reason: 'not_allowed' };
  }
  if (sniffed === 'application/x-ole-storage') {
    return (OLE_TYPES as readonly string[]).includes(claimed) && allowed.has(claimed) ? { ok: true, type: claimed } : { ok: false, reason: 'not_allowed' };
  }
  if (sniffed) return allowed.has(sniffed) ? { ok: true, type: sniffed } : { ok: false, reason: 'not_allowed' };
  // No signature: plain text or CSV only, and never markup.
  if ((TEXT_TYPES as readonly string[]).includes(claimed) && allowed.has(claimed)) {
    return looksLikeMarkupOrBinary(bytes) ? { ok: false, reason: 'active_content' } : { ok: true, type: claimed };
  }
  return { ok: false, reason: allowed.has(claimed) ? 'mismatch' : 'not_allowed' };
}

/** The sandbox CSP every stored file carries, except a PDF shown inline (see serveStored). */
export const FILE_CSP = "sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'";

const INLINE_OK = new Set(['image/png', 'image/jpeg', 'image/webp', 'image/gif', 'application/pdf', 'text/plain']);

/** `inline; filename*=UTF-8''...` or `attachment; ...`. A name with nothing usable becomes "file". */
export function contentDisposition(kind: 'inline' | 'attachment', filename: string | null | undefined): string {
  const name = (filename ?? '').replace(/[\r\n"\\/]+/g, '_').trim() || 'file';
  return `${kind}; filename*=UTF-8''${encodeURIComponent(name)}`;
}

export interface ServeOptions {
  /** The type stored with the file. */
  type: string | null | undefined;
  filename?: string | null;
  /** Show in the browser. Only images, PDF and plain text show inline. Anything else downloads. */
  inline?: boolean;
  /** Defaults to `private, no-store`. */
  cacheControl?: string;
  status?: number;
  /**
   * Put the sandbox CSP on an inline PDF too. Off by default: browser PDF viewers don't load under
   * a sandbox CSP, and they run no script on the app's origin.
   */
  sandboxPdf?: boolean;
}

/** The headers for a stored file, for a route that builds its own Response. */
export function storedFileHeaders(options: ServeOptions): Headers {
  const type = baseType(options.type) || 'application/octet-stream';
  const servedAs = ACTIVE_TYPES.has(type) ? 'application/octet-stream' : type;
  const inline = options.inline === true && INLINE_OK.has(servedAs);
  const headers = new Headers();
  headers.set('Content-Type', servedAs);
  headers.set('X-Content-Type-Options', 'nosniff');
  if (!(servedAs === 'application/pdf' && inline && !options.sandboxPdf)) headers.set('Content-Security-Policy', FILE_CSP);
  headers.set('Content-Disposition', contentDisposition(inline ? 'inline' : 'attachment', options.filename));
  headers.set('Cache-Control', options.cacheControl ?? 'private, no-store');
  return headers;
}

/** A Response for stored bytes. SVG, HTML and XML always download as octet-stream. */
export function serveStored(body: BodyInit | null, options: ServeOptions): Response {
  return new Response(body, { status: options.status ?? 200, headers: storedFileHeaders(options) });
}
