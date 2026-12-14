/**
 * Files people upload and files the Worker serves back (Security_Baseline section 1). From Ledger
 * R80 task 1.
 *
 * - The stored type comes from the first bytes and an allowlist, never from the browser.
 * - SVG, HTML and XML are refused as uploads and never served inline.
 * - serveStored sets a fixed type, nosniff, a sandbox CSP and `filename*=UTF-8''`.
 */
export declare const OOXML_TYPES: readonly ["application/vnd.openxmlformats-officedocument.wordprocessingml.document", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "application/vnd.openxmlformats-officedocument.presentationml.presentation"];
export declare const OLE_TYPES: readonly ["application/msword", "application/vnd.ms-excel", "application/vnd.ms-powerpoint"];
export declare const TEXT_TYPES: readonly ["text/plain", "text/csv"];
/** Types that can run script in a browser. Never accepted, never inline. */
export declare const ACTIVE_TYPES: Set<string>;
export type SniffedType = 'image/png' | 'image/jpeg' | 'image/webp' | 'image/gif' | 'application/pdf' | 'application/zip' | 'application/x-ole-storage';
/** What the first bytes are. Office files show as their container: zip (docx, xlsx, pptx) or OLE (doc, xls). */
export declare function sniffType(input: ArrayBuffer | ArrayBufferView): SniffedType | null;
export declare function baseType(type: string | null | undefined): string;
export type UploadCheck = {
    ok: true;
    type: string;
} | {
    ok: false;
    reason: 'not_allowed' | 'active_content' | 'mismatch' | 'too_large' | 'empty';
};
export interface AllowUploadOptions {
    /** Largest file accepted, in bytes. */
    maxBytes?: number;
}
/**
 * Whether an upload may be stored, and the type to store it under. The claimed type only picks
 * between formats that share a container (docx and xlsx are both zip). Everything else comes from
 * the bytes.
 */
export declare function allowUpload(input: ArrayBuffer | ArrayBufferView, claimedType: string | null | undefined, allowlist: readonly string[], options?: AllowUploadOptions): UploadCheck;
/** The sandbox CSP every stored file carries, except a PDF shown inline (see serveStored). */
export declare const FILE_CSP = "sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'";
/** `inline; filename*=UTF-8''...` or `attachment; ...`. A name with nothing usable becomes "file". */
export declare function contentDisposition(kind: 'inline' | 'attachment', filename: string | null | undefined): string;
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
export declare function storedFileHeaders(options: ServeOptions): Headers;
/** A Response for stored bytes. SVG, HTML and XML always download as octet-stream. */
export declare function serveStored(body: BodyInit | null, options: ServeOptions): Response;
