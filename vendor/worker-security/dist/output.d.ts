/**
 * What goes out (Security_Baseline section 6). From Ledger R80 task 7.
 * - Spreadsheet cells: a text cell that starts with =, +, -, @, tab or CR gets a leading
 *   apostrophe. A plain number such as -120.50 stays a number. Fixed-spec legal files are exempt.
 * - publicError: a generic message with an error id. The detail goes to the log only.
 */
export declare function safeCellText(value: string): string;
/** One RFC 4180 CSV field: numbers as they are, text escaped against formulas and quoted when needed. */
export declare function csvCell(value: string | number | boolean | null | undefined): string;
/** One CSV line, without the line ending. */
export declare function csvRow(values: readonly (string | number | boolean | null | undefined)[]): string;
/** A whole CSV file with CRLF line endings. */
export declare function toCsv(rows: readonly (readonly (string | number | boolean | null | undefined)[])[]): string;
export interface PublicError {
    message: string;
    errorId: string;
}
export type ErrorLog = (line: string, detail: string) => void;
/**
 * A message safe to show any caller. `expose` may return a message the app wrote for the user
 * (a validation text); anything else becomes a generic message with an id, and the detail is
 * logged with the same id.
 */
export declare function publicError(err: unknown, log?: ErrorLog, expose?: (err: unknown) => string | null | undefined): PublicError;
/** A JSON error Response from publicError: `{ error: { code, message, errorId } }`. */
export declare function publicErrorResponse(err: unknown, options?: {
    status?: number;
    code?: string;
    log?: ErrorLog;
    expose?: (err: unknown) => string | null | undefined;
}): Response;
