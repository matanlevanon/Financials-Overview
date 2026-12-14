/**
 * What goes out (Security_Baseline section 6). From Ledger R80 task 7.
 * - Spreadsheet cells: a text cell that starts with =, +, -, @, tab or CR gets a leading
 *   apostrophe. A plain number such as -120.50 stays a number. Fixed-spec legal files are exempt.
 * - publicError: a generic message with an error id. The detail goes to the log only.
 */
const FORMULA_START = /^[=+\-@\t\r]/;
const PLAIN_NUMBER = /^-?\d+(\.\d+)?$/;
export function safeCellText(value) {
    return FORMULA_START.test(value) && !PLAIN_NUMBER.test(value) ? `'${value}` : value;
}
/** One RFC 4180 CSV field: numbers as they are, text escaped against formulas and quoted when needed. */
export function csvCell(value) {
    if (value === null || value === undefined)
        return '';
    const s = typeof value === 'number' || typeof value === 'boolean' ? String(value) : safeCellText(value);
    return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}
/** One CSV line, without the line ending. */
export function csvRow(values) {
    return values.map(csvCell).join(',');
}
/** A whole CSV file with CRLF line endings. */
export function toCsv(rows) {
    return rows.map(csvRow).join('\r\n') + '\r\n';
}
/**
 * A message safe to show any caller. `expose` may return a message the app wrote for the user
 * (a validation text); anything else becomes a generic message with an id, and the detail is
 * logged with the same id.
 */
export function publicError(err, log = (line, detail) => console.error(line, detail), expose) {
    const errorId = crypto.randomUUID().slice(0, 8);
    const shown = expose?.(err);
    if (shown)
        return { message: shown, errorId };
    log(`error ${errorId}`, err instanceof Error ? `${err.name}: ${err.message}` : String(err));
    return { message: `Something went wrong. Error id ${errorId}.`, errorId };
}
/** A JSON error Response from publicError: `{ error: { code, message, errorId } }`. */
export function publicErrorResponse(err, options = {}) {
    const { message, errorId } = publicError(err, options.log, options.expose);
    return Response.json({ error: { code: options.code ?? 'internal_error', message, errorId } }, { status: options.status ?? 500 });
}
