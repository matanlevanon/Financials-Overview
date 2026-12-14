/**
 * PDF rendering with Browser Rendering or puppeteer (Security_Baseline section 6). From Ledger R80 task 7.
 *
 * Text a user typed ends up in the HTML. Turn page scripts off and refuse every request that is
 * not data: or about:blank, so that text can't fetch a URL or run code while the PDF is made.
 * Put fonts, logos and images in the HTML as data URIs. page.evaluate still works through
 * DevTools with page scripts off, so `document.fonts.ready` can still be awaited.
 */

export interface InterceptedRequest {
  url(): string;
  continue(): Promise<void> | void;
  abort(): Promise<void> | void;
}

/** The part of a puppeteer Page this needs. */
export interface LockablePage {
  setJavaScriptEnabled(enabled: boolean): Promise<void>;
  setRequestInterception(enabled: boolean): Promise<void>;
  on(event: 'request', handler: (req: InterceptedRequest) => void): unknown;
}

export function allowedPdfRequest(url: string): boolean {
  return url.startsWith('data:') || url === 'about:blank';
}

/** Call before page.setContent. Use waitUntil 'load', not 'networkidle0'. */
export async function lockDownPage(page: LockablePage, onBlocked?: (url: string) => void): Promise<void> {
  await page.setJavaScriptEnabled(false);
  await page.setRequestInterception(true);
  page.on('request', (req) => {
    const url = req.url();
    if (allowedPdfRequest(url)) void req.continue();
    else {
      onBlocked?.(url);
      void req.abort();
    }
  });
}
