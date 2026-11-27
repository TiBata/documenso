/**
 * Mecavision fork — the entry pass as it reaches the signing page.
 *
 * The sender sends the browser to `…/sign/<token>#lp=<pass>`. A URL fragment
 * is never sent to a server: not in the request, not in a log, not in the
 * Referer. The page reads it, keeps it in memory only, and removes it from the
 * address bar. See `server-only/mecavision/entry-pass.ts` for what a pass is.
 */

export const ENTRY_PASS_FRAGMENT_KEY = 'lp';

const ENTRY_PASS_MAX_LENGTH = 512;
const ENTRY_PASS_ALPHABET = /^[A-Za-z0-9._-]+$/;

/**
 * The pass carried by a URL fragment (`#lp=…`, with or without the hash sign),
 * or `null`. Only its shape is checked here: the server is the judge.
 */
export const entryPassFromFragment = (fragment: string): string | null => {
  const value = new URLSearchParams(fragment.startsWith('#') ? fragment.slice(1) : fragment).get(
    ENTRY_PASS_FRAGMENT_KEY,
  );

  if (!value || value.length > ENTRY_PASS_MAX_LENGTH || !ENTRY_PASS_ALPHABET.test(value)) {
    return null;
  }

  return value;
};

/**
 * The same fragment without the pass — whatever else it carried is kept.
 * An empty string when nothing is left.
 */
export const fragmentWithoutEntryPass = (fragment: string): string => {
  const params = new URLSearchParams(fragment.startsWith('#') ? fragment.slice(1) : fragment);

  params.delete(ENTRY_PASS_FRAGMENT_KEY);

  const rest = params.toString();

  return rest ? `#${rest}` : '';
};
