import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';

import { ENTRY_PASS_MAX_LIFETIME_SECONDS, entryPassKeyId, readEntryPass } from './entry-pass';

const SECRET = 'test-secret-shared-with-the-pass-issuer';
const ENVELOPE_ID = 'envelope_abcdefghijklmnop';
const RECIPIENT_ID = 42;
const NOW = new Date('2026-11-27T10:00:00Z');
const NONCE = Buffer.from('000102030405060708090a0b0c0d0e0f', 'hex').toString('base64url');

/**
 * What the sender does: this instance never issues a pass, it only reads one.
 */
const issue = (
  overrides: Partial<Record<'version' | 'keyId' | 'envelopeId' | 'recipientId' | 'expiresAt' | 'nonce', string>> = {},
  secret = SECRET,
) => {
  const body = [
    overrides.version ?? 'lp1',
    overrides.keyId ?? entryPassKeyId(secret),
    overrides.envelopeId ?? ENVELOPE_ID,
    overrides.recipientId ?? String(RECIPIENT_ID),
    overrides.expiresAt ?? String(Math.floor(NOW.getTime() / 1000) + 30 * 60),
    overrides.nonce ?? NONCE,
  ].join('.');

  return `${body}.${crypto.createHmac('sha256', secret).update(body).digest('base64url')}`;
};

const read = (pass: string | null | undefined, overrides: Partial<Parameters<typeof readEntryPass>[0]> = {}) =>
  readEntryPass({ secret: SECRET, pass, envelopeId: ENVELOPE_ID, recipientId: RECIPIENT_ID, now: NOW, ...overrides });

describe('readEntryPass', () => {
  it('reads the interop vector the sender is tested against', () => {
    // Pinned as a literal: the sender (another codebase, another language)
    // replays this exact string. If it changes here, it must change there.
    const vector =
      'lp1.8d74bb22.envelope_abcdefghijklmnop.42.1795775400.AAECAwQFBgcICQoLDA0ODw.dSNvK7hu4ZtsYkFVN7Jah4bi7krw5XDdUCq7FbTWZcU';

    expect(issue()).toBe(vector);
    expect(read(vector)).toBe(NONCE);
  });

  it('returns the nonce of a pass issued for this recipient of this envelope', () => {
    expect(read(issue())).toBe(NONCE);
  });

  it('refuses everything when the secret is not configured', () => {
    expect(read(issue(), { secret: undefined })).toBeNull();
    expect(read(issue(), { secret: '' })).toBeNull();
  });

  it('refuses an absent, empty or oversized pass', () => {
    expect(read(undefined)).toBeNull();
    expect(read(null)).toBeNull();
    expect(read('')).toBeNull();
    expect(read(`${issue()}${'A'.repeat(600)}`)).toBeNull();
  });

  it('refuses a pass issued for another envelope or another recipient', () => {
    expect(read(issue({ envelopeId: 'envelope_someoneelses' }))).toBeNull();
    expect(read(issue({ recipientId: '43' }))).toBeNull();
    expect(read(issue(), { envelopeId: 'envelope_someoneelses' })).toBeNull();
    expect(read(issue(), { recipientId: 43 })).toBeNull();
  });

  it('refuses a pass once it has expired, to the second', () => {
    const expiresAt = Math.floor(NOW.getTime() / 1000) + 30 * 60;

    expect(read(issue(), { now: new Date((expiresAt - 1) * 1000) })).toBe(NONCE);
    expect(read(issue(), { now: new Date(expiresAt * 1000) })).toBeNull();
    expect(read(issue(), { now: new Date((expiresAt + 3600) * 1000) })).toBeNull();
  });

  it('refuses a pass that claims to live longer than this instance allows', () => {
    const nowSeconds = Math.floor(NOW.getTime() / 1000);

    expect(read(issue({ expiresAt: String(nowSeconds + ENTRY_PASS_MAX_LIFETIME_SECONDS) }))).toBe(NONCE);
    expect(read(issue({ expiresAt: String(nowSeconds + ENTRY_PASS_MAX_LIFETIME_SECONDS + 1) }))).toBeNull();
  });

  it('refuses a pass whose claims were altered after it was issued', () => {
    const [version, keyId, , recipientId, expiresAt, nonce, mac] = issue().split('.');

    expect(read([version, keyId, 'envelope_someoneelses', recipientId, expiresAt, nonce, mac].join('.'))).toBeNull();
    expect(
      read([version, keyId, ENVELOPE_ID, recipientId, String(Number(expiresAt) + 60), nonce, mac].join('.')),
    ).toBeNull();
  });

  it('refuses a pass authenticated with another secret, under either key id', () => {
    const forged = issue({}, 'not-the-shared-secret');

    expect(read(forged)).toBeNull();
    // The forger copies the right key id: the MAC still does not hold.
    expect(read(issue({ keyId: entryPassKeyId(SECRET) }, 'not-the-shared-secret'))).toBeNull();
  });

  it('refuses a MAC that only decodes to the right bytes', () => {
    const pass = issue();

    // base64url decoders ignore trailing garbage: the text must match.
    expect(read(`${pass}=`)).toBeNull();
    expect(read(`${pass}!`)).toBeNull();
  });

  it('refuses another version, a malformed expiry or a malformed nonce', () => {
    expect(read(issue({ version: 'lp2' }))).toBeNull();
    expect(read(issue({ version: 'v1' }))).toBeNull();
    expect(read(issue({ expiresAt: '-1' }))).toBeNull();
    expect(read(issue({ expiresAt: '1e12' }))).toBeNull();
    expect(read(issue({ expiresAt: '01795775400' }))).toBeNull();
    expect(read(issue({ nonce: 'short' }))).toBeNull();
    expect(read(issue({ nonce: 'has spaces in it!!' }))).toBeNull();
  });

  it('refuses a pass with the wrong number of parts', () => {
    expect(read(issue().split('.').slice(0, 6).join('.'))).toBeNull();
    expect(read(`${issue()}.extra`)).toBeNull();
    expect(read('lp1')).toBeNull();
  });
});
