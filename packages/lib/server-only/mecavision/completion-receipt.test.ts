import crypto from 'crypto';
import { describe, expect, it } from 'vitest';

import { buildCompletionReceipt, completionReceiptKeyId } from './completion-receipt';

const SECRET = 'test-secret-shared-with-the-redirect-target';
const ORIGIN = 'https://accord.example.com';

const options = {
  secret: SECRET,
  allowedOrigin: ORIGIN,
  envelopeId: 'envelope_abcdefghijklmnop',
  recipientId: 42,
  redirectUrl: 'https://accord.example.com/some-page-token',
  now: new Date('2026-11-26T10:00:00Z'),
  nonce: Buffer.from('000102030405060708090a0b0c0d0e0f', 'hex'),
};

describe('buildCompletionReceipt', () => {
  it('builds the documented format, authenticated with the shared secret', () => {
    const receipt = buildCompletionReceipt(options);

    expect(receipt).toBeDefined();

    const parts = (receipt ?? '').split('.');

    expect(parts).toHaveLength(7);

    const [version, keyId, envelopeId, recipientId, issuedAt, nonce, mac] = parts;

    expect(version).toBe('v1');
    expect(keyId).toBe(completionReceiptKeyId(SECRET));
    expect(keyId).toHaveLength(8);
    expect(envelopeId).toBe('envelope_abcdefghijklmnop');
    expect(recipientId).toBe('42');
    expect(issuedAt).toBe('1795687200');
    expect(nonce).toBe('AAECAwQFBgcICQoLDA0ODw');

    const body = parts.slice(0, 6).join('.');

    expect(mac).toBe(crypto.createHmac('sha256', SECRET).update(body).digest('base64url'));
  });

  // Interoperability vector: the portal's verifier is tested against this exact
  // string (scapino-portal, tests of `completion_receipt.py`). Changing the format
  // without changing the version breaks every deployed verifier.
  it('matches the vector shared with the verifier', () => {
    expect(buildCompletionReceipt(options)).toBe(
      'v1.b34d0920.envelope_abcdefghijklmnop.42.1795687200.AAECAwQFBgcICQoLDA0ODw.RsCJK2xzEqEBH3C4r1nkSzN7p2HeFMCYyUVuO1aQ_Kg',
    );
  });

  it('draws a fresh nonce for each receipt', () => {
    const { nonce: _nonce, ...withoutNonce } = options;

    expect(buildCompletionReceipt(withoutNonce)).not.toBe(buildCompletionReceipt(withoutNonce));
  });

  it('issues nothing without a secret or without an allowed origin', () => {
    expect(buildCompletionReceipt({ ...options, secret: undefined })).toBeUndefined();
    expect(buildCompletionReceipt({ ...options, secret: '' })).toBeUndefined();
    expect(buildCompletionReceipt({ ...options, allowedOrigin: undefined })).toBeUndefined();
    expect(buildCompletionReceipt({ ...options, allowedOrigin: '' })).toBeUndefined();
  });

  it('issues nothing when the envelope does not redirect', () => {
    expect(buildCompletionReceipt({ ...options, redirectUrl: null })).toBeUndefined();
    expect(buildCompletionReceipt({ ...options, redirectUrl: '' })).toBeUndefined();
  });

  it('never sends a receipt to another origin', () => {
    const elsewhere = [
      'https://evil.example.com/page',
      'https://accord.example.com.evil.test/page',
      'http://accord.example.com/page',
      'https://accord.example.com:8443/page',
      'https://sub.accord.example.com/page',
      'javascript:alert(1)',
      'data:text/html,hello',
      'not a url',
    ];

    for (const redirectUrl of elsewhere) {
      expect(buildCompletionReceipt({ ...options, redirectUrl })).toBeUndefined();
    }
  });

  it('accepts any path, query or trailing slash on the allowed origin', () => {
    expect(buildCompletionReceipt({ ...options, allowedOrigin: 'https://accord.example.com/' })).toBeDefined();
    expect(buildCompletionReceipt({ ...options, redirectUrl: 'https://accord.example.com/a/b?c=d' })).toBeDefined();
  });

  it('issues nothing for identifiers that would make the receipt ambiguous', () => {
    expect(buildCompletionReceipt({ ...options, envelopeId: 'envelope.with.dots' })).toBeUndefined();
    expect(buildCompletionReceipt({ ...options, recipientId: Number.NaN })).toBeUndefined();
  });
});
