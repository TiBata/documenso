import crypto from 'node:crypto';

import { env } from '../../utils/env';

/**
 * Mecavision fork — entry pass.
 *
 * An envelope whose recipient access requires `TWO_FACTOR_AUTH` asks for the
 * e-mailed code when the recipient completes signing. The sender (the portal
 * that created the envelope) may already have authenticated this recipient by
 * other means — a passkey assertion on its own domain — just before sending the
 * browser to the signing page.
 *
 * The entry pass is how the sender says so: a short-lived statement,
 * authenticated with a secret shared with the sender, that THIS recipient of
 * THIS envelope was authenticated. A valid pass stands in for the e-mailed code
 * at completion, and only there. It grants nothing else: the envelope stays
 * armed, the code remains available, and the completion still needs the
 * signing token.
 *
 * A pass can only ever be spent once: it is bound to one recipient of one
 * envelope, and that recipient completes once (`ALREADY_SIGNED` afterwards).
 * This instance therefore keeps no state about passes.
 *
 * Format (dot separated, no dots inside any part), the mirror image of the
 * completion receipt:
 *
 *   lp1 . keyId . envelopeId . recipientId . expiresAt . nonce . mac
 *
 * - keyId: first 8 hex chars of sha256(secret), so a rotated secret is refused
 *   by its name rather than by a MAC mismatch.
 * - expiresAt: unix seconds. A pass that claims to live longer than
 *   `ENTRY_PASS_MAX_LIFETIME_SECONDS` from now is refused whatever its MAC: the
 *   issuer's lifetime is a fraction of that, and a pass valid for days would be
 *   an issuer defect this instance must not honour.
 * - nonce: random, base64url. It is what the audit log quotes, so that the
 *   sender's own record of the authentication can be matched to this event.
 * - mac: HMAC-SHA256(secret, everything before the last dot), base64url.
 *
 * Without the secret this fork behaves exactly like upstream: every pass is
 * refused, and a refused pass is treated as an absent one.
 */

const ENTRY_PASS_VERSION = 'lp1';
const ENTRY_PASS_KEY_ID_LENGTH = 8;
const ENTRY_PASS_MAX_LENGTH = 512;
const ENTRY_PASS_NONCE_PATTERN = /^[A-Za-z0-9_-]{16,64}$/;
const ENTRY_PASS_EXPIRY_PATTERN = /^[1-9][0-9]{0,11}$/;

export const ENTRY_PASS_MAX_LIFETIME_SECONDS = 60 * 60;

export type ReadEntryPassOptions = {
  /** Secret shared with the sender. */
  secret: string | undefined;
  pass: string | null | undefined;
  envelopeId: string;
  recipientId: number;
  /** Injectable for tests. */
  now?: Date;
};

export const entryPassKeyId = (secret: string) =>
  crypto.createHash('sha256').update(secret).digest('hex').slice(0, ENTRY_PASS_KEY_ID_LENGTH);

/**
 * Pure verifier: the nonce of a pass that is valid for this recipient of this
 * envelope right now, or `null`. Never throws.
 */
export const readEntryPass = ({ secret, pass, envelopeId, recipientId, now }: ReadEntryPassOptions): string | null => {
  if (!secret || !pass || pass.length > ENTRY_PASS_MAX_LENGTH) {
    return null;
  }

  const parts = pass.split('.');

  if (parts.length !== 7) {
    return null;
  }

  const [version, keyId, passEnvelopeId, passRecipientId, expiresAt, nonce, mac] = parts;

  if (version !== ENTRY_PASS_VERSION || keyId !== entryPassKeyId(secret)) {
    return null;
  }

  const expectedMac = crypto.createHmac('sha256', secret).update(parts.slice(0, 6).join('.')).digest('base64url');

  // Compared as text, in constant time: a base64url decoder is lenient, and a
  // MAC that merely DECODES to the right bytes is not the one that was issued.
  const givenMacBytes = Buffer.from(mac, 'utf8');
  const expectedMacBytes = Buffer.from(expectedMac, 'utf8');

  if (givenMacBytes.length !== expectedMacBytes.length || !crypto.timingSafeEqual(givenMacBytes, expectedMacBytes)) {
    return null;
  }

  // Only once the MAC holds are the claims worth reading.
  if (passEnvelopeId !== envelopeId || passRecipientId !== String(recipientId)) {
    return null;
  }

  if (!ENTRY_PASS_EXPIRY_PATTERN.test(expiresAt) || !ENTRY_PASS_NONCE_PATTERN.test(nonce)) {
    return null;
  }

  const nowSeconds = Math.floor((now ?? new Date()).getTime() / 1000);
  const expiresAtSeconds = Number(expiresAt);

  if (nowSeconds >= expiresAtSeconds || expiresAtSeconds - nowSeconds > ENTRY_PASS_MAX_LIFETIME_SECONDS) {
    return null;
  }

  return nonce;
};

export type VerifyEntryPassOptions = {
  pass: string | null | undefined;
  envelopeId: string;
  recipientId: number;
};

/**
 * The nonce of a valid entry pass for this recipient, from this instance's
 * configuration — `null` when the feature is not configured, when no pass was
 * presented, or when the pass is refused for any reason.
 */
export const verifyEntryPass = ({ pass, envelopeId, recipientId }: VerifyEntryPassOptions): string | null => {
  return readEntryPass({
    secret: env('NEXT_PRIVATE_MECAVISION_PASS_SECRET'),
    pass,
    envelopeId,
    recipientId,
  });
};
