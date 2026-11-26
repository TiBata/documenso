import crypto from 'crypto';

import { env } from '../../utils/env';

/**
 * Mecavision fork — completion receipt.
 *
 * When a recipient completes signing, the browser is sent to the envelope's
 * `redirectUrl`. That URL is known to anyone holding the signing link (it is
 * served to the signing page before any signature, and a signed link is
 * redirected to it forever), so reaching it proves nothing.
 *
 * The receipt is what the redirect target can trust: a short-lived statement,
 * authenticated with a secret shared with the target, that THIS response
 * completed THIS recipient's signature. It is only ever returned by the
 * mutation that actually completes the document, and only when the redirect
 * URL points to the configured origin — a receipt must never travel to a third
 * party an envelope author happened to configure.
 *
 * Format (dot separated, no dots inside any part):
 *
 *   v1 . keyId . envelopeId . recipientId . issuedAt . nonce . mac
 *
 * - keyId: first 8 hex chars of sha256(secret), so the verifier can accept the
 *   current and the previous secret during a rotation.
 * - issuedAt: unix seconds.
 * - nonce: 16 random bytes, base64url.
 * - mac: HMAC-SHA256(secret, everything before the last dot), base64url.
 *
 * Both environment variables must be set for a receipt to be issued; without
 * them this fork behaves exactly like upstream.
 */

const RECEIPT_VERSION = 'v1';
const RECEIPT_NONCE_BYTES = 16;
const RECEIPT_KEY_ID_LENGTH = 8;

export type BuildCompletionReceiptOptions = {
  /** Secret shared with the redirect target. */
  secret: string | undefined;
  /** The only origin a receipt may be sent to, e.g. `https://accord.example.com`. */
  allowedOrigin: string | undefined;
  envelopeId: string;
  recipientId: number;
  redirectUrl: string | null | undefined;
  /** Injectable for tests. */
  now?: Date;
  /** Injectable for tests. */
  nonce?: Buffer;
};

export const completionReceiptKeyId = (secret: string) =>
  crypto.createHash('sha256').update(secret).digest('hex').slice(0, RECEIPT_KEY_ID_LENGTH);

const originOf = (value: string): string | null => {
  try {
    const { origin, protocol } = new URL(value);

    // `new URL('data:…').origin` is the string "null": never a valid target.
    if (protocol !== 'https:' && protocol !== 'http:') {
      return null;
    }

    return origin;
  } catch {
    return null;
  }
};

/**
 * Pure builder: returns the receipt, or `undefined` when none may be issued.
 */
export const buildCompletionReceipt = ({
  secret,
  allowedOrigin,
  envelopeId,
  recipientId,
  redirectUrl,
  now,
  nonce,
}: BuildCompletionReceiptOptions): string | undefined => {
  if (!secret || !allowedOrigin || !redirectUrl) {
    return undefined;
  }

  const expectedOrigin = originOf(allowedOrigin);
  const redirectOrigin = originOf(redirectUrl);

  if (!expectedOrigin || redirectOrigin !== expectedOrigin) {
    return undefined;
  }

  // The parts are joined with dots: an identifier carrying one would make the
  // receipt ambiguous for its verifier. Issue nothing rather than something odd.
  if (envelopeId.includes('.') || !Number.isSafeInteger(recipientId)) {
    return undefined;
  }

  const issuedAt = Math.floor((now ?? new Date()).getTime() / 1000);
  const nonceText = (nonce ?? crypto.randomBytes(RECEIPT_NONCE_BYTES)).toString('base64url');

  const body = [
    RECEIPT_VERSION,
    completionReceiptKeyId(secret),
    envelopeId,
    String(recipientId),
    String(issuedAt),
    nonceText,
  ].join('.');

  const mac = crypto.createHmac('sha256', secret).update(body).digest('base64url');

  return `${body}.${mac}`;
};

export type CreateCompletionReceiptOptions = {
  envelopeId: string;
  recipientId: number | undefined;
  redirectUrl: string | null | undefined;
};

/**
 * The receipt for a recipient who has just completed signing, from this
 * instance's configuration. `undefined` when the feature is not configured,
 * when the recipient is unknown, or when the redirect URL is not the
 * configured origin.
 */
export const createCompletionReceipt = ({
  envelopeId,
  recipientId,
  redirectUrl,
}: CreateCompletionReceiptOptions): string | undefined => {
  if (recipientId === undefined) {
    return undefined;
  }

  return buildCompletionReceipt({
    secret: env('NEXT_PRIVATE_MECAVISION_RECEIPT_SECRET'),
    allowedOrigin: env('NEXT_PRIVATE_MECAVISION_RECEIPT_ORIGIN'),
    envelopeId,
    recipientId,
    redirectUrl,
  });
};
