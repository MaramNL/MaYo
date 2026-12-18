import * as OTPAuth from 'otpauth';
import { encryptField, decryptField } from './cryptoService.js';

const ISSUER = 'Handmade Shop';
const ALGORITHM = 'SHA1';
const DIGITS = 6;
const PERIOD_SECONDS = 30;

export function createTotpEnrollment(
  email,
  keyHex = process.env.AES_256_KEY,
) {
  if (typeof email !== 'string' || email.trim().length === 0) {
    throw new TypeError('Email is required for TOTP enrollment');
  }

  const label = email.trim().toLowerCase();
  const secret = new OTPAuth.Secret({ size: 20 });
  const totp = new OTPAuth.TOTP({
    issuer: ISSUER,
    label,
    algorithm: ALGORITHM,
    digits: DIGITS,
    period: PERIOD_SECONDS,
    secret,
  });

  return {
    encryptedSecret: encryptField(secret.base32, keyHex),
    provisioningUri: totp.toString(),
  };
}

export function verifyTotpCode(
  encryptedSecret,
  token,
  keyHex = process.env.AES_256_KEY,
  timestamp = Date.now(),
) {
  if (typeof token !== 'string' || !/^\d{6}$/.test(token)) {
    return false;
  }

  if (!Number.isFinite(timestamp)) {
    return false;
  }

  try {
    const secretBase32 = decryptField(encryptedSecret, keyHex);
    const totp = new OTPAuth.TOTP({
      algorithm: ALGORITHM,
      digits: DIGITS,
      period: PERIOD_SECONDS,
      secret: OTPAuth.Secret.fromBase32(secretBase32),
    });

    return totp.validate({ token, timestamp, window: 1 }) !== null;
  } catch {
    return false;
  }
}
