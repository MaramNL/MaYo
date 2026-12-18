import {
  createPrivateKey,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

function readPrivateKey() {
  if (!process.env.APPDATA) {
    throw new Error('Windows APPDATA is not available');
  }

  return readFileSync(
    join(process.env.APPDATA, 'security-app-keys', 'receipt-private.pem'),
    'utf8',
  );
}

function readPublicKey() {
  if (!process.env.APPDATA) {
    throw new Error('Windows APPDATA is not available');
  }

  return readFileSync(
    join(process.env.APPDATA, 'security-app-keys', 'receipt-public.pem'),
    'utf8',
  );
}

function canonicalReceipt(receipt) {
  if (!receipt || typeof receipt !== 'object' || receipt.status !== 'SUCCESS') {
    throw new TypeError('Only successful payment receipts can be signed');
  }

  const ids = [receipt.payment_id, receipt.order_id, receipt.user_id];
  if (!ids.every((value) => Number.isSafeInteger(value) && value > 0)) {
    throw new TypeError('Receipt IDs must be positive integers');
  }

  if (!Number.isSafeInteger(receipt.amount_millimes) ||
      receipt.amount_millimes <= 0) {
    throw new TypeError('Receipt amount must be a positive integer');
  }

  if (typeof receipt.reference !== 'string' || receipt.reference.length === 0) {
    throw new TypeError('Receipt reference is required');
  }

  if (typeof receipt.created_at !== 'string' || receipt.created_at.length === 0) {
    throw new TypeError('Receipt timestamp is required');
  }

  return JSON.stringify([
    receipt.payment_id,
    receipt.order_id,
    receipt.user_id,
    receipt.amount_millimes,
    receipt.reference,
    receipt.created_at,
    receipt.status,
  ]);
}

export function signReceipt(receipt, privateKeyPem = readPrivateKey()) {
  const payload = Buffer.from(canonicalReceipt(receipt), 'utf8');
  const privateKey = createPrivateKey(privateKeyPem);

  return cryptoSign(null, payload, privateKey).toString('base64');
}

export function verifyReceipt(
  receipt,
  signature,
  publicKeyPem = readPublicKey(),
) {
  if (typeof signature !== 'string') {
    return false;
  }

  const signatureBytes = Buffer.from(signature, 'base64');
  if (
    signatureBytes.length === 0 ||
    signatureBytes.toString('base64') !== signature
  ) {
    return false;
  }

  try {
    const payload = Buffer.from(canonicalReceipt(receipt), 'utf8');
    return cryptoVerify(null, payload, publicKeyPem, signatureBytes);
  } catch {
    return false;
  }
}