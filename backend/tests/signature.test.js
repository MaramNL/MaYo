import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { signReceipt, verifyReceipt } from '../services/signatureService.js';

const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
});

const RECEIPT = {
  payment_id: 7,
  order_id: 3,
  user_id: 2,
  amount_millimes: 2500,
  reference: 'PAY-TEST-001',
  created_at: '2026-12-06T12:00:00.000Z',
  status: 'SUCCESS',
};

test('M5.2: a signed successful receipt verifies', () => {
  const signature = signReceipt(RECEIPT, privateKey);

  assert.equal(verifyReceipt(RECEIPT, signature, publicKey), true);
});

test('M5.2: changing a signed receipt field is detected', () => {
  const signature = signReceipt(RECEIPT, privateKey);
  const changed = { ...RECEIPT, amount_millimes: 2600 };

  assert.equal(verifyReceipt(changed, signature, publicKey), false);
});

test('M5.3: a public key can verify but cannot sign a receipt', () => {
  const signature = signReceipt(RECEIPT, privateKey);

  assert.equal(verifyReceipt(RECEIPT, signature, publicKey), true);
  assert.throws(() => signReceipt(RECEIPT, publicKey));
});

test('M5.2: non-success receipts and malformed signatures are rejected', () => {
  assert.throws(() =>
    signReceipt({ ...RECEIPT, status: 'DECLINED' }, privateKey),
  );

  assert.equal(verifyReceipt(RECEIPT, 'not-base64!', publicKey), false);
});