import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { openDatabase, applySchema } from '../database/connection.js';
import { createOrder } from '../services/orderService.js';
import {
  processPayment,
  PaymentError,
} from '../services/paymentService.js';
import { verifyReceipt } from '../services/signatureService.js';

const AES_TEST_KEY = '1'.repeat(64);
const HMAC_TEST_KEY = '2'.repeat(64);

const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
});

let db;
let userId;
let order;

beforeEach(() => {
  db = openDatabase(':memory:');
  applySchema(db);

  const user = db.prepare(
    `INSERT INTO users (email, full_name, password_hash)
     VALUES (?, ?, ?)`,
  ).run('buyer@example.com', 'Test Buyer', 'placeholder-hash');

  userId = Number(user.lastInsertRowid);

  db.prepare(
    `INSERT INTO products
       (name, description, price_millimes, stock_quantity, image_path)
     VALUES (?, ?, ?, ?, ?)`,
  ).run('Handmade bowl', 'Ceramic bowl', 2500, 5, '/images/bowl.jpg');

  order = createOrder(
    db,
    {
      userId,
      items: [{ productId: 1, quantity: 2 }],
      shippingInfo: {
        fullName: 'Test Buyer',
        address: '1 Example Street',
        city: 'Tunis',
        postalCode: '1000',
        phone: '20000000',
      },
    },
    { aesKey: AES_TEST_KEY, hmacKey: HMAC_TEST_KEY },
  );
});

afterEach(() => {
  db.close();
});

test('EF4/M5.2: successful payment marks the order paid and signs the receipt', () => {
  const payment = processPayment(
    db,
    { userId, orderId: order.id, outcome: 'SUCCESS' },
    { hmacKey: HMAC_TEST_KEY, privateKeyPem: privateKey },
  );

  assert.equal(payment.status, 'SUCCESS');
  assert.equal(payment.amount_millimes, 5000);
  assert.ok(payment.receipt_signature);

  const storedOrder = db.prepare('SELECT status FROM orders WHERE id = ?')
    .get(order.id);
  assert.equal(storedOrder.status, 'PAID');

  const receipt = {
    payment_id: payment.id,
    order_id: payment.order_id,
    user_id: userId,
    amount_millimes: payment.amount_millimes,
    reference: payment.reference,
    created_at: payment.created_at,
    status: payment.status,
  };

  assert.equal(
    verifyReceipt(receipt, payment.receipt_signature, publicKey),
    true,
  );
});

test('EF4: declined and interrupted outcomes do not mark the order paid', () => {
  for (const outcome of ['DECLINED', 'INTERRUPTED']) {
    const payment = processPayment(
      db,
      { userId, orderId: order.id, outcome },
      { hmacKey: HMAC_TEST_KEY, privateKeyPem: privateKey },
    );

    assert.equal(payment.status, outcome);
    assert.equal(payment.receipt_signature, null);
  }

  assert.equal(
    db.prepare('SELECT status FROM orders WHERE id = ?').get(order.id).status,
    'PENDING_PAYMENT',
  );
});

test('EF4: a second successful payment is rejected', () => {
  processPayment(
    db,
    { userId, orderId: order.id, outcome: 'SUCCESS' },
    { hmacKey: HMAC_TEST_KEY, privateKeyPem: privateKey },
  );

  assert.throws(
    () => processPayment(
      db,
      { userId, orderId: order.id, outcome: 'SUCCESS' },
      { hmacKey: HMAC_TEST_KEY, privateKeyPem: privateKey },
    ),
    PaymentError,
  );

  assert.equal(
    db.prepare(
      "SELECT COUNT(*) AS count FROM payments WHERE order_id = ? AND status = 'SUCCESS'",
    ).get(order.id).count,
    1,
  );
});

test('EF4: a tampered order is refused and logged', () => {
  db.prepare(
    'UPDATE order_items SET unit_price_millimes = 2600 WHERE order_id = ?',
  ).run(order.id);

  assert.throws(
    () => processPayment(
      db,
      { userId, orderId: order.id, outcome: 'SUCCESS' },
      { hmacKey: HMAC_TEST_KEY, privateKeyPem: privateKey },
    ),
    PaymentError,
  );

  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM payments').get().count, 0);
  assert.ok(
    db.prepare(
      `SELECT id FROM audit_log WHERE event_type = 'ORDER_INTEGRITY_FAILED'`,
    ).get(),
  );
});

test('EF4: another customer cannot pay the order', () => {
  const other = db.prepare(
    `INSERT INTO users (email, full_name, password_hash)
     VALUES (?, ?, ?)`,
  ).run('other@example.com', 'Other User', 'placeholder-hash');

  assert.throws(
    () => processPayment(
      db,
      {
        userId: Number(other.lastInsertRowid),
        orderId: order.id,
        outcome: 'SUCCESS',
      },
      { hmacKey: HMAC_TEST_KEY, privateKeyPem: privateKey },
    ),
    PaymentError,
  );

  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM payments').get().count, 0);
});