import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { generateKeyPairSync } from 'node:crypto';
import { openDatabase, applySchema } from '../database/connection.js';
import { createApp } from '../app.js';
import { createPendingSession } from '../services/sessionService.js';
import { createOrder } from '../services/orderService.js';
import { processPayment } from '../services/paymentService.js';

const AES_TEST_KEY = '1'.repeat(64);
const HMAC_TEST_KEY = '2'.repeat(64);

const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
});

let db;
let app;
let owner;
let previousAesKey;
let previousHmacKey;

beforeEach(() => {
  previousAesKey = process.env.AES_256_KEY;
  previousHmacKey = process.env.ORDER_HMAC_KEY;
  process.env.AES_256_KEY = AES_TEST_KEY;
  process.env.ORDER_HMAC_KEY = HMAC_TEST_KEY;

  db = openDatabase(':memory:');
  applySchema(db);
  app = createApp({ db });
  app.locals.orderHmacKey = HMAC_TEST_KEY;
  app.locals.receiptPrivateKey = privateKey;
  app.locals.receiptPublicKey = publicKey;

  const result = db.prepare(
    `INSERT INTO users
       (email, full_name, password_hash, totp_enabled, totp_secret_enc)
     VALUES (?, ?, ?, 1, ?)`,
  ).run('owner@example.com', 'Test Owner', 'placeholder-hash', 'encrypted-secret');

  const userId = Number(result.lastInsertRowid);
  const session = createPendingSession(db, userId);

  db.prepare('UPDATE sessions SET mfa_verified = 1 WHERE user_id = ?')
    .run(userId);

  owner = { userId, session };

  db.prepare(
    `INSERT INTO products
       (name, description, price_millimes, stock_quantity, image_path)
     VALUES (?, ?, ?, ?, ?)`,
  ).run('Handmade bowl', 'Ceramic bowl', 2500, 10, '/images/bowl.jpg');
});

afterEach(() => {
  db.close();

  if (previousAesKey === undefined) {
    delete process.env.AES_256_KEY;
  } else {
    process.env.AES_256_KEY = previousAesKey;
  }

  if (previousHmacKey === undefined) {
    delete process.env.ORDER_HMAC_KEY;
  } else {
    process.env.ORDER_HMAC_KEY = previousHmacKey;
  }
});

function createTestOrder() {
  return createOrder(
    db,
    {
      userId: owner.userId,
      items: [{ productId: 1, quantity: 1 }],
      shippingInfo: {
        fullName: 'Test Owner',
        address: '1 Example Street',
        city: 'Tunis',
        postalCode: '1000',
        phone: '20000000',
      },
    },
    { aesKey: AES_TEST_KEY, hmacKey: HMAC_TEST_KEY },
  );
}

test('EF5/M5.2: order history includes payment outcomes and verifies successful receipts', async () => {
  const paidOrder = createTestOrder();
  const pendingOrder = createTestOrder();

  for (const outcome of ['DECLINED', 'INTERRUPTED', 'SUCCESS']) {
    processPayment(
      db,
      { userId: owner.userId, orderId: paidOrder.id, outcome },
      { hmacKey: HMAC_TEST_KEY, privateKeyPem: privateKey },
    );
  }

  const res = await request(app)
    .get('/api/orders')
    .set('Cookie', `session=${owner.session.token}`);

  assert.equal(res.status, 200);
  assert.equal(res.body.orders.length, 2);

  const paid = res.body.orders.find((item) => item.id === paidOrder.id);
  const pending = res.body.orders.find((item) => item.id === pendingOrder.id);

  assert.deepEqual(
    paid.payments.map((payment) => payment.status).sort(),
    ['DECLINED', 'INTERRUPTED', 'SUCCESS'],
  );
  assert.equal(
    paid.payments.find((payment) => payment.status === 'SUCCESS').receipt_valid,
    true,
  );
  assert.deepEqual(pending.payments, []);
});

test('M5.2: a tampered receipt is rejected and logged in payment history', async () => {
  const order = createTestOrder();

  const payment = processPayment(
    db,
    { userId: owner.userId, orderId: order.id, outcome: 'SUCCESS' },
    { hmacKey: HMAC_TEST_KEY, privateKeyPem: privateKey },
  );

  db.prepare('UPDATE payments SET amount_millimes = ? WHERE id = ?')
    .run(payment.amount_millimes + 1, payment.id);

  const res = await request(app)
    .get('/api/orders')
    .set('Cookie', `session=${owner.session.token}`);

  assert.equal(res.status, 409);
  assert.deepEqual(res.body, {
    error: { message: 'Receipt integrity check failed' },
  });

  assert.ok(
    db.prepare(
      `SELECT id FROM audit_log
       WHERE event_type = 'PAYMENT_SIGNATURE_FAILED'`,
    ).get(),
  );
});