import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { generateKeyPairSync } from 'node:crypto';
import { openDatabase, applySchema } from '../database/connection.js';
import { createApp } from '../app.js';
import { createPendingSession } from '../services/sessionService.js';
import { createOrder } from '../services/orderService.js';
import { verifyReceipt } from '../services/signatureService.js';

const AES_TEST_KEY = '1'.repeat(64);
const HMAC_TEST_KEY = '2'.repeat(64);

const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
});

let db;
let app;
let userId;
let session;
let order;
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

  const user = db.prepare(
    `INSERT INTO users
       (email, full_name, password_hash, totp_enabled, totp_secret_enc)
     VALUES (?, ?, ?, 1, ?)`,
  ).run('buyer@example.com', 'Test Buyer', 'placeholder-hash', 'encrypted-secret');

  userId = Number(user.lastInsertRowid);
  session = createPendingSession(db, userId);
  db.prepare('UPDATE sessions SET mfa_verified = 1 WHERE user_id = ?')
    .run(userId);

  db.prepare(
    `INSERT INTO products
       (name, description, price_millimes, stock_quantity, image_path)
     VALUES (?, ?, ?, ?, ?)`,
  ).run('Handmade bowl', 'Ceramic bowl', 2500, 5, '/images/bowl.jpg');

  order = createOrder(
    db,
    {
      userId,
      items: [{ productId: 1, quantity: 1 }],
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

test('EF4: payment endpoint requires an authenticated session', async () => {
  const res = await request(app)
    .post(`/api/orders/${order.id}/payments`)
    .send({ outcome: 'SUCCESS' });

  assert.equal(res.status, 401);
});

test('EF4/M5.2: successful payment returns a verifiable receipt', async () => {
  const res = await request(app)
    .post(`/api/orders/${order.id}/payments`)
    .set('Cookie', `session=${session.token}`)
    .send({ outcome: 'SUCCESS' });

  assert.equal(res.status, 201);
  assert.equal(res.body.payment.status, 'SUCCESS');
  assert.equal(res.body.payment.amount_millimes, 2500);
  assert.ok(
    verifyReceipt(
      {
        payment_id: res.body.payment.id,
        order_id: order.id,
        user_id: userId,
        amount_millimes: res.body.payment.amount_millimes,
        reference: res.body.payment.reference,
        created_at: res.body.payment.created_at,
        status: res.body.payment.status,
      },
      res.body.payment.receipt_signature,
      publicKey,
    ),
  );
});

test('EF4: declined and interrupted outcomes leave the order unpaid', async () => {
  for (const outcome of ['DECLINED', 'INTERRUPTED']) {
    const res = await request(app)
      .post(`/api/orders/${order.id}/payments`)
      .set('Cookie', `session=${session.token}`)
      .send({ outcome });

    assert.equal(res.status, 201);
    assert.equal(res.body.payment.status, outcome);
    assert.equal(res.body.payment.receipt_signature, null);
  }

  assert.equal(
    db.prepare('SELECT status FROM orders WHERE id = ?').get(order.id).status,
    'PENDING_PAYMENT',
  );
});

test('EF4: unsupported payment outcomes are rejected', async () => {
  const res = await request(app)
    .post(`/api/orders/${order.id}/payments`)
    .set('Cookie', `session=${session.token}`)
    .send({ outcome: 'REAL_CARD' });

  assert.equal(res.status, 400);
  assert.deepEqual(res.body, {
    error: { message: 'Invalid payment data' },
  });
});