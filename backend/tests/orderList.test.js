import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { openDatabase, applySchema } from '../database/connection.js';
import { createApp } from '../app.js';
import { createPendingSession } from '../services/sessionService.js';
import { createOrder } from '../services/orderService.js';

const AES_TEST_KEY = '1'.repeat(64);
const HMAC_TEST_KEY = '2'.repeat(64);

let db;
let app;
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

function createCustomer(email) {
  const result = db.prepare(
    `INSERT INTO users
       (email, full_name, password_hash, totp_enabled, totp_secret_enc)
     VALUES (?, ?, ?, 1, ?)`,
  ).run(email, 'Test User', 'placeholder-hash', 'encrypted-secret');

  const userId = Number(result.lastInsertRowid);
  const session = createPendingSession(db, userId);
  db.prepare('UPDATE sessions SET mfa_verified = 1 WHERE user_id = ?')
    .run(userId);

  return { userId, session };
}

function createTestOrder(userId) {
  return createOrder(
    db,
    {
      userId,
      items: [{ productId: 1, quantity: 1 }],
      shippingInfo: {
        fullName: 'Test User',
        address: '1 Example Street',
        city: 'Tunis',
        postalCode: '1000',
        phone: '20000000',
      },
    },
    { aesKey: AES_TEST_KEY, hmacKey: HMAC_TEST_KEY },
  );
}

test('EF5/M2.2: order history lists only the signed-in customer’s verified orders', async () => {
  db.prepare(
    `INSERT INTO products
       (name, description, price_millimes, stock_quantity, image_path)
     VALUES (?, ?, ?, ?, ?)`,
  ).run('Handmade bowl', 'Ceramic bowl', 2500, 10, '/images/bowl.jpg');

  const owner = createCustomer('owner@example.com');
  const other = createCustomer('other@example.com');

  const firstOrder = createTestOrder(owner.userId);
  const secondOrder = createTestOrder(owner.userId);
  createTestOrder(other.userId);

  const res = await request(app)
    .get('/api/orders')
    .set('Cookie', `session=${owner.session.token}`);

  assert.equal(res.status, 200);
  assert.deepEqual(
    res.body.orders.map((order) => order.id).sort(),
    [firstOrder.id, secondOrder.id].sort(),
  );
  assert.ok(res.body.orders.every((order) => order.status === 'PENDING_PAYMENT'));
});

test('EF5: a customer with no orders gets an empty history', async () => {
  const customer = createCustomer('empty@example.com');

  const res = await request(app)
    .get('/api/orders')
    .set('Cookie', `session=${customer.session.token}`);

  assert.equal(res.status, 200);
  assert.deepEqual(res.body, { orders: [] });
});