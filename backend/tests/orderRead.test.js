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
let owner;
let otherCustomer;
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

  function addVerifiedUser(email) {
    const result = db.prepare(
      `INSERT INTO users
         (email, full_name, password_hash, totp_enabled, totp_secret_enc)
       VALUES (?, ?, ?, 1, ?)`,
    ).run(email, 'Test User', 'placeholder-hash', 'encrypted-secret');

    const userId = Number(result.lastInsertRowid);
    const session = createPendingSession(db, userId);
    db.prepare(
      'UPDATE sessions SET mfa_verified = 1 WHERE user_id = ?',
    ).run(userId);

    return { userId, session };
  }

  owner = addVerifiedUser('owner@example.com');
  otherCustomer = addVerifiedUser('other@example.com');

  db.prepare(
    `INSERT INTO products
       (name, description, price_millimes, stock_quantity, image_path)
     VALUES (?, ?, ?, ?, ?)`,
  ).run('Handmade bowl', 'Ceramic bowl', 2500, 5, '/images/bowl.jpg');

  order = createOrder(
    db,
    {
      userId: owner.userId,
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

test('M2.2: order details require an authenticated session', async () => {
  const res = await request(app).get(`/api/orders/${order.id}`);

  assert.equal(res.status, 401);
});

test('M2.2/M4.1: the owner can read an intact order', async () => {
  const res = await request(app)
    .get(`/api/orders/${order.id}`)
    .set('Cookie', `session=${owner.session.token}`);

  assert.equal(res.status, 200);
  assert.equal(res.body.order.id, order.id);
  assert.equal(res.body.order.total_millimes, 2500);
  assert.equal(res.body.order.shippingInfo.fullName, 'Test User');
  assert.equal(res.body.order.items[0].product_name, 'Handmade bowl');
});

test('M2.2: another customer cannot read the order', async () => {
  const res = await request(app)
    .get(`/api/orders/${order.id}`)
    .set('Cookie', `session=${otherCustomer.session.token}`);

  assert.equal(res.status, 404);
  assert.deepEqual(res.body, {
    error: { message: 'Not found' },
  });
});

test('M4.2: changing a stored order item is detected and logged', async () => {
  db.prepare(
    'UPDATE order_items SET unit_price_millimes = 2600 WHERE order_id = ?',
  ).run(order.id);

  const res = await request(app)
    .get(`/api/orders/${order.id}`)
    .set('Cookie', `session=${owner.session.token}`);

  assert.equal(res.status, 409);
  assert.deepEqual(res.body, {
    error: { message: 'Order integrity check failed' },
  });

  const event = db.prepare(
    `SELECT event_type FROM audit_log
     WHERE event_type = 'ORDER_INTEGRITY_FAILED'`,
  ).get();

  assert.equal(event.event_type, 'ORDER_INTEGRITY_FAILED');
});