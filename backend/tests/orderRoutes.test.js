import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { openDatabase, applySchema } from '../database/connection.js';
import { createApp } from '../app.js';
import { createPendingSession } from '../services/sessionService.js';

const AES_TEST_KEY = '1'.repeat(64);
const HMAC_TEST_KEY = '2'.repeat(64);

let db;
let app;
let userId;
let session;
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

  const user = db.prepare(
    `INSERT INTO users
       (email, full_name, password_hash, totp_enabled, totp_secret_enc)
     VALUES (?, ?, ?, 1, ?)`,
  ).run(
    'buyer@example.com',
    'Test Buyer',
    'placeholder-hash',
    'encrypted-secret',
  );

  userId = Number(user.lastInsertRowid);
  session = createPendingSession(db, userId);
  db.prepare(
    'UPDATE sessions SET mfa_verified = 1 WHERE user_id = ?',
  ).run(userId);

  db.prepare(
    `INSERT INTO products
       (name, description, price_millimes, stock_quantity, image_path)
     VALUES (?, ?, ?, ?, ?)`,
  ).run('Handmade bowl', 'Ceramic bowl', 2500, 5, '/images/bowl.jpg');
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

const shippingInfo = {
  fullName: 'Test Buyer',
  address: '1 Example Street',
  city: 'Tunis',
  postalCode: '1000',
  phone: '20000000',
};

test('EF3: order creation requires an authenticated MFA session', async () => {
  const res = await request(app).post('/api/orders').send({});

  assert.equal(res.status, 401);
});

test('EF3: server uses the session owner and database prices', async () => {
  const res = await request(app)
    .post('/api/orders')
    .set('Cookie', `session=${session.token}`)
    .send({
      userId: 999,
      total_millimes: 1,
      items: [{ productId: 1, quantity: 2, unitPriceMillimes: 1 }],
      shippingInfo,
    });

  assert.equal(res.status, 201);
  assert.equal(res.body.order.total_millimes, 5000);

  const stored = db.prepare('SELECT user_id FROM orders').get();
  assert.equal(stored.user_id, userId);
});

test('EF3: invalid order data is rejected', async () => {
  const res = await request(app)
    .post('/api/orders')
    .set('Cookie', `session=${session.token}`)
    .send({ items: [], shippingInfo });

  assert.equal(res.status, 400);
  assert.deepEqual(res.body, {
    error: { message: 'Invalid order data' },
  });
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM orders').get().count, 0);
});