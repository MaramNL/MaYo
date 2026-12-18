import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { openDatabase, applySchema } from '../database/connection.js';
import { createOrder, OrderError } from '../services/orderService.js';
import { decryptField } from '../services/cryptoService.js';
import { verifyOrderHmac } from '../services/integrityService.js';

const AES_TEST_KEY = '1'.repeat(64);
const HMAC_TEST_KEY = '2'.repeat(64);

let db;
let userId;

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
});

afterEach(() => {
  db.close();
});

const shippingInfo = {
  fullName: 'Test Buyer',
  address: '1 Example Street',
  city: 'Tunis',
  postalCode: '1000',
  phone: '20000000',
};

test('EF3/M3.2/M4.1: order uses database price, encrypts shipping, and stores HMAC', () => {
  const order = createOrder(
    db,
    {
      userId,
      items: [{
        productId: 1,
        quantity: 2,
        unitPriceMillimes: 1,
      }],
      shippingInfo,
      totalMillimes: 1,
    },
    { aesKey: AES_TEST_KEY, hmacKey: HMAC_TEST_KEY },
  );

  assert.equal(order.total_millimes, 5000);
  assert.equal(order.items[0].unit_price_millimes, 2500);

  const storedOrder = db.prepare('SELECT * FROM orders WHERE id = ?')
    .get(order.id);
  const storedItems = db.prepare(
    'SELECT * FROM order_items WHERE order_id = ?',
  ).all(order.id);
  const product = db.prepare('SELECT stock_quantity FROM products WHERE id = 1')
    .get();

  assert.equal(
    decryptField(storedOrder.shipping_info_enc, AES_TEST_KEY),
    JSON.stringify(shippingInfo),
  );
  assert.equal(product.stock_quantity, 3);
  assert.equal(
    verifyOrderHmac(
      {
        id: storedOrder.id,
        user_id: storedOrder.user_id,
        total_millimes: storedOrder.total_millimes,
        items: storedItems,
      },
      storedOrder.integrity_hmac,
      HMAC_TEST_KEY,
    ),
    true,
  );
});

test('T1: an invalid item rolls back the whole order and stock changes', () => {
  assert.throws(
    () => createOrder(
      db,
      {
        userId,
        items: [
          { productId: 1, quantity: 2 },
          { productId: 999, quantity: 1 },
        ],
        shippingInfo,
      },
      { aesKey: AES_TEST_KEY, hmacKey: HMAC_TEST_KEY },
    ),
    OrderError,
  );

  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM orders').get().count, 0);
  assert.equal(
    db.prepare('SELECT stock_quantity FROM products WHERE id = 1').get().stock_quantity,
    5,
  );
});

test('EF3: insufficient stock leaves the order and inventory unchanged', () => {
  assert.throws(
    () => createOrder(
      db,
      {
        userId,
        items: [{ productId: 1, quantity: 6 }],
        shippingInfo,
      },
      { aesKey: AES_TEST_KEY, hmacKey: HMAC_TEST_KEY },
    ),
    OrderError,
  );

  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM orders').get().count, 0);
  assert.equal(
    db.prepare('SELECT stock_quantity FROM products WHERE id = 1').get().stock_quantity,
    5,
  );
});

test('EF3: duplicate product lines are rejected', () => {
  assert.throws(
    () => createOrder(
      db,
      {
        userId,
        items: [
          { productId: 1, quantity: 1 },
          { productId: 1, quantity: 1 },
        ],
        shippingInfo,
      },
      { aesKey: AES_TEST_KEY, hmacKey: HMAC_TEST_KEY },
    ),
    OrderError,
  );

  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM orders').get().count, 0);
});