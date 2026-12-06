import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { openDatabase, applySchema } from '../database/connection.js';

let db;

beforeEach(() => {
  db = openDatabase(':memory:');
  applySchema(db);
  db.prepare("INSERT INTO users (email, full_name, password_hash) VALUES ('alice@example.com', 'Alice', 'hash')").run();
  db.prepare("INSERT INTO products (name, description, price_millimes, stock_quantity, image_path) VALUES ('Vase', 'd', 45500, 3, 'a.jpg')").run();
  db.prepare("INSERT INTO orders (user_id, total_millimes, shipping_info_enc) VALUES (1, 45500, 'enc')").run();
});

afterEach(() => db.close());

const count = (table) => db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get().n;

test('foreign keys are enforced (session for an unknown user is rejected)', () => {
  assert.throws(
    () => db.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ('t', 999, '2030-01-01T00:00:00Z')").run(),
    /FOREIGN KEY/
  );
});

test('email is unique regardless of letter case', () => {
  assert.throws(
    () => db.prepare("INSERT INTO users (email, full_name, password_hash) VALUES ('ALICE@example.com', 'A2', 'h')").run(),
    /UNIQUE/
  );
});

test('TOTP cannot be enabled without a stored secret', () => {
  assert.throws(
    () => db.prepare("INSERT INTO users (email, full_name, password_hash, totp_enabled) VALUES ('b@x.tn', 'B', 'h', 1)").run(),
    /CHECK/
  );
});

test('stock can never go below zero', () => {
  assert.throws(
    () => db.prepare('UPDATE products SET stock_quantity = stock_quantity - 5 WHERE id = 1').run(),
    /CHECK/
  );
});

test('only one SUCCESS payment is allowed per order', () => {
  const pay = db.prepare(
    "INSERT INTO payments (order_id, status, amount_millimes, reference, receipt_signature) VALUES (1, 'SUCCESS', 45500, ?, 'sig')"
  );
  pay.run('P1');
  assert.throws(() => pay.run('P2'), /UNIQUE/);
});

test('a receipt signature exists exactly when the payment is SUCCESS', () => {
  assert.throws(
    () => db.prepare("INSERT INTO payments (order_id, status, amount_millimes, reference) VALUES (1, 'SUCCESS', 45500, 'P3')").run(),
    /CHECK/
  );
  assert.throws(
    () => db.prepare("INSERT INTO payments (order_id, status, amount_millimes, reference, receipt_signature) VALUES (1, 'DECLINED', 45500, 'P4', 'sig')").run(),
    /CHECK/
  );
});

test('T1: an order with one invalid line is rolled back completely', () => {
  const ordersBefore = count('orders');
  const itemsBefore = count('order_items');

  const createOrder = db.transaction(() => {
    const { lastInsertRowid } = db
      .prepare("INSERT INTO orders (user_id, total_millimes, shipping_info_enc) VALUES (1, 57500, 'enc')")
      .run();
    const addLine = db.prepare(
      'INSERT INTO order_items (order_id, product_id, quantity, unit_price_millimes) VALUES (?, ?, 1, 45500)'
    );
    addLine.run(lastInsertRowid, 1);
    addLine.run(lastInsertRowid, 999); // unknown product: must abort everything
  });

  assert.throws(() => createOrder(), /FOREIGN KEY/);
  assert.equal(count('orders'), ordersBefore);
  assert.equal(count('order_items'), itemsBefore);
});

test('T2: a duplicate SUCCESS payment also rolls back the stock change', () => {
  db.prepare(
    "INSERT INTO payments (order_id, status, amount_millimes, reference, receipt_signature) VALUES (1, 'SUCCESS', 45500, 'P1', 'sig')"
  ).run();
  const stock = () => db.prepare('SELECT stock_quantity AS s FROM products WHERE id = 1').get().s;
  const before = stock();

  const confirmPayment = db.transaction(() => {
    db.prepare('UPDATE products SET stock_quantity = stock_quantity - 1 WHERE id = 1').run();
    db.prepare(
      "INSERT INTO payments (order_id, status, amount_millimes, reference, receipt_signature) VALUES (1, 'SUCCESS', 45500, 'P2', 'sig')"
    ).run();
  });

  assert.throws(() => confirmPayment(), /UNIQUE/);
  assert.equal(stock(), before);
});