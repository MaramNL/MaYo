import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { openDatabase, applySchema } from '../database/connection.js';
import { createApp } from '../app.js';

let db;
let app;

beforeEach(() => {
  db = openDatabase(':memory:');
  applySchema(db);
  app = createApp({ db });
});

afterEach(() => {
  db.close();
});

test('EF2: visitors can view the public product catalog', async () => {
  db.prepare(
    `INSERT INTO products
       (name, description, price_millimes, stock_quantity, image_path)
     VALUES (?, ?, ?, ?, ?)`,
  ).run('Handmade bowl', 'A ceramic bowl', 25000, 4, '/images/bowl.jpg');

  const res = await request(app).get('/api/products');

  assert.equal(res.status, 200);
  assert.deepEqual(res.body.products, [
    {
      id: 1,
      name: 'Handmade bowl',
      description: 'A ceramic bowl',
      price_millimes: 25000,
      image_path: '/images/bowl.jpg',
    },
  ]);
});

test('EF2: an empty catalog returns an empty product list', async () => {
  const res = await request(app).get('/api/products');

  assert.equal(res.status, 200);
  assert.deepEqual(res.body, { products: [] });
});