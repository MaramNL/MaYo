import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { openDatabase, applySchema } from '../database/connection.js';
import { createApp } from '../app.js';
import { verifyPassword } from '../services/passwordService.js';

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

test('registration creates a customer with a password hash and requires MFA setup', async () => {
  const password = 'Example-password-42!';
  const res = await request(app).post('/api/auth/register').send({
    email: 'Naila@example.com',
    fullName: 'Naila',
    password,
    role: 'ADMIN',
  });

  assert.equal(res.status, 201);
  assert.equal(res.body.user.role, 'CUSTOMER');
  assert.equal(res.body.user.email, 'naila@example.com');
  assert.equal(res.body.mfaSetupRequired, true);

  const row = db.prepare('SELECT * FROM users WHERE id = ?').get(res.body.user.id);
  assert.notEqual(row.password_hash, password);
  assert.equal(await verifyPassword(password, row.password_hash), true);
  assert.equal(row.totp_enabled, 0);
});

test('duplicate email registration returns a generic conflict', async () => {
  const body = {
    email: 'naila@example.com',
    fullName: 'Naila',
    password: 'Example-password-42!',
  };

  const first = await request(app).post('/api/auth/register').send(body);
  const duplicate = await request(app).post('/api/auth/register').send({
    ...body,
    email: 'NAILA@example.com',
  });

  assert.equal(first.status, 201);
  assert.equal(duplicate.status, 409);
  assert.deepEqual(duplicate.body, {
    error: { message: 'Unable to create account' },
  });
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM users').get().count, 1);
});

test('invalid registration data is rejected without creating a user', async () => {
  const res = await request(app).post('/api/auth/register').send({
    email: 'not-an-email',
    fullName: '',
    password: 'short',
  });

  assert.equal(res.status, 400);
  assert.deepEqual(res.body, {
    error: { message: 'Invalid registration data' },
  });
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM users').get().count, 0);
});