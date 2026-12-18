import { test } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import request from 'supertest';
import { createApp } from '../app.js';
import { errorHandler } from '../middlewares/errorHandler.js';

const app = createApp();

test('health endpoint answers 200', async () => {
  const res = await request(app).get('/api/health');
  assert.equal(res.status, 200);
  assert.deepEqual(res.body, { status: 'ok' });
});

test('security headers are present and Express is not advertised', async () => {
  const res = await request(app).get('/api/health');
  assert.equal(res.headers['x-content-type-options'], 'nosniff');
  assert.ok(res.headers['content-security-policy']);
  assert.ok(res.headers['strict-transport-security']);
  assert.equal(res.headers['x-powered-by'], undefined);
});

test('CORS only allows the configured frontend origin', async () => {
  const res = await request(app).get('/api/health').set('Origin', 'http://evil.example');
  assert.notEqual(res.headers['access-control-allow-origin'], 'http://evil.example');
  assert.equal(res.headers['access-control-allow-origin'], 'http://localhost:5173');
});

test('ENF3: unknown route returns a generic 404', async () => {
  const res = await request(app).get('/api/does-not-exist');
  assert.equal(res.status, 404);
  assert.deepEqual(res.body, { error: { message: 'Not found' } });
});

test('ENF3: malformed JSON returns a generic 400', async () => {
  const res = await request(app)
    .post('/api/health')
    .set('Content-Type', 'application/json')
    .send('{"broken": ');
  assert.equal(res.status, 400);
  assert.deepEqual(res.body, { error: { message: 'Invalid JSON' } });
});

test('oversized request body is rejected with 413', async () => {
  const res = await request(app).post('/api/health').send({ data: 'x'.repeat(20000) });
  assert.equal(res.status, 413);
});

test('ENF3: internal errors never leak details to the client', async () => {
  const mini = express();
  mini.get('/boom', () => {
    throw new Error('SQLITE_ERROR: no such table users at C:\\secret\\path.js');
  });
  mini.use(errorHandler);

  const originalConsoleError = console.error;
  console.error = () => {}; // keep the test output clean
  try {
    const res = await request(mini).get('/boom');
    assert.equal(res.status, 500);
    assert.deepEqual(res.body, { error: { message: 'Internal server error' } });
    assert.ok(!JSON.stringify(res.body).includes('SQLITE'));
  } finally {
    console.error = originalConsoleError;
  }
});