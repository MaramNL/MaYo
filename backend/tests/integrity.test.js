import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  computeOrderHmac,
  verifyOrderHmac,
} from '../services/integrityService.js';

const TEST_KEY = 'a'.repeat(64);

const ORDER = {
  id: 17,
  user_id: 4,
  total_millimes: 55000,
  items: [
    { product_id: 9, quantity: 1, unit_price_millimes: 30000 },
    { product_id: 3, quantity: 1, unit_price_millimes: 25000 },
  ],
};

test('M4.1: an unchanged order verifies against its HMAC', () => {
  const signature = computeOrderHmac(ORDER, TEST_KEY);

  assert.match(signature, /^v1\.[0-9a-f]{64}$/);
  assert.equal(verifyOrderHmac(ORDER, signature, TEST_KEY), true);
});

test('M4.1: item ordering does not change the canonical HMAC', () => {
  const signature = computeOrderHmac(ORDER, TEST_KEY);
  const reordered = {
    ...ORDER,
    items: [...ORDER.items].reverse(),
  };

  assert.equal(verifyOrderHmac(reordered, signature, TEST_KEY), true);
});

test('M4.2: changing the total or an item is detected', () => {
  const signature = computeOrderHmac(ORDER, TEST_KEY);
  const changedTotal = { ...ORDER, total_millimes: 56000 };
  const changedItem = {
    ...ORDER,
    items: ORDER.items.map((item) =>
      item.product_id === 3
        ? { ...item, unit_price_millimes: 26000 }
        : item,
    ),
  };

  assert.equal(verifyOrderHmac(changedTotal, signature, TEST_KEY), false);
  assert.equal(verifyOrderHmac(changedItem, signature, TEST_KEY), false);
});

test('M4.1: a wrong key or malformed order is rejected', () => {
  const signature = computeOrderHmac(ORDER, TEST_KEY);

  assert.equal(verifyOrderHmac(ORDER, signature, 'b'.repeat(64)), false);
  assert.equal(
    verifyOrderHmac({ ...ORDER, items: [] }, signature, TEST_KEY),
    false,
  );
  assert.throws(
    () => computeOrderHmac(ORDER, 'invalid'),
    /ORDER_HMAC_KEY/,
  );
});