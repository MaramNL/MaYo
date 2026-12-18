import { createHmac, timingSafeEqual } from 'node:crypto'

const PAYMENT_METHODS = new Set(['CASH_ON_DELIVERY', 'ONLINE_DEMO'])

function parseKey(keyHex) {
  if (typeof keyHex !== 'string' || !/^[0-9a-f]{64}$/i.test(keyHex)) {
    throw new Error('ORDER_HMAC_KEY must be 64 hex characters')
  }

  return Buffer.from(keyHex, 'hex')
}

function positiveInteger(value, name) {
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new TypeError(`${name} must be a positive integer`)
  }

  return value
}

function serializeOrder(order, includePaymentMethod) {
  if (!order || typeof order !== 'object' || !Array.isArray(order.items)) {
    throw new TypeError('Invalid order data')
  }

  const id = positiveInteger(order.id, 'id')
  const userId = positiveInteger(order.user_id, 'user_id')
  const total = positiveInteger(order.total_millimes, 'total_millimes')

  if (order.items.length === 0) {
    throw new TypeError('Order must have at least one item')
  }

  const items = order.items
    .map((item) => {
      const productId = positiveInteger(item.product_id, 'product_id')
      const quantity = positiveInteger(item.quantity, 'quantity')

      if (
        !Number.isSafeInteger(item.unit_price_millimes) ||
        item.unit_price_millimes < 0
      ) {
        throw new TypeError(
          'unit_price_millimes must be a non-negative integer',
        )
      }

      return [productId, quantity, item.unit_price_millimes]
    })
    .sort((a, b) => a[0] - b[0])

  if (!includePaymentMethod) {
    // Keep the original v1 payload so existing order signatures still verify.
    return JSON.stringify([id, userId, total, items])
  }

  if (!PAYMENT_METHODS.has(order.payment_method)) {
    throw new TypeError('Invalid payment method')
  }

  return JSON.stringify([id, userId, total, order.payment_method, items])
}

export function computeOrderHmac(order, keyHex = process.env.ORDER_HMAC_KEY) {
  const key = parseKey(keyHex)
  const usesV2 = Object.hasOwn(order, 'payment_method')
  const payload = serializeOrder(order, usesV2)
  const digest = createHmac('sha256', key).update(payload, 'utf8').digest('hex')

  return `${usesV2 ? 'v2' : 'v1'}.${digest}`
}

export function verifyOrderHmac(
  order,
  signature,
  keyHex = process.env.ORDER_HMAC_KEY,
) {
  const key = parseKey(keyHex)

  if (typeof signature !== 'string') return false

  const match = /^(v1|v2)\.([0-9a-f]{64})$/i.exec(signature)
  if (!match) return false

  const version = match[1].toLowerCase()
  const digestHex = match[2]

  let payload

  try {
    payload = serializeOrder(order, version === 'v2')
  } catch {
    return false
  }

  const expected = Buffer.from(digestHex, 'hex')
  const actual = createHmac('sha256', key).update(payload, 'utf8').digest()

  return timingSafeEqual(actual, expected)
}