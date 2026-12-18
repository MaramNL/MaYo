import {
  createHash,
  randomInt,
  randomUUID,
  timingSafeEqual,
} from 'node:crypto'
import { signReceipt } from './signatureService.js'
import { verifyOrderHmac } from './integrityService.js'
import { logEvent } from './auditService.js'

const ALLOWED_OUTCOMES = new Set([
  'SUCCESS',
  'DECLINED',
  'INTERRUPTED',
])
const DEMO_CHALLENGE_TTL_MS = 5 * 60 * 1000
const MAX_DEMO_CODE_ATTEMPTS = 5
const demoChallenges = new Map()

export class PaymentError extends Error {
  constructor(status, message) {
    super(message)
    this.status = status
  }
}

function isPositiveInteger(value) {
  return Number.isSafeInteger(value) && value > 0
}

function hashCode(code) {
  return createHash('sha256').update(code, 'utf8').digest()
}

function getVerifiedPendingOrder(db, userId, orderId, hmacKey) {
  if (!isPositiveInteger(userId) || !isPositiveInteger(orderId)) {
    throw new PaymentError(404, 'Not found')
  }

  const order = db.prepare(
    `SELECT o.id, o.user_id, o.status, o.total_millimes,
            o.integrity_hmac,
            COALESCE(opm.method, 'ONLINE_DEMO') AS payment_method
     FROM orders AS o
     LEFT JOIN order_payment_methods AS opm ON opm.order_id = o.id
     WHERE o.id = ? AND o.user_id = ?`,
  ).get(orderId, userId)

  if (!order) {
    throw new PaymentError(404, 'Not found')
  }

  if (order.status !== 'PENDING_PAYMENT') {
    throw new PaymentError(409, 'Order cannot be paid')
  }

  if (order.payment_method !== 'ONLINE_DEMO') {
    throw new PaymentError(409, 'This order is not using online demo payment')
  }

  const items = db.prepare(
    `SELECT product_id, quantity, unit_price_millimes
     FROM order_items
     WHERE order_id = ?
     ORDER BY product_id`,
  ).all(orderId)

  const validOrder = verifyOrderHmac(
    {
      id: order.id,
      user_id: order.user_id,
      total_millimes: order.total_millimes,
      payment_method: order.payment_method,
      items,
    },
    order.integrity_hmac,
    hmacKey,
  )

  if (!validOrder) {
    logEvent(db, {
      eventType: 'ORDER_INTEGRITY_FAILED',
      userId,
      details: `order_id=${orderId};payment_refused`,
    })

    throw new PaymentError(409, 'Order integrity check failed')
  }

  return { order, items }
}

function removeExpiredChallenges() {
  const now = Date.now()

  for (const [challengeId, challenge] of demoChallenges) {
    if (challenge.expiresAt <= now) {
      demoChallenges.delete(challengeId)
    }
  }
}

export function startDemoVerification(
  db,
  { userId, orderId },
  { hmacKey = process.env.ORDER_HMAC_KEY } = {},
) {
  const { order } = getVerifiedPendingOrder(db, userId, orderId, hmacKey)

  removeExpiredChallenges()

  // Keep only one active code for this user and order.
  for (const [challengeId, challenge] of demoChallenges) {
    if (challenge.userId === userId && challenge.orderId === orderId) {
      demoChallenges.delete(challengeId)
    }
  }

  const challengeId = randomUUID()
  const demoCode = String(randomInt(0, 1_000_000)).padStart(6, '0')
  const expiresAt = Date.now() + DEMO_CHALLENGE_TTL_MS

  demoChallenges.set(challengeId, {
    userId,
    orderId,
    codeHash: hashCode(demoCode),
    expiresAt,
    attempts: 0,
  })

  logEvent(db, {
    eventType: 'PAYMENT_DEMO_CHALLENGE_STARTED',
    userId,
    details: `order_id=${orderId}`,
  })

  return {
    challengeId,
    demoCode,
    expiresInSeconds: Math.floor(DEMO_CHALLENGE_TTL_MS / 1000),
  }
}

export function completeDemoPayment(
  db,
  { userId, orderId, challengeId, code },
  { hmacKey = process.env.ORDER_HMAC_KEY, privateKeyPem } = {},
) {
  const challenge = demoChallenges.get(challengeId)

  if (
    !challenge ||
    challenge.userId !== userId ||
    challenge.orderId !== orderId ||
    challenge.expiresAt <= Date.now()
  ) {
    demoChallenges.delete(challengeId)
    throw new PaymentError(400, 'Demo code is invalid or expired')
  }

  const submittedHash = hashCode(code)
  const codeMatches = timingSafeEqual(challenge.codeHash, submittedHash)

  if (!codeMatches) {
    challenge.attempts += 1

    logEvent(db, {
      eventType: 'PAYMENT_DEMO_CODE_FAILED',
      userId,
      details: `order_id=${orderId}`,
    })

    if (challenge.attempts >= MAX_DEMO_CODE_ATTEMPTS) {
      demoChallenges.delete(challengeId)
      throw new PaymentError(
        429,
        'Too many incorrect codes. Start the demo verification again.',
      )
    }

    throw new PaymentError(400, 'Demo code is incorrect')
  }

  // Verify the order again at completion, then consume the challenge.
  getVerifiedPendingOrder(db, userId, orderId, hmacKey)
  demoChallenges.delete(challengeId)

  return processPayment(
    db,
    { userId, orderId, outcome: 'SUCCESS' },
    { hmacKey, privateKeyPem },
  )
}

export function processPayment(
  db,
  { userId, orderId, outcome },
  { hmacKey = process.env.ORDER_HMAC_KEY, privateKeyPem } = {},
) {
  if (!ALLOWED_OUTCOMES.has(outcome)) {
    throw new PaymentError(400, 'Invalid payment outcome')
  }

  if (!isPositiveInteger(userId) || !isPositiveInteger(orderId)) {
    throw new PaymentError(404, 'Not found')
  }

  const transaction = db.transaction(() => {
    const order = db.prepare(
      `SELECT o.id, o.user_id, o.status, o.total_millimes,
              o.integrity_hmac,
              COALESCE(opm.method, 'ONLINE_DEMO') AS payment_method
       FROM orders AS o
       LEFT JOIN order_payment_methods AS opm ON opm.order_id = o.id
       WHERE o.id = ? AND o.user_id = ?`,
    ).get(orderId, userId)

    if (!order) {
      throw new PaymentError(404, 'Not found')
    }

    if (order.status !== 'PENDING_PAYMENT') {
      throw new PaymentError(409, 'Order cannot be paid')
    }

    if (order.payment_method !== 'ONLINE_DEMO') {
      throw new PaymentError(409, 'This order is not using online demo payment')
    }

    const items = db.prepare(
      `SELECT product_id, quantity, unit_price_millimes
       FROM order_items
       WHERE order_id = ?
       ORDER BY product_id`,
    ).all(orderId)

    const validOrder = verifyOrderHmac(
      {
        id: order.id,
        user_id: order.user_id,
        total_millimes: order.total_millimes,
        payment_method: order.payment_method,
        items,
      },
      order.integrity_hmac,
      hmacKey,
    )

    if (!validOrder) {
      logEvent(db, {
        eventType: 'ORDER_INTEGRITY_FAILED',
        userId,
        details: `order_id=${orderId};payment_refused`,
      })

      return {
        failure: new PaymentError(409, 'Order integrity check failed'),
      }
    }

    const reference = `PAY-${randomUUID()}`
    const createdAt = new Date().toISOString()

    if (outcome !== 'SUCCESS') {
      const result = db.prepare(
        `INSERT INTO payments
           (order_id, status, amount_millimes, reference, created_at)
         VALUES (?, ?, ?, ?, ?)`,
      ).run(orderId, outcome, order.total_millimes, reference, createdAt)

      const payment = {
        id: Number(result.lastInsertRowid),
        order_id: orderId,
        status: outcome,
        amount_millimes: order.total_millimes,
        reference,
        created_at: createdAt,
        receipt_signature: null,
      }

      logEvent(db, {
        eventType: `PAYMENT_${outcome}`,
        userId,
        details: `payment_id=${payment.id};order_id=${orderId}`,
      })

      return { payment }
    }

    const inserted = db.prepare(
      `INSERT INTO payments
         (order_id, status, amount_millimes, reference, created_at)
       VALUES (?, 'PENDING', ?, ?, ?)`,
    ).run(orderId, order.total_millimes, reference, createdAt)

    const paymentId = Number(inserted.lastInsertRowid)

    const receipt = {
      payment_id: paymentId,
      order_id: orderId,
      user_id: userId,
      amount_millimes: order.total_millimes,
      reference,
      created_at: createdAt,
      status: 'SUCCESS',
    }

    const receiptSignature = signReceipt(receipt, privateKeyPem)

    db.prepare(
      `UPDATE payments
       SET status = 'SUCCESS', receipt_signature = ?
       WHERE id = ?`,
    ).run(receiptSignature, paymentId)

    const orderUpdate = db.prepare(
      `UPDATE orders SET status = 'PAID'
       WHERE id = ? AND user_id = ? AND status = 'PENDING_PAYMENT'`,
    ).run(orderId, userId)

    if (orderUpdate.changes !== 1) {
      throw new PaymentError(409, 'Order cannot be paid')
    }

    logEvent(db, {
      eventType: 'PAYMENT_SUCCESS',
      userId,
      details: `payment_id=${paymentId};order_id=${orderId}`,
    })

    return {
      payment: {
        id: paymentId,
        order_id: orderId,
        status: 'SUCCESS',
        amount_millimes: order.total_millimes,
        reference,
        created_at: createdAt,
        receipt_signature: receiptSignature,
      },
    }
  })

  const result = transaction.immediate()

  if (result.failure) {
    throw result.failure
  }

  return result.payment
}