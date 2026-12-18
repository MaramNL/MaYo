import { decryptField, encryptField } from './cryptoService.js'
import { verifyReceipt } from './signatureService.js'
import {
  computeOrderHmac,
  verifyOrderHmac,
} from './integrityService.js'
import { logEvent } from './auditService.js'

const PAYMENT_METHODS = new Set(['CASH_ON_DELIVERY', 'ONLINE_DEMO'])

export class OrderError extends Error {
  constructor(status, message) {
    super(message)
    this.status = status
  }
}

export function createOrder(
  db,
  {
    userId,
    items,
    shippingInfo,
    paymentMethod = 'ONLINE_DEMO',
  },
  { aesKey = process.env.AES_256_KEY, hmacKey = process.env.ORDER_HMAC_KEY } = {},
) {
  if (!Number.isSafeInteger(userId) || userId <= 0) {
    throw new OrderError(400, 'Invalid order')
  }

  if (!PAYMENT_METHODS.has(paymentMethod)) {
    throw new OrderError(400, 'Invalid payment method')
  }

  if (!Array.isArray(items) || items.length === 0 || items.length > 50) {
    throw new OrderError(400, 'Invalid order items')
  }

  if (
    !shippingInfo ||
    typeof shippingInfo !== 'object' ||
    Array.isArray(shippingInfo)
  ) {
    throw new OrderError(400, 'Invalid shipping information')
  }

  const seenProductIds = new Set()
  const requestedItems = items.map((item) => {
    if (
      !Number.isSafeInteger(item?.productId) ||
      item.productId <= 0 ||
      !Number.isSafeInteger(item?.quantity) ||
      item.quantity <= 0 ||
      item.quantity > 99 ||
      seenProductIds.has(item.productId)
    ) {
      throw new OrderError(400, 'Invalid order items')
    }

    seenProductIds.add(item.productId)
    return { productId: item.productId, quantity: item.quantity }
  })

  const shippingJson = JSON.stringify(shippingInfo)
  if (Buffer.byteLength(shippingJson, 'utf8') > 5000) {
    throw new OrderError(400, 'Shipping information is too large')
  }

  const encryptedShipping = encryptField(shippingJson, aesKey)

  const transaction = db.transaction(() => {
    const getProduct = db.prepare(
      `SELECT id, price_millimes, stock_quantity
       FROM products
       WHERE id = ?`,
    )

    const pricedItems = requestedItems.map(({ productId, quantity }) => {
      const product = getProduct.get(productId)

      if (!product || product.stock_quantity < quantity) {
        throw new OrderError(409, 'Product unavailable or insufficient stock')
      }

      return {
        product_id: product.id,
        quantity,
        unit_price_millimes: product.price_millimes,
      }
    })

    const totalMillimes = pricedItems.reduce(
      (sum, item) => sum + item.quantity * item.unit_price_millimes,
      0,
    )

    if (!Number.isSafeInteger(totalMillimes) || totalMillimes <= 0) {
      throw new OrderError(400, 'Invalid order total')
    }

    const insertedOrder = db.prepare(
      `INSERT INTO orders (user_id, total_millimes, shipping_info_enc)
       VALUES (?, ?, ?)`,
    ).run(userId, totalMillimes, encryptedShipping)

    const orderId = Number(insertedOrder.lastInsertRowid)

    db.prepare(
      `INSERT INTO order_payment_methods (order_id, method)
       VALUES (?, ?)`,
    ).run(orderId, paymentMethod)

    const insertItem = db.prepare(
      `INSERT INTO order_items
         (order_id, product_id, quantity, unit_price_millimes)
       VALUES (?, ?, ?, ?)`,
    )

    const reduceStock = db.prepare(
      `UPDATE products
       SET stock_quantity = stock_quantity - ?
       WHERE id = ? AND stock_quantity >= ?`,
    )

    for (const item of pricedItems) {
      insertItem.run(
        orderId,
        item.product_id,
        item.quantity,
        item.unit_price_millimes,
      )

      const stockChange = reduceStock.run(
        item.quantity,
        item.product_id,
        item.quantity,
      )

      if (stockChange.changes !== 1) {
        throw new OrderError(409, 'Product unavailable or insufficient stock')
      }
    }

    const signature = computeOrderHmac(
      {
        id: orderId,
        user_id: userId,
        total_millimes: totalMillimes,
        payment_method: paymentMethod,
        items: pricedItems,
      },
      hmacKey,
    )

    db.prepare('UPDATE orders SET integrity_hmac = ? WHERE id = ?')
      .run(signature, orderId)

    logEvent(db, {
      eventType: 'ORDER_CREATED',
      userId,
      details: `order_id=${orderId}`,
    })

    return {
      id: orderId,
      status: 'PENDING_PAYMENT',
      payment_method: paymentMethod,
      total_millimes: totalMillimes,
      items: pricedItems,
    }
  })

  return transaction.immediate()
}

export function getOrderForUser(
  db,
  userId,
  orderId,
  { aesKey = process.env.AES_256_KEY, hmacKey = process.env.ORDER_HMAC_KEY } = {},
) {
  if (
    !Number.isSafeInteger(userId) || userId <= 0 ||
    !Number.isSafeInteger(orderId) || orderId <= 0
  ) {
    throw new OrderError(404, 'Not found')
  }

  const order = db.prepare(
    `SELECT o.id, o.user_id, o.status, o.total_millimes,
            o.shipping_info_enc, o.integrity_hmac, o.created_at,
            COALESCE(opm.method, 'ONLINE_DEMO') AS payment_method
     FROM orders AS o
     LEFT JOIN order_payment_methods AS opm ON opm.order_id = o.id
     WHERE o.id = ? AND o.user_id = ?`,
  ).get(orderId, userId)

  if (!order) {
    throw new OrderError(404, 'Not found')
  }

  const items = db.prepare(
    `SELECT oi.product_id, oi.quantity, oi.unit_price_millimes,
            p.name AS product_name
     FROM order_items AS oi
     JOIN products AS p ON p.id = oi.product_id
     WHERE oi.order_id = ?
     ORDER BY oi.product_id`,
  ).all(orderId)

  const signedOrder = {
    id: order.id,
    user_id: order.user_id,
    total_millimes: order.total_millimes,
    payment_method: order.payment_method,
    items: items.map(({ product_id, quantity, unit_price_millimes }) => ({
      product_id,
      quantity,
      unit_price_millimes,
    })),
  }

  if (!verifyOrderHmac(signedOrder, order.integrity_hmac, hmacKey)) {
    logEvent(db, {
      eventType: 'ORDER_INTEGRITY_FAILED',
      userId,
      details: `order_id=${orderId}`,
    })
    throw new OrderError(409, 'Order integrity check failed')
  }

  let shippingInfo

  try {
    shippingInfo = JSON.parse(decryptField(order.shipping_info_enc, aesKey))
  } catch {
    logEvent(db, {
      eventType: 'ORDER_INTEGRITY_FAILED',
      userId,
      details: `shipping_data_invalid_for_order=${orderId}`,
    })
    throw new OrderError(409, 'Order integrity check failed')
  }

  return {
    id: order.id,
    user_id: order.user_id,
    status: order.status,
    payment_method: order.payment_method,
    total_millimes: order.total_millimes,
    created_at: order.created_at,
    shippingInfo,
    items: items.map((item) => ({
      product_id: item.product_id,
      product_name: item.product_name,
      quantity: item.quantity,
      unit_price_millimes: item.unit_price_millimes,
    })),
  }
}

function getVerifiedPayments(db, order, publicKeyPem) {
  const paymentRows = db.prepare(
    `SELECT id, status, amount_millimes, reference,
            receipt_signature, created_at
     FROM payments
     WHERE order_id = ?
     ORDER BY created_at, id`,
  ).all(order.id)

  return paymentRows.map((payment) => {
    if (payment.status !== 'SUCCESS') {
      return { ...payment, receipt_valid: null }
    }

    const receipt = {
      payment_id: payment.id,
      order_id: order.id,
      user_id: order.user_id,
      amount_millimes: payment.amount_millimes,
      reference: payment.reference,
      created_at: payment.created_at,
      status: payment.status,
    }

    if (!verifyReceipt(receipt, payment.receipt_signature, publicKeyPem)) {
      logEvent(db, {
        eventType: 'PAYMENT_SIGNATURE_FAILED',
        userId: order.user_id,
        details: `payment_id=${payment.id};order_id=${order.id}`,
      })

      throw new OrderError(409, 'Receipt integrity check failed')
    }

    return { ...payment, receipt_valid: true }
  })
}

export function listOrdersForUser(
  db,
  userId,
  {
    aesKey = process.env.AES_256_KEY,
    hmacKey = process.env.ORDER_HMAC_KEY,
    publicKeyPem,
  } = {},
) {
  if (!Number.isSafeInteger(userId) || userId <= 0) {
    throw new OrderError(401, 'Authentication required')
  }

  const orders = db.prepare(
    `SELECT id
     FROM orders
     WHERE user_id = ?
     ORDER BY created_at DESC, id DESC`,
  ).all(userId)

  return orders.map(({ id }) => {
    const order = getOrderForUser(db, userId, id, { aesKey, hmacKey })
    const payments = getVerifiedPayments(db, order, publicKeyPem)

    return {
      id: order.id,
      status: order.status,
      payment_method: order.payment_method,
      total_millimes: order.total_millimes,
      created_at: order.created_at,
      items: order.items,
      payments,
    }
  })
}

export function listAllOrdersForAdmin(
  db,
  {
    aesKey = process.env.AES_256_KEY,
    hmacKey = process.env.ORDER_HMAC_KEY,
    publicKeyPem,
  } = {},
) {
  const rows = db.prepare(
    `SELECT o.id, o.user_id, u.email, u.full_name
     FROM orders AS o
     JOIN users AS u ON u.id = o.user_id
     ORDER BY o.created_at DESC, o.id DESC`,
  ).all()

  return rows.map((row) => {
    const order = getOrderForUser(
      db,
      row.user_id,
      row.id,
      { aesKey, hmacKey },
    )
    const payments = getVerifiedPayments(db, order, publicKeyPem)

    return {
      ...order,
      customer: {
        id: row.user_id,
        email: row.email,
        fullName: row.full_name,
      },
      payments,
    }
  })
}