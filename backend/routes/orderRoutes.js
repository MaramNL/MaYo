import { Router } from 'express'
import { z } from 'zod'
import { HttpError } from '../middlewares/errorHandler.js'
import { authenticate } from '../middlewares/authenticate.js'
import { authorize } from '../middlewares/authorize.js'
import {
  createOrder,
  getOrderForUser,
  listOrdersForUser,
  listAllOrdersForAdmin,
  OrderError,
} from '../services/orderService.js'
import {
  startDemoVerification,
  completeDemoPayment,
  PaymentError,
} from '../services/paymentService.js'
import { logEvent } from '../services/auditService.js'

const router = Router()

const createOrderSchema = z.object({
  items: z.array(
    z.object({
      productId: z.number().int().positive(),
      quantity: z.number().int().positive().max(99),
    }),
  ).min(1).max(50),
  shippingInfo: z.object({
    fullName: z.string().trim().min(1).max(100),
    address: z.string().trim().min(3).max(200),
    city: z.string().trim().min(1).max(100),
    postalCode: z.string().trim().min(1).max(20),
    phone: z.string().trim().min(6).max(30),
  }),
  paymentMethod: z.enum(['CASH_ON_DELIVERY', 'ONLINE_DEMO'])
    .default('ONLINE_DEMO'),
})

const emptyBodySchema = z.object({}).strict()

const verifyDemoPaymentSchema = z.object({
  challengeId: z.string().uuid(),
  code: z.string().regex(/^\d{6}$/),
}).strict()

function getOrderId(req, next) {
  const orderId = Number(req.params.id)

  if (!Number.isSafeInteger(orderId) || orderId <= 0) {
    next(new HttpError(404, 'Not found'))
    return null
  }

  return orderId
}

function handleServiceError(error, next, ErrorType) {
  if (error instanceof ErrorType) {
    return next(new HttpError(error.status, error.message))
  }

  return next(error)
}

// Admin order list. Keep this before the /:id route.
router.get(
  '/admin',
  authenticate,
  authorize('ADMIN'),
  (req, res, next) => {
    const db = req.app.locals.db

    try {
      const orders = listAllOrdersForAdmin(db, {
        hmacKey: req.app.locals.orderHmacKey,
        publicKeyPem: req.app.locals.receiptPublicKey,
      })

      logEvent(db, {
        eventType: 'ADMIN_ORDERS_VIEWED',
        userId: req.auth.userId,
        ipAddress: req.ip ?? null,
        details: `orders_count=${orders.length}`,
      })

      return res.json({ orders })
    } catch (error) {
      return handleServiceError(error, next, OrderError)
    }
  },
)

router.post(
  '/',
  authenticate,
  authorize('CUSTOMER'),
  (req, res, next) => {
    const parsed = createOrderSchema.safeParse(req.body)

    if (!parsed.success) {
      return next(new HttpError(400, 'Invalid order data'))
    }

    try {
      const order = createOrder(
        req.app.locals.db,
        {
          userId: req.auth.userId,
          items: parsed.data.items,
          shippingInfo: parsed.data.shippingInfo,
          paymentMethod: parsed.data.paymentMethod,
        },
        {
          aesKey: req.app.locals.aesKey,
          hmacKey: req.app.locals.orderHmacKey,
        },
      )

      return res.status(201).json({ order })
    } catch (error) {
      return handleServiceError(error, next, OrderError)
    }
  },
)

router.get(
  '/',
  authenticate,
  authorize('CUSTOMER'),
  (req, res, next) => {
    try {
      const orders = listOrdersForUser(
        req.app.locals.db,
        req.auth.userId,
        {
          aesKey: req.app.locals.aesKey,
          hmacKey: req.app.locals.orderHmacKey,
          publicKeyPem: req.app.locals.receiptPublicKey,
        },
      )

      return res.json({ orders })
    } catch (error) {
      return handleServiceError(error, next, OrderError)
    }
  },
)

router.get(
  '/:id',
  authenticate,
  authorize('CUSTOMER'),
  (req, res, next) => {
    const orderId = getOrderId(req, next)
    if (orderId === null) return

    try {
      const order = getOrderForUser(
        req.app.locals.db,
        req.auth.userId,
        orderId,
        {
          aesKey: req.app.locals.aesKey,
          hmacKey: req.app.locals.orderHmacKey,
        },
      )

      return res.json({ order })
    } catch (error) {
      return handleServiceError(error, next, OrderError)
    }
  },
)

router.post(
  '/:id/payments/demo-challenge',
  authenticate,
  authorize('CUSTOMER'),
  (req, res, next) => {
    const body = emptyBodySchema.safeParse(req.body ?? {})

    if (!body.success) {
      return next(new HttpError(400, 'Invalid payment request'))
    }

    const orderId = getOrderId(req, next)
    if (orderId === null) return

    try {
      const challenge = startDemoVerification(
        req.app.locals.db,
        {
          userId: req.auth.userId,
          orderId,
        },
        {
          hmacKey: req.app.locals.orderHmacKey,
        },
      )

      return res.status(201).json({ challenge })
    } catch (error) {
      return handleServiceError(error, next, PaymentError)
    }
  },
)

router.post(
  '/:id/payments/verify',
  authenticate,
  authorize('CUSTOMER'),
  (req, res, next) => {
    const parsed = verifyDemoPaymentSchema.safeParse(req.body)

    if (!parsed.success) {
      return next(new HttpError(400, 'Invalid verification code'))
    }

    const orderId = getOrderId(req, next)
    if (orderId === null) return

    try {
      const payment = completeDemoPayment(
        req.app.locals.db,
        {
          userId: req.auth.userId,
          orderId,
          challengeId: parsed.data.challengeId,
          code: parsed.data.code,
        },
        {
          hmacKey: req.app.locals.orderHmacKey,
          privateKeyPem: req.app.locals.receiptPrivateKey,
        },
      )

      return res.status(201).json({ payment })
    } catch (error) {
      return handleServiceError(error, next, PaymentError)
    }
  },
)

export default router