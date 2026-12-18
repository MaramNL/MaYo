import { useEffect, useState } from 'react'
import './App.css'

const API_URL = 'https://localhost:3000'

async function apiRequest(path, { method = 'GET', body } = {}) {
  const response = await fetch(`${API_URL}${path}`, {
    method,
    credentials: 'include',
    ...(body === undefined
      ? {}
      : {
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        }),
  })

  const data =
    response.status === 204 ? null : await response.json().catch(() => null)

  if (!response.ok) {
    throw new Error(data?.error?.message || 'The request could not be completed.')
  }

  return data
}

function formatPrice(priceMillimes) {
  const priceTnd = Number(priceMillimes) / 1000
  if (!Number.isFinite(priceTnd)) return 'Price unavailable'

  return new Intl.NumberFormat('fr-TN', {
    style: 'currency',
    currency: 'TND',
  }).format(priceTnd)
}

function getImageUrl(imagePath) {
  if (!imagePath) return null
  if (/^https?:\/\//i.test(imagePath)) return imagePath
  return `${API_URL}/${imagePath.replace(/^\/+/, '')}`
}

function getTotpSecret(provisioningUri) {
  try {
    return new URL(provisioningUri).searchParams.get('secret') || ''
  } catch {
    return ''
  }
}

function AuthPanel({ initialMode, onClose, onAuthenticated }) {
  const [mode, setMode] = useState(initialMode)
  const [stage, setStage] = useState('credentials')
  const [fullName, setFullName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [provisioningUri, setProvisioningUri] = useState('')
  const [accountCreated, setAccountCreated] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function continueToMfa() {
    const login = await apiRequest('/api/auth/login', {
      method: 'POST',
      body: { email, password },
    })

    if (login.mfaSetupRequired) {
      const enrollment = await apiRequest('/api/auth/totp/enroll', {
        method: 'POST',
        body: {},
      })
      setProvisioningUri(enrollment.provisioningUri)
      setStage('setup')
    } else {
      setStage('verify')
    }
  }

  async function submitCredentials(event) {
    event.preventDefault()
    setError('')
    setBusy(true)

    let wasCreated = false

    try {
      if (mode === 'register') {
        await apiRequest('/api/auth/register', {
          method: 'POST',
          body: { fullName, email, password },
        })
        wasCreated = true
        setAccountCreated(true)
      }

      await continueToMfa()
    } catch (requestError) {
      if (wasCreated) {
        setMode('login')
        setError('Your account was created. Sign in to continue MFA setup.')
      } else {
        setError(requestError.message)
      }
    } finally {
      setBusy(false)
    }
  }

  async function submitCode(event) {
    event.preventDefault()
    setError('')
    setBusy(true)

    try {
      await apiRequest('/api/auth/totp/verify', {
        method: 'POST',
        body: { code },
      })

      const profile = await apiRequest('/api/auth/me')
      onAuthenticated(profile.user)
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setBusy(false)
    }
  }

  function changeMode(nextMode) {
    setMode(nextMode)
    setStage('credentials')
    setError('')
    setAccountCreated(false)
  }

  const secret = getTotpSecret(provisioningUri)

  return (
    <div className="auth-overlay">
      <section
        className="auth-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby="auth-title"
      >
        <button className="auth-close" type="button" onClick={onClose}>
          Close
        </button>

        {stage === 'credentials' && (
          <>
            <p className="eyebrow">Secure account</p>
            <h2 id="auth-title">
              {mode === 'register' ? 'Create your account' : 'Sign in'}
            </h2>

            <form className="auth-form" onSubmit={submitCredentials}>
              {mode === 'register' && (
                <label>
                  Full name
                  <input
                    required
                    maxLength={100}
                    autoComplete="name"
                    value={fullName}
                    onChange={(event) => setFullName(event.target.value)}
                  />
                </label>
              )}

              <label>
                Email
                <input
                  required
                  type="email"
                  maxLength={254}
                  autoComplete="email"
                  value={email}
                  onChange={(event) => setEmail(event.target.value)}
                />
              </label>

              <label>
                Password
                <input
                  required
                  type="password"
                  minLength={mode === 'register' ? 12 : undefined}
                  autoComplete={
                    mode === 'register' ? 'new-password' : 'current-password'
                  }
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                />
              </label>

              {mode === 'register' && (
                <p className="auth-help">
                  Use at least 12 characters. You’ll set up an authenticator
                  code after creating your account.
                </p>
              )}

              {error && <p className="auth-error" role="alert">{error}</p>}

              <button className="auth-primary" type="submit" disabled={busy}>
                {busy
                  ? 'Please wait…'
                  : mode === 'register'
                    ? 'Create account'
                    : 'Continue'}
              </button>
            </form>

            <p className="auth-switch">
              {mode === 'register' ? 'Already have an account?' : 'New here?'}{' '}
              <button
                type="button"
                onClick={() =>
                  changeMode(mode === 'register' ? 'login' : 'register')
                }
              >
                {mode === 'register' ? 'Sign in' : 'Create an account'}
              </button>
            </p>
          </>
        )}

        {stage === 'setup' && (
          <>
            <p className="eyebrow">Two-step security</p>
            <h2 id="auth-title">Set up your authenticator</h2>
            {accountCreated && (
              <p className="auth-help">Your account was created successfully.</p>
            )}
            <p className="auth-help">
              In your authenticator app, choose “enter setup key”. Select
              time-based codes, then enter this key:
            </p>
            <p className="auth-secret">{secret || 'Setup key unavailable'}</p>
            <p className="auth-help">
              Keep this setup key private. Enter the current six-digit code
              from your authenticator below.
            </p>

            <form className="auth-form" onSubmit={submitCode}>
              <label>
                Six-digit code
                <input
                  required
                  inputMode="numeric"
                  pattern="[0-9]{6}"
                  maxLength={6}
                  autoComplete="one-time-code"
                  value={code}
                  onChange={(event) =>
                    setCode(event.target.value.replace(/\D/g, '').slice(0, 6))
                  }
                />
              </label>
              {error && <p className="auth-error" role="alert">{error}</p>}
              <button className="auth-primary" type="submit" disabled={busy}>
                {busy ? 'Checking…' : 'Verify and finish setup'}
              </button>
            </form>
          </>
        )}

        {stage === 'verify' && (
          <>
            <p className="eyebrow">Two-step security</p>
            <h2 id="auth-title">Verify your sign-in</h2>
            <p className="auth-help">
              Enter the current six-digit code from your authenticator app.
            </p>

            <form className="auth-form" onSubmit={submitCode}>
              <label>
                Six-digit code
                <input
                  required
                  inputMode="numeric"
                  pattern="[0-9]{6}"
                  maxLength={6}
                  autoComplete="one-time-code"
                  value={code}
                  onChange={(event) =>
                    setCode(event.target.value.replace(/\D/g, '').slice(0, 6))
                  }
                />
              </label>
              {error && <p className="auth-error" role="alert">{error}</p>}
              <button className="auth-primary" type="submit" disabled={busy}>
                {busy ? 'Checking…' : 'Verify code'}
              </button>
            </form>
          </>
        )}
      </section>
    </div>
  )
}

function ProductDetailsPanel({ product, onClose, onAdd, canOrder = true }) {
  const [imageFailed, setImageFailed] = useState(false)
  const imageUrl = getImageUrl(product.image_path)

  return (
    <div className="auth-overlay">
      <section
        className="auth-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby="product-detail-title"
      >
        <button className="auth-close" type="button" onClick={onClose}>
          Close
        </button>
        <p className="eyebrow">Handmade piece</p>

        <div style={{ marginTop: 20 }}>
          {imageUrl && !imageFailed ? (
            <img
              src={imageUrl}
              alt={product.name}
              onError={() => setImageFailed(true)}
              style={{
                width: '100%',
                maxHeight: 360,
                objectFit: 'cover',
                borderRadius: 8,
              }}
            />
          ) : (
            <div className="product-image">
              <span className="image-placeholder" aria-hidden="true">A</span>
            </div>
          )}
        </div>

        <h2 id="product-detail-title">{product.name}</h2>
        <p className="product-description">
          {product.description || 'A handmade piece.'}
        </p>
        <p className="product-price">{formatPrice(product.price_millimes)}</p>
        {canOrder && (
          <button
            className="auth-primary"
            type="button"
            style={{ width: '100%' }}
            onClick={() => {
              onAdd(product)
              onClose()
            }}
          >
            Add to cart
          </button>
        )}
      </section>
    </div>
  )
}

function BasketPanel({
  items,
  isSignedIn,
  onClose,
  onQuantityChange,
  onRemove,
  onCheckout,
}) {
  const totalMillimes = items.reduce(
    (total, item) => total + Number(item.price_millimes) * item.quantity,
    0,
  )

  return (
    <div className="auth-overlay">
      <section
        className="auth-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby="basket-title"
      >
        <button className="auth-close" type="button" onClick={onClose}>
          Close
        </button>
        <p className="eyebrow">Your selection</p>
        <h2 id="basket-title">My Cart</h2>

        {items.length === 0 ? (
          <p className="auth-help">Your cart is empty.</p>
        ) : (
          <>
            {items.map((item) => (
              <div className="cart-row" key={item.id}>
                <div>
                  <strong>{item.name}</strong>
                  <p className="auth-help">
                    {formatPrice(item.price_millimes)} each
                  </p>
                </div>
                <div className="cart-controls">
                  <button
                    type="button"
                    aria-label={`Decrease quantity of ${item.name}`}
                    onClick={() => onQuantityChange(item.id, -1)}
                  >
                    −
                  </button>
                  <span>{item.quantity}</span>
                  <button
                    type="button"
                    aria-label={`Increase quantity of ${item.name}`}
                    onClick={() => onQuantityChange(item.id, 1)}
                  >
                    +
                  </button>
                  <button type="button" onClick={() => onRemove(item.id)}>
                    Remove
                  </button>
                </div>
              </div>
            ))}

            <p className="product-price">
              Total: {formatPrice(totalMillimes)}
            </p>
            <button
              className="auth-primary"
              type="button"
              style={{ width: '100%' }}
              onClick={onCheckout}
            >
              Continue to checkout
            </button>
            {!isSignedIn && (
              <p className="auth-help">
                Sign in with your authenticator to place an order.
              </p>
            )}
          </>
        )}
      </section>
    </div>
  )
}

function CheckoutPanel({ items, user, onClose, onOrderCreated }) {
  const [shippingInfo, setShippingInfo] = useState({
    fullName: user?.fullName || '',
    address: '',
    city: '',
    postalCode: '',
    phone: '',
  })
  const [paymentMethod, setPaymentMethod] = useState('CASH_ON_DELIVERY')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const totalMillimes = items.reduce(
    (total, item) => total + Number(item.price_millimes) * item.quantity,
    0,
  )

  function updateField(event) {
    const { name, value } = event.target
    setShippingInfo((current) => ({ ...current, [name]: value }))
  }

  async function submitOrder(event) {
    event.preventDefault()
    setError('')
    setBusy(true)

    try {
      const result = await apiRequest('/api/orders', {
        method: 'POST',
        body: {
          items: items.map((item) => ({
            productId: item.id,
            quantity: item.quantity,
          })),
          shippingInfo,
          paymentMethod,
        },
      })

      onOrderCreated(result.order)
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="auth-overlay">
      <section
        className="auth-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby="checkout-title"
      >
        <button className="auth-close" type="button" onClick={onClose}>
          Close
        </button>

        <p className="eyebrow">Delivery details</p>
        <h2 id="checkout-title">Checkout</h2>
        <p className="auth-help">
          Your shipping details are encrypted before they are stored.
        </p>
        <p className="product-price">
          Order total: {formatPrice(totalMillimes)}
        </p>

        <form className="auth-form" onSubmit={submitOrder}>
          <label>
            Full name
            <input
              required
              name="fullName"
              maxLength={100}
              autoComplete="name"
              value={shippingInfo.fullName}
              onChange={updateField}
            />
          </label>

          <label>
            Address
            <input
              required
              name="address"
              minLength={3}
              maxLength={200}
              autoComplete="street-address"
              value={shippingInfo.address}
              onChange={updateField}
            />
          </label>

          <label>
            City
            <input
              required
              name="city"
              maxLength={100}
              autoComplete="address-level2"
              value={shippingInfo.city}
              onChange={updateField}
            />
          </label>

          <label>
            Postal code
            <input
              required
              name="postalCode"
              maxLength={20}
              autoComplete="postal-code"
              value={shippingInfo.postalCode}
              onChange={updateField}
            />
          </label>

          <label>
            Phone
            <input
              required
              name="phone"
              type="tel"
              minLength={6}
              maxLength={30}
              autoComplete="tel"
              value={shippingInfo.phone}
              onChange={updateField}
            />
          </label>

          <fieldset>
            <legend>Choose a payment method</legend>

            <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <input
                type="radio"
                name="paymentMethod"
                value="CASH_ON_DELIVERY"
                checked={paymentMethod === 'CASH_ON_DELIVERY'}
                onChange={(event) => setPaymentMethod(event.target.value)}
                style={{ width: 'auto' }}
              />
              Cash on delivery
            </label>

            <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <input
                type="radio"
                name="paymentMethod"
                value="ONLINE_DEMO"
                checked={paymentMethod === 'ONLINE_DEMO'}
                onChange={(event) => setPaymentMethod(event.target.value)}
                style={{ width: 'auto' }}
              />
              Online payment (demo)
            </label>
          </fieldset>

          {paymentMethod === 'ONLINE_DEMO' && (
            <p className="auth-help">
              Demo only. You’ll enter fake card details and a demo code. No
              bank is contacted, and no card details are sent to the server.
            </p>
          )}

          {error && <p className="auth-error" role="alert">{error}</p>}

          <button className="auth-primary" type="submit" disabled={busy}>
            {busy ? 'Creating order…' : 'Place order'}
          </button>
        </form>
      </section>
    </div>
  )
}

function PaymentPanel({ order, onClose }) {
  const isCashOnDelivery = order?.payment_method === 'CASH_ON_DELIVERY'
  const orderId = order?.id ?? order?.orderId ?? order?.order_id

  const [step, setStep] = useState(isCashOnDelivery ? 'cod' : 'card')
  const [cardholder, setCardholder] = useState('')
  const [cardNumber, setCardNumber] = useState('')
  const [expiry, setExpiry] = useState('')
  const [challenge, setChallenge] = useState(null)
  const [code, setCode] = useState('')
  const [payment, setPayment] = useState(null)
  const [receiptValid, setReceiptValid] = useState(null)
  const [receiptChecking, setReceiptChecking] = useState(false)
  const [receiptError, setReceiptError] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function startVerification(event) {
    event.preventDefault()
    setError('')
    setBusy(true)

    try {
      // Card fields are intentionally not included in this request.
      const result = await apiRequest(
        `/api/orders/${orderId}/payments/demo-challenge`,
        {
          method: 'POST',
          body: {},
        },
      )

      setChallenge(result.challenge)
      setCardholder('')
      setCardNumber('')
      setExpiry('')
      setStep('verify')
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setBusy(false)
    }
  }

  async function verifyCode(event) {
    event.preventDefault()
    setError('')
    setReceiptError('')
    setReceiptValid(null)
    setBusy(true)

    try {
      const result = await apiRequest(
        `/api/orders/${orderId}/payments/verify`,
        {
          method: 'POST',
          body: {
            challengeId: challenge.challengeId,
            code,
          },
        },
      )

      setPayment(result.payment)
      setStep('complete')

      setReceiptChecking(true)
      try {
        const history = await apiRequest('/api/orders')
        const savedOrder = history.orders.find(
          (item) => Number(item.id) === Number(orderId),
        )
        const savedPayment = savedOrder?.payments?.find(
          (item) => Number(item.id) === Number(result.payment.id),
        )

        if (!savedPayment) {
          throw new Error('Receipt verification result was not found.')
        }

        setReceiptValid(savedPayment.receipt_valid === true)
      } catch {
        setReceiptError(
          'The payment succeeded, but the receipt could not be verified.',
        )
      } finally {
        setReceiptChecking(false)
      }
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="auth-overlay">
      <section
        className="auth-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby="payment-title"
      >
        <button className="auth-close" type="button" onClick={onClose}>
          Close
        </button>

        <p className="eyebrow">Order confirmation</p>
        <h2 id="payment-title">
          {isCashOnDelivery ? 'Order placed' : 'Online payment (demo)'}
        </h2>

        <p className="auth-help">Order number: {orderId}</p>
        <p className="product-price">
          Amount: {formatPrice(order?.total_millimes)}
        </p>

        {isCashOnDelivery && (
          <div aria-live="polite">
            <p className="auth-help">
              Your order is confirmed. Pay in cash when it is delivered.
            </p>
            <p className="auth-help">
              The order will appear in My Orders as payment due on delivery.
              No payment receipt is created until a payment is recorded.
            </p>
          </div>
        )}

        {!isCashOnDelivery && step === 'card' && (
          <>
            <p className="auth-help">
              Simulation only. Enter fake test details. This form does not
              contact a bank, and the details are not sent to MaYo’s server.
            </p>

            <form className="auth-form" onSubmit={startVerification}>
              <label>
                Cardholder name
                <input
                  required
                  maxLength={100}
                  autoComplete="off"
                  value={cardholder}
                  onChange={(event) => setCardholder(event.target.value)}
                />
              </label>

              <label>
                Test card number
                <input
                  required
                  type="text"
                  inputMode="numeric"
                  autoComplete="off"
                  minLength={12}
                  maxLength={19}
                  value={cardNumber}
                  onChange={(event) =>
                    setCardNumber(
                      event.target.value.replace(/\D/g, '').slice(0, 19),
                    )
                  }
                />
              </label>

              <label>
                Expiry date (MM/YY)
                <input
                  required
                  type="text"
                  inputMode="numeric"
                  autoComplete="off"
                  placeholder="MM/YY"
                  pattern="(0[1-9]|1[0-2])/[0-9]{2}"
                  maxLength={5}
                  value={expiry}
                  onChange={(event) => setExpiry(event.target.value)}
                />
              </label>

              {error && <p className="auth-error" role="alert">{error}</p>}

              <button className="auth-primary" type="submit" disabled={busy}>
                {busy ? 'Preparing demo…' : 'Continue to demo verification'}
              </button>
            </form>
          </>
        )}

        {!isCashOnDelivery && step === 'verify' && challenge && (
          <>
            <p className="auth-help">
              This is a demo code shown by MaYo. It was not sent by SMS and
              does not verify a real card.
            </p>

            <p className="auth-secret">
              Demo verification code: <strong>{challenge.demoCode}</strong>
            </p>

            <form className="auth-form" onSubmit={verifyCode}>
              <label>
                Enter the six-digit demo code
                <input
                  required
                  inputMode="numeric"
                  pattern="[0-9]{6}"
                  maxLength={6}
                  autoComplete="off"
                  value={code}
                  onChange={(event) =>
                    setCode(event.target.value.replace(/\D/g, '').slice(0, 6))
                  }
                />
              </label>

              {error && <p className="auth-error" role="alert">{error}</p>}

              <button className="auth-primary" type="submit" disabled={busy}>
                {busy ? 'Verifying…' : 'Verify and complete demo payment'}
              </button>
            </form>
          </>
        )}

        {!isCashOnDelivery && step === 'complete' && payment && (
          <div aria-live="polite">
            <p className="auth-help">
              Payment status: <strong>{payment.status}</strong>
            </p>
            <p className="auth-help">
              Payment reference: {payment.reference}
            </p>

            {receiptChecking && (
              <p className="auth-help" role="status">
                Verifying receipt signature…
              </p>
            )}

            {receiptValid === true && (
              <p className="auth-help">
                Receipt signature verified successfully.
              </p>
            )}

            {receiptError && (
              <p className="auth-error" role="alert">{receiptError}</p>
            )}
          </div>
        )}

        {busy && <p className="auth-help" role="status">Please wait…</p>}
      </section>
    </div>
  )
}

function OrdersPanel({ onClose }) {
  const [orders, setOrders] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true

    apiRequest('/api/orders')
      .then((result) => {
        if (active) {
          setOrders(Array.isArray(result.orders) ? result.orders : [])
        }
      })
      .catch((requestError) => {
        if (active) setError(requestError.message)
      })
      .finally(() => {
        if (active) setLoading(false)
      })

    return () => {
      active = false
    }
  }, [])

  return (
    <div className="auth-overlay">
      <section
        className="auth-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby="orders-title"
      >
        <button className="auth-close" type="button" onClick={onClose}>
          Close
        </button>
        <p className="eyebrow">Your account</p>
        <h2 id="orders-title">My Orders</h2>
        <p className="auth-help">
          Order integrity and successful receipt signatures are checked when
          your history loads.
        </p>

        {loading && <p className="auth-help" role="status">Loading orders…</p>}
        {error && <p className="auth-error" role="alert">{error}</p>}
        {!loading && !error && orders.length === 0 && (
          <p className="auth-help">You don’t have any orders yet.</p>
        )}

        {!loading && !error && orders.length > 0 && (
          <div className="panel-list">
            {orders.map((order) => (
              <article className="panel-card" key={order.id}>
                <h3>Order #{order.id}</h3>
                <p className="auth-help">
                  Status: <strong>{order.status}</strong>
                </p>
                <p className="auth-help">
                  Date: {new Date(order.created_at).toLocaleString()}
                </p>
                <p className="product-price">
                  Total: {formatPrice(order.total_millimes)}
                </p>

                <ul>
                  {order.items.map((item, index) => (
                    <li key={`${order.id}-${item.product_id}-${index}`}>
                      {item.product_name} × {item.quantity}
                    </li>
                  ))}
                </ul>

                {order.payments.length === 0 && (
                  <p className="auth-help">Payment pending.</p>
                )}

                {order.payments.map((payment) => (
                  <div key={payment.id}>
                    <p className="auth-help">
                      Payment: <strong>{payment.status}</strong>
                    </p>
                    {payment.status === 'SUCCESS' &&
                      payment.receipt_valid === true && (
                        <p className="auth-help">
                          Receipt signature verified.
                        </p>
                      )}
                    {payment.status !== 'SUCCESS' && (
                      <p className="auth-help">
                        No successful receipt for this payment.
                      </p>
                    )}
                  </div>
                ))}
              </article>
            ))}
          </div>
        )}
      </section>
    </div>
  )
}
function AdminOrdersPanel({ onClose }) {
  const [orders, setOrders] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true

    apiRequest('/api/orders/admin')
      .then((result) => {
        if (active) setOrders(Array.isArray(result.orders) ? result.orders : [])
      })
      .catch((requestError) => {
        if (active) setError(requestError.message)
      })
      .finally(() => {
        if (active) setLoading(false)
      })

    return () => {
      active = false
    }
  }, [])

  return (
    <div className="auth-overlay">
      <section
        className="auth-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby="admin-orders-title"
      >
        <button className="auth-close" type="button" onClick={onClose}>
          Close
        </button>
        <p className="eyebrow">Administrator only</p>
        <h2 id="admin-orders-title">Manage orders</h2>
        <p className="auth-help">
          Customer and delivery details are visible to administrators for order
          fulfillment. Order and receipt integrity are checked when this list
          loads.
        </p>

        {loading && <p className="auth-help" role="status">Loading all orders…</p>}
        {error && <p className="auth-error" role="alert">{error}</p>}
        {!loading && !error && orders.length === 0 && (
          <p className="auth-help">There are no orders yet.</p>
        )}

        {!loading && !error && orders.length > 0 && (
          <div className="panel-list">
            {orders.map((order) => (
              <article className="panel-card" key={order.id}>
                <h3>Order #{order.id}</h3>
                <p className="auth-help">
                  Status: <strong>{order.status}</strong>
                </p>
                <p className="auth-help">
                  Date: {new Date(order.created_at).toLocaleString()}
                </p>
                <p className="product-price">
                  Total: {formatPrice(order.total_millimes)}
                </p>

                <h4>Customer</h4>
                <p className="auth-help">
                  {order.customer?.fullName} · {order.customer?.email}
                </p>

                {order.shippingInfo && (
                  <>
                    <h4>Delivery details</h4>
                    <p className="auth-help">
                      {order.shippingInfo.fullName}
                      <br />
                      {order.shippingInfo.address}
                      <br />
                      {order.shippingInfo.city}
                      {order.shippingInfo.postalCode
                        ? `, ${order.shippingInfo.postalCode}`
                        : ''}
                      <br />
                      {order.shippingInfo.phone}
                    </p>
                  </>
                )}

                <h4>Items</h4>
                <ul>
                  {order.items.map((item, index) => (
                    <li key={`${order.id}-${item.product_id}-${index}`}>
                      {item.product_name} × {item.quantity} —{' '}
                      {formatPrice(item.unit_price_millimes * item.quantity)}
                    </li>
                  ))}
                </ul>

                <h4>Payments</h4>
                {order.payments.length === 0 && (
                  <p className="auth-help">Payment pending.</p>
                )}
                {order.payments.map((payment) => (
                  <div key={payment.id}>
                    <p className="auth-help">
                      {payment.status} · {formatPrice(payment.amount_millimes)}
                    </p>
                    {payment.status === 'SUCCESS' &&
                      payment.receipt_valid === true && (
                        <p className="auth-help">
                          Receipt signature verified.
                        </p>
                      )}
                    {payment.status === 'SUCCESS' &&
                      payment.receipt_valid !== true && (
                        <p className="auth-error">
                          Receipt signature was not verified.
                        </p>
                      )}
                  </div>
                ))}
              </article>
            ))}
          </div>
        )}
      </section>
    </div>
  )
}

function AdminAuditPanel({ onClose }) {
  const [audit, setAudit] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true

    apiRequest('/api/admin/audit')
      .then((result) => {
        if (active) setAudit(result)
      })
      .catch((requestError) => {
        if (active) setError(requestError.message)
      })
      .finally(() => {
        if (active) setLoading(false)
      })

    return () => {
      active = false
    }
  }, [])

  const integrityIsValid =
    audit?.integrity === true || audit?.integrity?.valid === true
  const integrityIsInvalid =
    audit?.integrity === false || audit?.integrity?.valid === false

  return (
    <div className="auth-overlay">
      <section
        className="auth-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby="admin-audit-title"
      >
        <button className="auth-close" type="button" onClick={onClose}>
          Close
        </button>
        <p className="eyebrow">Administrator only</p>
        <h2 id="admin-audit-title">Security audit</h2>
        <p className="auth-help">
          This page is restricted to administrator accounts.
        </p>

        {loading && <p className="auth-help" role="status">Loading audit log…</p>}
        {error && <p className="auth-error" role="alert">{error}</p>}

        {!loading && !error && audit && (
          <>
            <div
              className="integrity-status"
              style={{
                background: integrityIsValid
                  ? '#e7f1e6'
                  : integrityIsInvalid
                    ? '#f8e5e2'
                    : '#f1eee6',
              }}
            >
              <strong>
                {integrityIsValid
                  ? 'Audit chain is valid.'
                  : integrityIsInvalid
                    ? 'Audit integrity problem detected.'
                    : 'Integrity check result'}
              </strong>
              {!integrityIsValid && !integrityIsInvalid && (
                <pre>{JSON.stringify(audit.integrity, null, 2)}</pre>
              )}
              <p className="auth-help">
                Showing {audit.entries.length} most recent entries.
              </p>
            </div>

            {audit.entries.map((entry) => (
              <article className="panel-card" key={entry.id}>
                <strong>{entry.event_type}</strong>
                <p className="auth-help">
                  {new Date(entry.created_at).toLocaleString()}
                </p>
                <p className="auth-help">
                  User: {entry.user_id ?? '—'} · IP: {entry.ip_address ?? '—'}
                </p>
                <p className="auth-help">{entry.details}</p>
                <details>
                  <summary>View chain hashes</summary>
                  <p className="auth-help">Previous hash</p>
                  <code>{entry.previous_hash}</code>
                  <p className="auth-help">Entry hash</p>
                  <code>{entry.entry_hash}</code>
                </details>
              </article>
            ))}
          </>
        )}
      </section>
    </div>
  )
}

function AdminProductsPanel({ onClose, onProductsChanged }) {
  const emptyForm = {
    name: '',
    description: '',
    price_millimes: '',
    stock_quantity: '',
    image_path: '',
  }

  const [products, setProducts] = useState([])
  const [form, setForm] = useState(emptyForm)
  const [editingId, setEditingId] = useState(null)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')

  async function loadProducts() {
    setLoading(true)
    setError('')

    try {
      const result = await apiRequest('/api/products/admin')
      setProducts(Array.isArray(result.products) ? result.products : [])
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadProducts()
  }, [])

  function updateField(event) {
    const { name, value } = event.target
    setForm((current) => ({ ...current, [name]: value }))
  }

  function startEditing(product) {
    setEditingId(product.id)
    setForm({
      name: product.name,
      description: product.description,
      price_millimes: String(product.price_millimes),
      stock_quantity: String(product.stock_quantity),
      image_path: product.image_path,
    })
    setMessage('')
    setError('')
  }

  function resetForm() {
    setEditingId(null)
    setForm(emptyForm)
    setMessage('')
    setError('')
  }

  async function submitProduct(event) {
    event.preventDefault()
    setBusy(true)
    setError('')
    setMessage('')

    const body = {
      name: form.name,
      description: form.description,
      price_millimes: Number(form.price_millimes),
      stock_quantity: Number(form.stock_quantity),
      image_path: form.image_path,
    }

    try {
      await apiRequest(
        editingId ? `/api/products/${editingId}` : '/api/products',
        {
          method: editingId ? 'PATCH' : 'POST',
          body,
        },
      )

      setMessage(editingId ? 'Product updated.' : 'Product added.')
      setEditingId(null)
      setForm(emptyForm)
      await loadProducts()
      onProductsChanged()
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setBusy(false)
    }
  }

  async function deleteProduct(product) {
    if (!window.confirm(`Delete “${product.name}”?`)) return

    setError('')
    setMessage('')

    try {
      await apiRequest(`/api/products/${product.id}`, { method: 'DELETE' })
      setMessage('Product deleted.')
      if (editingId === product.id) resetForm()
      await loadProducts()
      onProductsChanged()
    } catch (requestError) {
      setError(requestError.message)
    }
  }

  return (
    <div className="auth-overlay">
      <section
        className="auth-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby="admin-products-title"
      >
        <button className="auth-close" type="button" onClick={onClose}>
          Close
        </button>

        <p className="eyebrow">Administrator only</p>
        <h2 id="admin-products-title">Manage products</h2>
        <p className="auth-help">
          Add products, update details and stock, or remove products.
        </p>

        <form className="auth-form" onSubmit={submitProduct}>
          <h3>{editingId ? 'Edit product' : 'Add a product'}</h3>

          <label>
            Product name
            <input
              required
              name="name"
              maxLength={120}
              value={form.name}
              onChange={updateField}
            />
          </label>

          <label>
            Description
            <textarea
              required
              name="description"
              maxLength={1000}
              rows={3}
              value={form.description}
              onChange={updateField}
            />
          </label>

          <label>
            Price in millimes
            <input
              required
              name="price_millimes"
              type="number"
              min="1"
              step="1"
              value={form.price_millimes}
              onChange={updateField}
            />
          </label>

          <label>
            Stock quantity
            <input
              required
              name="stock_quantity"
              type="number"
              min="0"
              step="1"
              value={form.stock_quantity}
              onChange={updateField}
            />
          </label>

          <label>
            Image path
            <input
              required
              name="image_path"
              placeholder="/images/products/ceramic-vase.jpg"
              value={form.image_path}
              onChange={updateField}
            />
          </label>

          <p className="auth-help">
            Use an image path such as{' '}
            <code>/images/products/ceramic-vase.jpg</code>.
          </p>

          {error && <p className="auth-error" role="alert">{error}</p>}
          {message && <p className="auth-help" role="status">{message}</p>}

          <button className="auth-primary" type="submit" disabled={busy}>
            {busy ? 'Saving…' : editingId ? 'Save changes' : 'Add product'}
          </button>

          {editingId && (
            <button type="button" onClick={resetForm} disabled={busy}>
              Cancel editing
            </button>
          )}
        </form>

        <h3>Current products</h3>
        {loading && <p className="auth-help" role="status">Loading products…</p>}

        {!loading && products.length === 0 && !error && (
          <p className="auth-help">No products found.</p>
        )}

        <div className="panel-list">
          {products.map((product) => (
            <article className="panel-card" key={product.id}>
              <strong>{product.name}</strong>
              <p className="auth-help">
                {formatPrice(product.price_millimes)} · Stock:{' '}
                {product.stock_quantity}
              </p>
              <div className="cart-controls">
                <button type="button" onClick={() => startEditing(product)}>
                  Edit
                </button>
                <button type="button" onClick={() => deleteProduct(product)}>
                  Delete
                </button>
              </div>
            </article>
          ))}
        </div>
      </section>
    </div>
  )
}

function App() {
  const [products, setProducts] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [failedImages, setFailedImages] = useState({})
  const [authMode, setAuthMode] = useState(null)
  const [user, setUser] = useState(null)
  const [cart, setCart] = useState([])
  const [cartOpen, setCartOpen] = useState(false)
  const [checkoutOpen, setCheckoutOpen] = useState(false)
  const [ordersOpen, setOrdersOpen] = useState(false)
  const [adminAuditOpen, setAdminAuditOpen] = useState(false)
  const [adminProductsOpen, setAdminProductsOpen] = useState(false)
  const [adminOrdersOpen, setAdminOrdersOpen] = useState(false)
  const [catalogVersion, setCatalogVersion] = useState(0)
  const [createdOrder, setCreatedOrder] = useState(null)
  const [selectedProduct, setSelectedProduct] = useState(null)

  const cartCount = cart.reduce((total, item) => total + item.quantity, 0)

  function addToCart(product) {
    setCart((current) => {
      const existing = current.find((item) => item.id === product.id)

      if (existing) {
        return current.map((item) =>
          item.id === product.id
            ? { ...item, quantity: Math.min(99, item.quantity + 1) }
            : item,
        )
      }

      return [...current, { ...product, quantity: 1 }]
    })
  }

  function changeCartQuantity(productId, amount) {
    setCart((current) =>
      current.map((item) =>
        item.id === productId
          ? {
              ...item,
              quantity: Math.max(1, Math.min(99, item.quantity + amount)),
            }
          : item,
      ),
    )
  }

  function removeFromCart(productId) {
    setCart((current) => current.filter((item) => item.id !== productId))
  }

  function openCheckout() {
    if (user?.role === 'ADMIN') return
    setCartOpen(false)

    if (!user) {
      setAuthMode('login')
      return
    }

    setCheckoutOpen(true)
  }

  useEffect(() => {
    const controller = new AbortController()
    setLoading(true)
    setError('')

    async function loadProducts() {
      try {
        const response = await fetch(`${API_URL}/api/products`, {
          signal: controller.signal,
        })

        if (!response.ok) throw new Error('Product request failed.')

        const data = await response.json()
        setProducts(Array.isArray(data.products) ? data.products : [])
      } catch {
        if (!controller.signal.aborted) {
          setError('Could not load products. Check that the backend is running.')
        }
      } finally {
        if (!controller.signal.aborted) setLoading(false)
      }
    }

    loadProducts()
    return () => controller.abort()
  }, [catalogVersion])

  useEffect(() => {
    let active = true

    apiRequest('/api/auth/me')
      .then((profile) => {
        if (active) setUser(profile.user)
      })
      .catch(() => {})

    return () => {
      active = false
    }
  }, [])

  async function logout() {
    try {
      await apiRequest('/api/auth/logout', { method: 'POST' })
    } finally {
      setUser(null)
    }
  }

  return (
    <main className="store">
      <header className="store-header">
        <a className="brand" href="#home" aria-label="MaYo home">
          <span className="brand-mark" aria-hidden="true">M</span>
          <span>MaYo</span>
        </a>

        <nav className="store-navigation" aria-label="Main navigation">
          <a href="#catalog">Products</a>
          {user?.role !== 'ADMIN' && (
            <>
              <a href="#about">About us</a>
              <a href="#contact">Contact</a>
            </>
          )}
        </nav>

        <div className="header-actions">
          <span className="header-note">Handmade with care</span>
          {user?.role !== 'ADMIN' && (
            <button type="button" onClick={() => setCartOpen(true)}>
              My Cart ({cartCount})
            </button>
          )}

          {user ? (
            <>
              {user.role !== 'ADMIN' && (
                <button type="button" onClick={() => setOrdersOpen(true)}>
                  My Orders
                </button>
              )}
              {user.role === 'ADMIN' && (
                <>
                  <button
                    type="button"
                    onClick={() => setAdminAuditOpen(true)}
                  >
                    Security audit
                  </button>
                  <button
                    type="button"
                    onClick={() => setAdminProductsOpen(true)}
                  >
                    Manage products
                  </button>
                  <button
                    type="button"
                    onClick={() => setAdminOrdersOpen(true)}
                  >
                    Manage orders
                  </button>
                </>
              )}
              <span className="signed-in-name">{user.fullName}</span>
              <button type="button" onClick={logout}>Sign out</button>
            </>
          ) : (
            <>
              <button type="button" onClick={() => setAuthMode('login')}>
                Sign in
              </button>
              <button
                className="header-primary"
                type="button"
                onClick={() => setAuthMode('register')}
              >
                Create account
              </button>
            </>
          )}
        </div>
      </header>

      {authMode && (
        <AuthPanel
          initialMode={authMode}
          onClose={() => setAuthMode(null)}
          onAuthenticated={(signedInUser) => {
            setUser(signedInUser)
            setAuthMode(null)
          }}
        />
      )}

      {selectedProduct && (
        <ProductDetailsPanel
          product={selectedProduct}
          onClose={() => setSelectedProduct(null)}
          onAdd={addToCart}
          canOrder={user?.role !== 'ADMIN'}
        />
      )}

      {cartOpen && user?.role !== 'ADMIN' && (
        <BasketPanel
          items={cart}
          isSignedIn={Boolean(user)}
          onClose={() => setCartOpen(false)}
          onQuantityChange={changeCartQuantity}
          onRemove={removeFromCart}
          onCheckout={openCheckout}
        />
      )}

      {checkoutOpen && user && user.role !== 'ADMIN' && (
        <CheckoutPanel
          items={cart}
          user={user}
          onClose={() => setCheckoutOpen(false)}
          onOrderCreated={(order) => {
            setCheckoutOpen(false)
            setCart([])
            setCreatedOrder(order)
          }}
        />
      )}

      {createdOrder && user?.role !== 'ADMIN' && (
        <PaymentPanel
          order={createdOrder}
          onClose={() => setCreatedOrder(null)}
        />
      )}

      {ordersOpen && user && user.role !== 'ADMIN' && (
        <OrdersPanel onClose={() => setOrdersOpen(false)} />
      )}

      {adminAuditOpen && user?.role === 'ADMIN' && (
        <AdminAuditPanel onClose={() => setAdminAuditOpen(false)} />
      )}

      {adminProductsOpen && user?.role === 'ADMIN' && (
        <AdminProductsPanel
          onClose={() => setAdminProductsOpen(false)}
          onProductsChanged={() =>
            setCatalogVersion((version) => version + 1)
          }
        />
      )}

      {adminOrdersOpen && user?.role === 'ADMIN' && (
        <AdminOrdersPanel onClose={() => setAdminOrdersOpen(false)} />
      )}

      {user?.role !== 'ADMIN' && (
        <section className="store-hero" id="home">
          <div className="hero-content">
            <p className="eyebrow">Made slowly. Made to last.</p>
            <h1>Small things,<br />made with heart.</h1>
            <p className="hero-copy">
              Discover thoughtful handmade pieces, crafted one at a time.
            </p>
          </div>
        </section>
      )}

      <section className="catalog" id="catalog" aria-labelledby="catalog-title">
        <div className="catalog-heading">
          <div>
            <p className="eyebrow">The collection</p>
            <h2 id="catalog-title">Find your favourite</h2>
          </div>
          {!loading && !error && (
            <span className="product-count">
              {products.length} {products.length === 1 ? 'piece' : 'pieces'}
            </span>
          )}
        </div>

        {loading && <p className="message" role="status">Loading…</p>}
        {error && <p className="message error" role="alert">{error}</p>}
        {!loading && !error && products.length === 0 && (
          <p className="message">There are no products to show yet.</p>
        )}

        {!loading && !error && products.length > 0 && (
          <div className="product-grid">
            {products.map((product) => {
              const imageUrl = getImageUrl(product.image_path)
              const imageFailed = failedImages[product.id] === imageUrl

              return (
                <article className="product-card" key={product.id}>
                  <button
                    type="button"
                    onClick={() => setSelectedProduct(product)}
                    className="product-image-button"
                    aria-label={`View ${product.name}`}
                  >
                    <div className="product-image">
                      {imageUrl && !imageFailed ? (
                        <img
                          src={imageUrl}
                          alt={product.name}
                          loading="lazy"
                          onError={() =>
                            setFailedImages((previous) => ({
                              ...previous,
                              [product.id]: imageUrl,
                            }))
                          }
                        />
                      ) : (
                        <span className="image-placeholder" aria-hidden="true">
                          M
                        </span>
                      )}
                    </div>
                  </button>

                  <div className="product-info">
                    <h3>
                      <button
                        type="button"
                        onClick={() => setSelectedProduct(product)}
                        className="product-title-button"
                      >
                        {product.name}
                      </button>
                    </h3>
                    <p className="product-description">
                      {product.description || 'A handmade piece.'}
                    </p>
                    <p className="product-price">
                      {formatPrice(product.price_millimes)}
                    </p>
                    {user?.role !== 'ADMIN' && (
                      <button
                        className="auth-primary add-to-cart"
                        type="button"
                        onClick={() => addToCart(product)}
                      >
                        Add to cart
                      </button>
                    )}
                  </div>
                </article>
              )
            })}
          </div>
        )}
      </section>

      {user?.role !== 'ADMIN' && (
        <section className="about-section" id="about" aria-labelledby="about-title">
          <img
            className="about-background"
            src={getImageUrl('/images/products/Us.jpg')}
            alt=""
            aria-hidden="true"
            loading="lazy"
          />
          <div className="about-content">
            <p className="eyebrow">A little about us</p>
            <h2 id="about-title">Made by hand, with heart</h2>
            <p>
              MaYo is a small creative atelier started by two young women who love
              making artistic things by hand. We take our time choosing colors and
              materials, and put care into every little detail. We hope our
              creations bring warmth and personality to your home and everyday
              life. Thank you for supporting our creative journey.
            </p>
          </div>
        </section>
      )}

      {user?.role !== 'ADMIN' && (
        <section
          className="contact-section"
          id="contact"
          aria-labelledby="contact-title"
        >
          <p className="eyebrow">We’d love to hear from you</p>
          <h2 id="contact-title">Contact MaYo</h2>
          <p className="contact-phone">
            Call us: <a href="tel:+21653241529">+216 53 241 529</a>
          </p>
          <div className="social-links">
            <a
              href="https://www.facebook.com/mayo.atelier"
              target="_blank"
              rel="noreferrer"
            >
              Facebook
            </a>
            <a
              href="https://www.instagram.com/mayo.atelier/"
              target="_blank"
              rel="noreferrer"
            >
              Instagram
            </a>
            <a
              href="https://www.tiktok.com/@mayo.atelier"
              target="_blank"
              rel="noreferrer"
            >
              TikTok
            </a>
          </div>
          <p className="auth-help">
            Social pages are placeholders; update the links when your accounts
            are ready.
          </p>
        </section>
      )}

      <footer className="store-footer">
        <span>MaYo</span>
        <span>Thoughtfully made, just for you.</span>
      </footer>
    </main>
  )
}

export default App