CREATE TABLE users (
  id                    INTEGER PRIMARY KEY AUTOINCREMENT,
  email                 TEXT    NOT NULL COLLATE NOCASE UNIQUE,
  full_name             TEXT    NOT NULL,
  password_hash         TEXT    NOT NULL,
  role                  TEXT    NOT NULL DEFAULT 'CUSTOMER'
                                CHECK (role IN ('CUSTOMER', 'ADMIN')),
  totp_enabled          INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0, 1)),
  totp_secret_enc       TEXT,
  failed_login_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_login_attempts >= 0),
  locked_until          TEXT,
  created_at            TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  CHECK (totp_enabled = 0 OR totp_secret_enc IS NOT NULL)
) STRICT;

CREATE TABLE sessions (
  token_hash   TEXT    NOT NULL PRIMARY KEY,
  user_id      INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  mfa_verified INTEGER NOT NULL DEFAULT 0 CHECK (mfa_verified IN (0, 1)),
  created_at   TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  expires_at   TEXT    NOT NULL
) STRICT;

CREATE INDEX idx_sessions_user    ON sessions (user_id);
CREATE INDEX idx_sessions_expires ON sessions (expires_at);

CREATE TABLE products (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  name           TEXT    NOT NULL UNIQUE,
  description    TEXT    NOT NULL,
  price_millimes INTEGER NOT NULL CHECK (price_millimes >= 0),
  stock_quantity INTEGER NOT NULL CHECK (stock_quantity >= 0),
  image_path     TEXT    NOT NULL
) STRICT;

CREATE TABLE orders (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id           INTEGER NOT NULL REFERENCES users (id),
  status            TEXT    NOT NULL DEFAULT 'PENDING_PAYMENT'
                            CHECK (status IN ('PENDING_PAYMENT', 'PAID')),
  total_millimes    INTEGER NOT NULL CHECK (total_millimes > 0),
  shipping_info_enc TEXT    NOT NULL,
  integrity_hmac    TEXT,
  created_at        TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
) STRICT;

CREATE INDEX idx_orders_user ON orders (user_id);

CREATE TABLE order_items (
  id                  INTEGER PRIMARY KEY AUTOINCREMENT,
  order_id            INTEGER NOT NULL REFERENCES orders (id) ON DELETE CASCADE,
  product_id          INTEGER NOT NULL REFERENCES products (id),
  quantity            INTEGER NOT NULL CHECK (quantity > 0),
  unit_price_millimes INTEGER NOT NULL CHECK (unit_price_millimes >= 0),
  UNIQUE (order_id, product_id)
) STRICT;

CREATE INDEX idx_order_items_product ON order_items (product_id);

CREATE TABLE payments (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  order_id          INTEGER NOT NULL REFERENCES orders (id),
  status            TEXT    NOT NULL DEFAULT 'PENDING'
                            CHECK (status IN ('PENDING', 'SUCCESS', 'DECLINED', 'INTERRUPTED')),
  amount_millimes   INTEGER NOT NULL CHECK (amount_millimes > 0),
  reference         TEXT    NOT NULL UNIQUE,
  receipt_signature TEXT,
  created_at        TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  CHECK ((status = 'SUCCESS') = (receipt_signature IS NOT NULL))
) STRICT;

CREATE INDEX idx_payments_order ON payments (order_id);
CREATE UNIQUE INDEX uq_payments_one_success_per_order
  ON payments (order_id) WHERE status = 'SUCCESS';

CREATE TABLE audit_log (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  event_type    TEXT    NOT NULL,
  user_id       INTEGER REFERENCES users (id),
  ip_address    TEXT,
  details       TEXT,
  previous_hash TEXT    NOT NULL,
  entry_hash    TEXT    NOT NULL UNIQUE
) STRICT;

CREATE INDEX idx_audit_user       ON audit_log (user_id);
CREATE INDEX idx_audit_event_type ON audit_log (event_type);
