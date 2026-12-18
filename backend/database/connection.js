import Database from 'better-sqlite3'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const SCHEMA_PATH = path.join(here, 'schema.sql')
export const DEFAULT_DB_PATH = path.join(here, 'shop.sqlite')

function ensurePaymentMethodTable(db) {
  const ordersTableExists = db
    .prepare(
      "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'orders'",
    )
    .get()

  // A new database may not have its main schema applied yet.
  if (!ordersTableExists) return

  db.exec(`
    CREATE TABLE IF NOT EXISTS order_payment_methods (
      order_id INTEGER PRIMARY KEY
        REFERENCES orders (id) ON DELETE CASCADE,
      method TEXT NOT NULL
        CHECK (method IN ('CASH_ON_DELIVERY', 'ONLINE_DEMO')),
      created_at TEXT NOT NULL
        DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    ) STRICT;
  `)

  // Existing orders came from the old simulated online-payment flow.
  db.prepare(`
    INSERT OR IGNORE INTO order_payment_methods (order_id, method)
    SELECT id, 'ONLINE_DEMO'
    FROM orders
  `).run()
}

// Opens SQLite and applies the additive payment-method migration.
export function openDatabase(
  filename = process.env.DATABASE_PATH ?? DEFAULT_DB_PATH,
) {
  const db = new Database(filename)
  db.pragma('foreign_keys = ON')
  ensurePaymentMethodTable(db)
  return db
}

// Creates the main tables, then ensures the payment-method table exists.
export function applySchema(db) {
  db.exec(readFileSync(SCHEMA_PATH, 'utf8'))
  ensurePaymentMethodTable(db)
}