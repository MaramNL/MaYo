import Database from 'better-sqlite3';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const SCHEMA_PATH = path.join(here, 'schema.sql');
export const DEFAULT_DB_PATH = path.join(here, 'shop.sqlite');

// Opens a SQLite connection. foreign_keys must be switched on for EVERY connection.
export function openDatabase(filename = process.env.DATABASE_PATH ?? DEFAULT_DB_PATH) {
  const db = new Database(filename);
  db.pragma('foreign_keys = ON');
  return db;
}

// Creates all tables, constraints and indexes from schema.sql.
export function applySchema(db) {
  db.exec(readFileSync(SCHEMA_PATH, 'utf8'));
}