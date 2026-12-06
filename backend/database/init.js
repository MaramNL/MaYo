import { openDatabase, applySchema, DEFAULT_DB_PATH } from './connection.js';

const file = process.env.DATABASE_PATH ?? DEFAULT_DB_PATH;
const db = openDatabase(file);

const alreadyThere = db
  .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'users'")
  .get();

if (alreadyThere) {
  console.log('Database already initialized: nothing to do.');
} else {
  applySchema(db);
  console.log('Schema created in', file);
}

const tables = db
  .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
  .all();
console.log('Tables:', tables.map((t) => t.name).join(', '));
db.close();