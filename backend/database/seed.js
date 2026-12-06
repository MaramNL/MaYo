import { openDatabase } from './connection.js';

// Placeholder catalog (editable). Prices are integers in millimes: 1 TND = 1000 millimes.
// Images are NOT included: put your own files in frontend/public/images/products/.
const products = [
  { name: 'Hand-painted ceramic vase', description: 'Glazed ceramic vase, painted by hand in blue and white patterns.', priceMillimes: 45000, stock: 5, image: '/images/products/ceramic-vase.jpg' },
  { name: 'Macramé wall hanging', description: 'Cotton rope wall hanging, knotted by hand, about 60 cm long.', priceMillimes: 38500, stock: 8, image: '/images/products/macrame-wall-hanging.jpg' },
  { name: 'Woven palm basket', description: 'Storage basket woven from natural palm leaves.', priceMillimes: 29000, stock: 10, image: '/images/products/palm-basket.jpg' },
  { name: 'Leather wallet', description: 'Hand-stitched leather wallet with four card slots.', priceMillimes: 55000, stock: 6, image: '/images/products/leather-wallet.jpg' },
  { name: 'Beaded bracelet', description: 'Bracelet of glass beads threaded by hand on a fine cord.', priceMillimes: 12500, stock: 15, image: '/images/products/beaded-bracelet.jpg' },
  { name: 'Hand-knitted wool scarf', description: 'Soft wool scarf, hand-knitted, available in natural colors.', priceMillimes: 42000, stock: 7, image: '/images/products/wool-scarf.jpg' },
  { name: 'Embroidered cotton tunic', description: 'Light cotton tunic with traditional hand embroidery.', priceMillimes: 89000, stock: 4, image: '/images/products/embroidered-tunic.jpg' },
  { name: 'Olive wood serving board', description: 'Serving board carved from a single piece of olive wood.', priceMillimes: 34500, stock: 9, image: '/images/products/olive-wood-board.jpg' },
];

const db = openDatabase();

// ON CONFLICT DO NOTHING makes the seed safe to run several times (no duplicates).
const insert = db.prepare(`
  INSERT INTO products (name, description, price_millimes, stock_quantity, image_path)
  VALUES (@name, @description, @priceMillimes, @stock, @image)
  ON CONFLICT (name) DO NOTHING
`);

const seedAll = db.transaction((items) => {
  let inserted = 0;
  for (const product of items) inserted += insert.run(product).changes;
  return inserted;
});

const inserted = seedAll(products);
const rows = db
  .prepare('SELECT id, name, price_millimes, stock_quantity FROM products ORDER BY id')
  .all();

console.log(`Inserted ${inserted} new product(s). Total products: ${rows.length}.`);
console.table(rows);
db.close();