import { Router } from 'express';
import { z } from 'zod';
import { HttpError } from '../middlewares/errorHandler.js';
import { authenticate } from '../middlewares/authenticate.js';
import { authorize } from '../middlewares/authorize.js';

const router = Router();

const productFields = {
  name: z.string().trim().min(1).max(120),
  description: z.string().trim().min(1).max(1000),
  price_millimes: z.number().int().safe().positive(),
  stock_quantity: z.number().int().safe().nonnegative(),
  image_path: z
    .string()
    .trim()
    .regex(
      /^\/images\/products\/[A-Za-z0-9._-]+\.(jpg|jpeg|png|webp)$/i,
      'Use an image path under /images/products/',
    ),
};

const createProductSchema = z.object(productFields).strict();

const updateProductSchema = createProductSchema
  .partial()
  .refine((fields) => Object.keys(fields).length > 0);

function parseProductId(value) {
  const id = Number(value);
  return Number.isSafeInteger(id) && id > 0 ? id : null;
}

// Public product catalog.
router.get('/', (req, res) => {
  const products = req.app.locals.db.prepare(
    `SELECT id, name, description, price_millimes, image_path
     FROM products
     ORDER BY id`,
  ).all();

  return res.json({ products });
});

// Admin inventory list includes stock.
router.get('/admin', authenticate, authorize('ADMIN'), (req, res) => {
  const products = req.app.locals.db.prepare(
    `SELECT id, name, description, price_millimes,
            stock_quantity, image_path
     FROM products
     ORDER BY id`,
  ).all();

  return res.json({ products });
});

// Add a product.
router.post('/', authenticate, authorize('ADMIN'), (req, res, next) => {
  const parsed = createProductSchema.safeParse(req.body);

  if (!parsed.success) {
    return next(new HttpError(400, 'Invalid product data'));
  }

  const db = req.app.locals.db;
  const product = parsed.data;

  try {
    const result = db.prepare(
      `INSERT INTO products
         (name, description, price_millimes, stock_quantity, image_path)
       VALUES
         (@name, @description, @price_millimes, @stock_quantity, @image_path)`,
    ).run({
      name: product.name,
      description: product.description,
      price_millimes: product.price_millimes,
      stock_quantity: product.stock_quantity,
      image_path: product.image_path,
    });

    return res.status(201).json({
      product: {
        id: Number(result.lastInsertRowid),
        ...product,
      },
    });
  } catch (error) {
    if (error?.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return next(new HttpError(409, 'A product with that name already exists'));
    }

    return next(error);
  }
});

// Edit a product.
router.patch('/:id', authenticate, authorize('ADMIN'), (req, res, next) => {
  const id = parseProductId(req.params.id);

  if (!id) {
    return next(new HttpError(404, 'Not found'));
  }

  const parsed = updateProductSchema.safeParse(req.body);

  if (!parsed.success) {
    return next(new HttpError(400, 'Invalid product data'));
  }

  const fields = parsed.data;
  const db = req.app.locals.db;
  const columns = {
    name: 'name',
    description: 'description',
    price_millimes: 'price_millimes',
    stock_quantity: 'stock_quantity',
    image_path: 'image_path',
  };

  const assignments = Object.keys(fields)
    .map((field) => `${columns[field]} = @${field}`)
    .join(', ');

  try {
    const result = db.prepare(
      `UPDATE products SET ${assignments} WHERE id = @id`,
    ).run({ ...fields, id });

    if (result.changes !== 1) {
      return next(new HttpError(404, 'Not found'));
    }

    const product = db.prepare(
      `SELECT id, name, description, price_millimes,
              stock_quantity, image_path
       FROM products
       WHERE id = ?`,
    ).get(id);

    return res.json({ product });
  } catch (error) {
    if (error?.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return next(new HttpError(409, 'A product with that name already exists'));
    }

    return next(error);
  }
});

// Delete a product. Existing order history may prevent deletion.
router.delete('/:id', authenticate, authorize('ADMIN'), (req, res, next) => {
  const id = parseProductId(req.params.id);

  if (!id) {
    return next(new HttpError(404, 'Not found'));
  }

  try {
    const result = req.app.locals.db
      .prepare('DELETE FROM products WHERE id = ?')
      .run(id);

    if (result.changes !== 1) {
      return next(new HttpError(404, 'Not found'));
    }

    return res.status(204).end();
  } catch (error) {
    if (error?.code === 'SQLITE_CONSTRAINT_FOREIGNKEY') {
      return next(
        new HttpError(409, 'This product is part of an existing order'),
      );
    }

    return next(error);
  }
});

export default router;