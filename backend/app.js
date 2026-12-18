import express from 'express';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import authRoutes from './routes/authRoutes.js';
import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import { config } from './config/env.js';
import { notFoundHandler, errorHandler } from './middlewares/errorHandler.js';
import adminRoutes from './routes/adminRoutes.js';
import productRoutes from './routes/productRoutes.js';
import orderRoutes from './routes/orderRoutes.js';

const publicImagesDirectory = join(
  dirname(fileURLToPath(import.meta.url)),
  'public',
  'images',
);

export function createApp({ db } = {}) {
  const app = express();
  app.disable('x-powered-by');

  app.use(helmet());
  app.use(cors({ origin: config.frontendOrigin, credentials: true }));
  app.use(express.json({ limit: '10kb' }));
  app.use(cookieParser());

  app.locals.db = db;
  app.use('/api/auth', authRoutes);
  app.get('/api/health', (req, res) => {
    res.json({ status: 'ok' });
  });
  app.use('/api/orders', orderRoutes);
  app.use('/api/products', productRoutes);
  app.use('/api/admin', adminRoutes);

  app.use(
    '/images',
    express.static(publicImagesDirectory, {
      index: false,
      setHeaders(res) {
        res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
      },
    }),
  );

  app.use(notFoundHandler);
  app.use(errorHandler);
  return app;
}