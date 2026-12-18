import { Router } from 'express';
import { authenticate } from '../middlewares/authenticate.js';
import { authorize } from '../middlewares/authorize.js';
import { verifyChain } from '../services/auditService.js';

const router = Router();

router.get('/audit', authenticate, authorize('ADMIN'), (req, res) => {
  const db = req.app.locals.db;

  const entries = db.prepare(
    `SELECT id, created_at, event_type, user_id, ip_address,
            details, previous_hash, entry_hash
     FROM audit_log
     ORDER BY id DESC
     LIMIT 100`,
  ).all();

  return res.json({
    entries,
    integrity: verifyChain(db),
  });
});

export default router;