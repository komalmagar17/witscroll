import { Router } from 'express';
import { validate } from '../middlewares/validate.js';
import { addProviderKeySchema, providerKeyIdParamSchema } from '../validators/ai.validators.js';

export function createAiRoutes({ aiController, authMiddlewares }) {
  const router = Router();
  const { requireAuth, requireAdmin } = authMiddlewares;

  // Public aggregate health status (never exposes keys)
  router.get('/status', aiController.status);

  // Admin-only encrypted API key management
  router.get('/keys', requireAuth, requireAdmin, aiController.listKeys);
  router.post('/keys', requireAuth, requireAdmin, validate({ body: addProviderKeySchema }), aiController.addKey);
  router.delete('/keys/:id', requireAuth, requireAdmin, validate({ params: providerKeyIdParamSchema }), aiController.deleteKey);

  return router;
}
