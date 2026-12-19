import { Router } from 'express';
import { validate } from '../middlewares/validate.js';
import { listDocumentsQuerySchema, uuidParamSchema } from '../validators/document.validators.js';

export function createDocumentRoutes({ documentController, authMiddlewares, uploadMiddleware, limiters }) {
  const router = Router();
  const { optionalAuthOrGuest } = authMiddlewares;

  router.post('/upload', limiters.upload, optionalAuthOrGuest, uploadMiddleware, documentController.upload);
  router.get('/', optionalAuthOrGuest, validate({ query: listDocumentsQuerySchema }), documentController.list);
  router.get('/:id', optionalAuthOrGuest, validate({ params: uuidParamSchema }), documentController.getOne);
  router.delete('/:id', optionalAuthOrGuest, validate({ params: uuidParamSchema }), documentController.remove);

  return router;
}
