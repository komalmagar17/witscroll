import { Router } from 'express';
import { validate } from '../middlewares/validate.js';
import { chatHistoryQuerySchema, chatMessageSchema } from '../validators/chat.validators.js';

export function createChatRoutes({ chatController, authMiddlewares, limiters }) {
  const router = Router();
  const { optionalAuthOrGuest } = authMiddlewares;

  router.get('/guest-status', optionalAuthOrGuest, chatController.guestStatus);
  router.get('/history', optionalAuthOrGuest, validate({ query: chatHistoryQuerySchema }), chatController.history);
  router.post('/', limiters.chat, optionalAuthOrGuest, validate({ body: chatMessageSchema }), chatController.send);

  return router;
}
