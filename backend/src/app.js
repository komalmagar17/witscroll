import express from 'express';
import cookieParser from 'cookie-parser';
import { initDatabase } from './config/database.js';
import {
  corsMiddleware,
  helmetMiddleware,
  noStoreMiddleware,
  requestContextMiddleware,
} from './middlewares/security.js';
import { csrfProtection } from './middlewares/csrf.js';
import { createRateLimiters } from './middlewares/rateLimiter.js';
import { createUploadMiddleware } from './middlewares/upload.js';
import { createAuthMiddlewares } from './middlewares/auth.js';
import { createErrorHandler, notFoundHandler } from './middlewares/errorHandler.js';

import { createGuestService } from './services/guest.service.js';
import { createDocumentService } from './services/document.service.js';
import { createAuthService } from './services/auth.service.js';
import { createAiRouterService } from './services/aiRouter.service.js';
import { createChatService } from './services/chat.service.js';

import { createAuthController, createHealthController } from './controllers/auth.controller.js';
import { createDocumentController } from './controllers/document.controller.js';
import { createChatController } from './controllers/chat.controller.js';
import { createAiController } from './controllers/ai.controller.js';

import { createAuthRoutes } from './routes/auth.routes.js';
import { createDocumentRoutes } from './routes/document.routes.js';
import { createChatRoutes } from './routes/chat.routes.js';
import { createAiRoutes } from './routes/ai.routes.js';

export function createApp({ config, db = null, fetchImpl = globalThis.fetch, assertUrlImpl } = {}) {
  const database = db || initDatabase(config.dbPath);

  // Services
  const guestService = createGuestService(database, config);
  const documentService = createDocumentService(database, config);
  const authService = createAuthService(database, config, documentService);
  const aiRouter = createAiRouterService(database, config, { fetchImpl, ...(assertUrlImpl ? { assertUrlImpl } : {}) });
  const chatService = createChatService(database, config, { documentService, guestService, aiRouter });

  // Middlewares
  const limiters = createRateLimiters(config);
  const authMiddlewares = createAuthMiddlewares(database, config);
  const uploadMiddleware = createUploadMiddleware(config);

  // Controllers
  const healthController = createHealthController(database, config, aiRouter);
  const authController = createAuthController({ authService, guestService, config });
  const documentController = createDocumentController({ documentService, guestService });
  const chatController = createChatController({ chatService, guestService });
  const aiController = createAiController({ aiRouter });

  const app = express();
  app.disable('x-powered-by');
  if (config.trustProxy) {
    app.set('trust proxy', config.trustProxy);
  }

  // Core security pipeline
  app.use(requestContextMiddleware(config));
  app.use(helmetMiddleware(config));
  app.use(corsMiddleware(config));
  app.use(limiters.global);
  app.use(cookieParser(config.cookieSecret));
  app.use(express.json({ limit: '100kb', strict: true }));
  app.use(express.urlencoded({ extended: false, limit: '100kb' }));
  app.use('/api', noStoreMiddleware);
  app.use('/api', csrfProtection(config));

  // API v1 routes
  const api = express.Router();
  api.get('/health', healthController.health);
  api.get('/csrf', healthController.csrf);
  api.use('/auth', createAuthRoutes({ authController, authMiddlewares, limiters }));
  api.use('/documents', createDocumentRoutes({ documentController, authMiddlewares, uploadMiddleware, limiters }));
  api.use('/chat', createChatRoutes({ chatController, authMiddlewares, limiters }));
  api.use('/ai', createAiRoutes({ aiController, authMiddlewares }));

  app.use('/api/v1', api);

  // Error handling
  app.use(notFoundHandler);
  app.use(createErrorHandler(config));

  return {
    app,
    db: database,
    services: { guestService, documentService, authService, aiRouter, chatService },
  };
}
