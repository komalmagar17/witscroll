import { config } from './config/env.js';
import { closeDatabase } from './config/database.js';
import { createApp } from './app.js';
import { runCleanup, startCleanupScheduler } from './services/cleanup.service.js';
import { logger } from './utils/logger.js';

const { app, db, services } = createApp({ config });

// Initial cleanup sweep & recurring background cleanup for expired guest docs/sessions
runCleanup(db);
const cleanupTimer = startCleanupScheduler(db);

const server = app.listen(config.port, config.host, () => {
  const aiStatus = services.aiRouter.getPublicStatus();
  logger.info(`${config.appName} backend started`, {
    env: config.nodeEnv,
    url: `http://${config.host}:${config.port}/api/v1/health`,
    aiKeysConfigured: aiStatus.totalConfiguredKeys,
    providers: aiStatus.providers.map((p) => p.provider),
    guestFreeChats: config.guestFreeChats,
  });

  if (config.nodeEnv !== 'production' && !process.env.JWT_SECRET) {
    logger.warn('Using ephemeral dev JWT_SECRET/COOKIE_SECRET. Set them in .env for persistent sessions.');
  }
});

server.headersTimeout = 15_000;
server.requestTimeout = 40_000;
server.keepAliveTimeout = 65_000;

let shuttingDown = false;
function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  logger.info('Graceful shutdown initiated', { signal });
  clearInterval(cleanupTimer);

  server.close(() => {
    try {
      closeDatabase();
    } catch (err) {
      logger.error('Error closing database', { error: err });
    }
    process.exit(0);
  });

  setTimeout(() => {
    logger.warn('Forced shutdown after timeout');
    process.exit(1);
  }, 10_000).unref();
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('unhandledRejection', (reason) => {
  logger.error('Unhandled promise rejection', { error: reason });
});
process.on('uncaughtException', (err) => {
  logger.error('Uncaught exception', { error: err });
  shutdown('uncaughtException');
});
