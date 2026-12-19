import { rateLimit, ipKeyGenerator } from 'express-rate-limit';

function makeLimiter({ windowMs, max, message, code = 'RATE_LIMITED' }) {
  return rateLimit({
    windowMs,
    max,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    keyGenerator: (req) => req.ipHash || ipKeyGenerator(req.ip || 'unknown'),
    handler: (_req, res) => {
      res.status(429).json({
        error: {
          code,
          message,
        },
      });
    },
  });
}

export function createRateLimiters(config) {
  return {
    global: makeLimiter({
      windowMs: config.globalRateLimitWindowMs,
      max: config.globalRateLimitMax,
      message: 'Too many requests. Please slow down and try again shortly.',
    }),
    auth: makeLimiter({
      windowMs: config.authRateLimitWindowMs,
      max: config.authRateLimitMax,
      code: 'AUTH_RATE_LIMITED',
      message: 'Too many authentication attempts. Please wait a few minutes before retrying.',
    }),
    chat: makeLimiter({
      windowMs: config.chatRateLimitWindowMs,
      max: config.chatRateLimitMax,
      code: 'CHAT_RATE_LIMITED',
      message: 'Easy tiger! Too many chat messages right now. Try again in a minute.',
    }),
    upload: makeLimiter({
      windowMs: config.uploadRateLimitWindowMs,
      max: config.uploadRateLimitMax,
      code: 'UPLOAD_RATE_LIMITED',
      message: 'Upload limit reached. Please wait a few minutes before uploading more files.',
    }),
  };
}
