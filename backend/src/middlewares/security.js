import crypto from 'node:crypto';
import helmet from 'helmet';
import cors from 'cors';
import { ipKeyGenerator } from 'express-rate-limit';
import { ForbiddenError } from '../utils/errors.js';
import { hmacSha256Hex } from '../utils/crypto.js';

export function requestContextMiddleware(config) {
  return (req, res, next) => {
    const incomingId = req.get('x-request-id');
    const requestId =
      incomingId && /^[a-zA-Z0-9\-_]{8,64}$/.test(incomingId)
        ? incomingId
        : crypto.randomUUID();
    req.requestId = requestId;
    const rawIp = req.ip || req.socket?.remoteAddress || 'unknown';
    const normalizedIp = rawIp === 'unknown' ? 'unknown' : ipKeyGenerator(rawIp);
    req.ipHash = hmacSha256Hex(normalizedIp, config.ipHashPepper);
    res.setHeader('X-Request-Id', requestId);
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
    res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
    next();
  };
}

export function helmetMiddleware(config) {
  return helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        defaultSrc: ["'none'"],
        baseUri: ["'none'"],
        formAction: ["'none'"],
        frameAncestors: ["'none'"],
      },
    },
    crossOriginEmbedderPolicy: true,
    crossOriginOpenerPolicy: { policy: 'same-origin' },
    crossOriginResourcePolicy: { policy: 'same-origin' },
    referrerPolicy: { policy: 'no-referrer' },
    xContentTypeOptions: true,
    xFrameOptions: { action: 'deny' },
    hsts:
      config.nodeEnv === 'production'
        ? { maxAge: 31_536_000, includeSubDomains: true, preload: true }
        : false,
  });
}

export function corsMiddleware(config) {
  const allowSet = new Set(config.allowedOrigins);
  return cors({
    origin(origin, callback) {
      // Same-origin / non-browser requests (curl, server-to-server) have no Origin header
      if (!origin) return callback(null, true);
      if (allowSet.has(origin)) return callback(null, true);
      return callback(new ForbiddenError('Origin not allowed by CORS policy', 'CORS_DENIED'));
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-CSRF-Token', 'X-Request-Id'],
    exposedHeaders: ['X-Request-Id', 'RateLimit-Remaining', 'RateLimit-Reset'],
    maxAge: 600,
  });
}

export function noStoreMiddleware(_req, res, next) {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Pragma', 'no-cache');
  next();
}
