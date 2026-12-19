import { AppError, NotFoundError } from '../utils/errors.js';
import { logger } from '../utils/logger.js';

export function notFoundHandler(_req, _res, next) {
  next(new NotFoundError('API endpoint not found', 'ROUTE_NOT_FOUND'));
}

export function createErrorHandler(config) {
  // eslint-disable-next-line no-unused-vars
  return (err, req, res, _next) => {
    if (err instanceof AppError) {
      if (err.statusCode >= 500) {
        logger.error('Operational server error', {
          requestId: req.requestId,
          path: req.originalUrl,
          code: err.code,
          error: err.message,
        });
      }
      const body = {
        error: {
          code: err.code,
          message: err.message,
          requestId: req.requestId,
          ...(err.details ? { details: err.details } : {}),
        },
      };
      return res.status(err.statusCode).json(body);
    }

    // Handle malformed JSON body safely
    if (err?.type === 'entity.parse.failed') {
      return res.status(400).json({
        error: {
          code: 'INVALID_JSON',
          message: 'Malformed JSON request body.',
          requestId: req.requestId,
        },
      });
    }

    if (err?.type === 'entity.too.large') {
      return res.status(413).json({
        error: {
          code: 'PAYLOAD_TOO_LARGE',
          message: 'Request payload is too large.',
          requestId: req.requestId,
        },
      });
    }

    logger.error('Unhandled error', {
      requestId: req.requestId,
      method: req.method,
      path: req.originalUrl,
      error: err,
    });

    return res.status(500).json({
      error: {
        code: 'INTERNAL_ERROR',
        message: config.nodeEnv === 'production' ? 'An unexpected error occurred.' : (err?.message || 'Internal error'),
        requestId: req.requestId,
      },
    });
  };
}
