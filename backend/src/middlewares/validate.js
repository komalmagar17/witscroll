import { BadRequestError } from '../utils/errors.js';

export function validate({ body, params, query } = {}) {
  return (req, _res, next) => {
    try {
      req.validated = req.validated || {};
      if (body) {
        const result = body.safeParse(req.body);
        if (!result.success) {
          return next(
            new BadRequestError('Validation failed', 'VALIDATION_ERROR', formatZodIssues(result.error)),
          );
        }
        req.validated.body = result.data;
        req.body = result.data;
      }
      if (params) {
        const result = params.safeParse(req.params);
        if (!result.success) {
          return next(
            new BadRequestError('Invalid route parameter', 'VALIDATION_ERROR', formatZodIssues(result.error)),
          );
        }
        req.validated.params = result.data;
      }
      if (query) {
        const result = query.safeParse(req.query);
        if (!result.success) {
          return next(
            new BadRequestError('Invalid query parameter', 'VALIDATION_ERROR', formatZodIssues(result.error)),
          );
        }
        req.validated.query = result.data;
      }
      return next();
    } catch (err) {
      return next(err);
    }
  };
}

function formatZodIssues(zodError) {
  return (zodError.issues || []).map((issue) => ({
    field: issue.path.join('.') || 'root',
    message: issue.message,
  }));
}
