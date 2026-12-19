import { ForbiddenError } from '../utils/errors.js';
import { randomToken, timingSafeEqualStr } from '../utils/crypto.js';

export const CSRF_COOKIE_NAME = 'witscroll_csrf';
export const ACCESS_COOKIE_NAME = 'witscroll_access';
export const REFRESH_COOKIE_NAME = 'witscroll_refresh';
export const GUEST_COOKIE_NAME = 'witscroll_guest';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

export function issueCsrfCookie(res, config) {
  const token = randomToken(32);
  res.cookie(CSRF_COOKIE_NAME, token, {
    httpOnly: false, // Must be readable by SPA to send in X-CSRF-Token header
    secure: config.cookieSecure,
    sameSite: config.cookieSameSite,
    path: '/',
    maxAge: 24 * 60 * 60 * 1000,
  });
  return token;
}

/**
 * Defense-in-depth CSRF protection for state-changing requests:
 * 1. Always verify Origin (when present) against strict ALLOWED_ORIGINS.
 * 2. When the client sends auth/guest cookies (and is not purely using an explicit
 *    Authorization: Bearer token), require matching double-submit CSRF cookie & header.
 */
export function csrfProtection(config) {
  const allowedOrigins = new Set(config.allowedOrigins);

  return (req, res, next) => {
    if (SAFE_METHODS.has(req.method)) return next();

    const origin = req.get('origin');
    if (origin && !allowedOrigins.has(origin)) {
      return next(new ForbiddenError('Invalid request origin', 'CSRF_ORIGIN_MISMATCH'));
    }

    const referer = req.get('referer');
    if (!origin && referer) {
      try {
        const refOrigin = new URL(referer).origin;
        if (!allowedOrigins.has(refOrigin)) {
          return next(new ForbiddenError('Invalid request referer', 'CSRF_ORIGIN_MISMATCH'));
        }
      } catch {
        return next(new ForbiddenError('Malformed referer header', 'CSRF_ORIGIN_MISMATCH'));
      }
    }

    const hasBearer = /^Bearer\s+\S+/i.test(req.get('authorization') || '');
    const hasSessionCookies = Boolean(
      req.cookies?.[ACCESS_COOKIE_NAME] ||
      req.cookies?.[REFRESH_COOKIE_NAME] ||
      req.cookies?.[GUEST_COOKIE_NAME],
    );

    // Pure Bearer-token API clients (no session cookies) are not vulnerable to classic CSRF
    if (hasBearer && !hasSessionCookies) {
      return next();
    }

    // Require double-submit token whenever cookies are used on mutating endpoints
    if (hasSessionCookies) {
      const cookieToken = req.cookies?.[CSRF_COOKIE_NAME];
      const headerToken = req.get('x-csrf-token');
      if (!cookieToken || !headerToken || !timingSafeEqualStr(cookieToken, headerToken)) {
        return next(new ForbiddenError('Invalid or missing CSRF token', 'CSRF_INVALID'));
      }
    }

    return next();
  };
}
