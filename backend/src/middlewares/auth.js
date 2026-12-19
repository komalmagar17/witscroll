import { verifyAccessToken, verifySignedGuestId } from '../utils/crypto.js';
import { ForbiddenError, UnauthorizedError } from '../utils/errors.js';
import { ACCESS_COOKIE_NAME, GUEST_COOKIE_NAME } from './csrf.js';

function extractAccessToken(req) {
  const authHeader = req.get('authorization');
  if (authHeader && /^Bearer\s+/i.test(authHeader)) {
    return authHeader.replace(/^Bearer\s+/i, '').trim();
  }
  const cookieToken = req.cookies?.[ACCESS_COOKIE_NAME];
  if (cookieToken && typeof cookieToken === 'string') {
    return cookieToken;
  }
  return null;
}

export function createAuthMiddlewares(db, config) {
  async function loadUserFromToken(token) {
    const payload = await verifyAccessToken(token, {
      secret: config.jwtSecret,
      issuer: config.jwtIssuer,
      audience: config.jwtAudience,
    });
    if (payload.typ !== 'access' || typeof payload.sub !== 'string') {
      throw new UnauthorizedError('Invalid access token', 'INVALID_TOKEN');
    }
    const user = db
      .prepare(`
        SELECT id, email, display_name, role, email_verified, totp_enabled,
               preferred_language, preferred_mode, created_at, updated_at
        FROM users WHERE id = ?
      `)
      .get(payload.sub);
    if (!user) {
      throw new UnauthorizedError('User no longer exists', 'INVALID_TOKEN');
    }
    return user;
  }

  const requireAuth = async (req, _res, next) => {
    try {
      const token = extractAccessToken(req);
      if (!token) {
        return next(new UnauthorizedError('Please log in to continue.', 'LOGIN_REQUIRED'));
      }
      const user = await loadUserFromToken(token);
      req.auth = { type: 'user', id: user.id, user };
      return next();
    } catch {
      return next(new UnauthorizedError('Invalid or expired session. Please log in again.', 'INVALID_TOKEN'));
    }
  };

  const optionalAuthOrGuest = async (req, _res, next) => {
    const token = extractAccessToken(req);
    if (token) {
      try {
        const user = await loadUserFromToken(token);
        req.auth = { type: 'user', id: user.id, user };
        return next();
      } catch {
        // Explicit invalid Bearer header should fail closed rather than silently downgrading to guest
        if (req.get('authorization')) {
          return next(new UnauthorizedError('Invalid or expired access token.', 'INVALID_TOKEN'));
        }
      }
    }

    const signedGuest = req.cookies?.[GUEST_COOKIE_NAME];
    const guestId = verifySignedGuestId(signedGuest, config.cookieSecret);
    req.auth = {
      type: 'guest',
      id: guestId || null,
      guestId: guestId || null,
      needsNewCookie: !guestId,
    };
    return next();
  };

  const requireAdmin = (req, _res, next) => {
    if (!req.auth || req.auth.type !== 'user' || req.auth.user.role !== 'admin') {
      return next(new ForbiddenError('Administrator privileges required.', 'ADMIN_REQUIRED'));
    }
    return next();
  };

  return { requireAuth, optionalAuthOrGuest, requireAdmin };
}
