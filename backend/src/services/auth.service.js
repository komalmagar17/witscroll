import { withTransaction, writeAuditLog } from '../config/database.js';
import {
  buildTotpUri,
  decryptSecret,
  encryptSecret,
  generateRecoveryCodes,
  generateTotpSecret,
  hashPassword,
  randomToken,
  randomUuid,
  runDummyPasswordCheck,
  sha256Hex,
  signAccessToken,
  verifyPassword,
  verifyTotpCode,
} from '../utils/crypto.js';
import {
  BadRequestError,
  ConflictError,
  LockedError,
  UnauthorizedError,
} from '../utils/errors.js';
import { normalizeEmail } from '../utils/sanitize.js';
import {
  ACCESS_COOKIE_NAME,
  REFRESH_COOKIE_NAME,
  issueCsrfCookie,
} from '../middlewares/csrf.js';

function sanitizeUser(row) {
  return {
    id: row.id,
    email: row.email,
    displayName: row.display_name,
    role: row.role,
    emailVerified: Boolean(row.email_verified),
    totpEnabled: Boolean(row.totp_enabled),
    preferredLanguage: row.preferred_language,
    preferredMode: row.preferred_mode,
    createdAt: row.created_at,
  };
}

export function createAuthService(db, config, documentService = null) {
  function cookieOptions(maxAgeMs) {
    return {
      httpOnly: true,
      secure: config.cookieSecure,
      sameSite: config.cookieSameSite,
      path: '/',
      maxAge: maxAgeMs,
    };
  }

  function setAuthCookies(res, { accessToken, refreshToken }) {
    res.cookie(ACCESS_COOKIE_NAME, accessToken, cookieOptions(config.accessTokenTtlSeconds * 1000));
    res.cookie(
      REFRESH_COOKIE_NAME,
      refreshToken,
      cookieOptions(config.refreshTokenTtlDays * 24 * 60 * 60 * 1000),
    );
    const csrfToken = issueCsrfCookie(res, config);
    return csrfToken;
  }

  function clearAuthCookies(res) {
    const opts = {
      httpOnly: true,
      secure: config.cookieSecure,
      sameSite: config.cookieSameSite,
      path: '/',
    };
    res.clearCookie(ACCESS_COOKIE_NAME, opts);
    res.clearCookie(REFRESH_COOKIE_NAME, opts);
  }

  async function issueSessionTokens(user, { ipHash = null, userAgent = null, familyId = null } = {}) {
    const accessToken = await signAccessToken(
      { sub: user.id, role: user.role, typ: 'access' },
      {
        secret: config.jwtSecret,
        issuer: config.jwtIssuer,
        audience: config.jwtAudience,
        ttlSeconds: config.accessTokenTtlSeconds,
      },
    );

    const refreshToken = randomToken(32);
    const tokenHash = sha256Hex(refreshToken);
    const sessionId = randomUuid();
    const sessionFamilyId = familyId || randomUuid();
    const now = new Date();
    const expiresAt = new Date(now.getTime() + config.refreshTokenTtlDays * 24 * 60 * 60 * 1000).toISOString();

    db.prepare(`
      INSERT INTO sessions (id, user_id, family_id, token_hash, expires_at, ip_hash, user_agent, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      sessionId,
      user.id,
      sessionFamilyId,
      tokenHash,
      expiresAt,
      ipHash,
      userAgent ? String(userAgent).slice(0, 250) : null,
      now.toISOString(),
    );

    return { accessToken, refreshToken, tokenHash, familyId: sessionFamilyId, expiresAt };
  }

  function migrateGuestData(guestId, userId) {
    if (!guestId || !documentService) return 0;
    return documentService.claimGuestDocuments(guestId, userId);
  }

  async function register({ email, password, displayName, preferredLanguage, preferredMode, guestId, ipHash, userAgent, requestId }) {
    const normalizedEmail = normalizeEmail(email);
    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(normalizedEmail);
    if (existing) {
      writeAuditLog(db, {
        event: 'auth.register',
        ipHash,
        requestId,
        outcome: 'duplicate',
      });
      throw new ConflictError('An account with this email already exists.', 'EMAIL_IN_USE');
    }

    const passwordHash = await hashPassword(password, config.argonMemoryKiB);
    const id = randomUuid();
    const nowIso = new Date().toISOString();

    db.prepare(`
      INSERT INTO users (
        id, email, display_name, password_hash, role, email_verified,
        preferred_language, preferred_mode, created_at, updated_at
      )
      VALUES (?, ?, ?, ?, 'user', 0, ?, ?, ?, ?)
    `).run(
      id,
      normalizedEmail,
      displayName,
      passwordHash,
      preferredLanguage || 'en',
      preferredMode || 'funny',
      nowIso,
      nowIso,
    );

    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
    const migratedDocs = migrateGuestData(guestId, user.id);
    const tokens = await issueSessionTokens(user, { ipHash, userAgent });

    writeAuditLog(db, {
      event: 'auth.register',
      userId: user.id,
      ipHash,
      requestId,
      outcome: 'ok',
      meta: { migratedDocs },
    });

    return {
      user: sanitizeUser(user),
      tokens,
      migratedDocuments: migratedDocs,
    };
  }

  async function login({ email, password, totpCode, recoveryCode, guestId, ipHash, userAgent, requestId }) {
    const normalizedEmail = normalizeEmail(email);
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(normalizedEmail);

    if (!user) {
      // Timing-attack defense: perform dummy Argon2id check
      await runDummyPasswordCheck(password, config.argonMemoryKiB);
      writeAuditLog(db, {
        event: 'auth.login',
        ipHash,
        requestId,
        outcome: 'failed_unknown_email',
      });
      throw new UnauthorizedError('Invalid email or password.', 'INVALID_CREDENTIALS');
    }

    const now = new Date();
    if (user.locked_until && user.locked_until > now.toISOString()) {
      const retryAfterSec = Math.max(1, Math.ceil((new Date(user.locked_until).getTime() - now.getTime()) / 1000));
      writeAuditLog(db, {
        event: 'auth.login',
        userId: user.id,
        ipHash,
        requestId,
        outcome: 'blocked_locked',
      });
      throw new LockedError(
        'Too many failed attempts. Your account is temporarily locked.',
        'ACCOUNT_LOCKED',
        { retryAfterSeconds: retryAfterSec },
      );
    }

    const passwordValid = await verifyPassword(user.password_hash, password);
    if (!passwordValid) {
      const attempts = (user.failed_login_attempts || 0) + 1;
      const shouldLock = attempts >= config.maxFailedLoginAttempts;
      const lockedUntil = shouldLock
        ? new Date(now.getTime() + config.accountLockMinutes * 60 * 1000).toISOString()
        : null;

      db.prepare(`
        UPDATE users
        SET failed_login_attempts = ?, locked_until = ?, updated_at = ?
        WHERE id = ?
      `).run(attempts, lockedUntil, now.toISOString(), user.id);

      writeAuditLog(db, {
        event: 'auth.login',
        userId: user.id,
        ipHash,
        requestId,
        outcome: shouldLock ? 'locked' : 'failed_bad_password',
        meta: { attempts },
      });

      if (shouldLock) {
        throw new LockedError(
          `Account temporarily locked for ${config.accountLockMinutes} minutes due to repeated failed attempts.`,
          'ACCOUNT_LOCKED',
          { retryAfterSeconds: config.accountLockMinutes * 60 },
        );
      }
      throw new UnauthorizedError('Invalid email or password.', 'INVALID_CREDENTIALS');
    }

    // Check 2FA if enabled
    if (user.totp_enabled) {
      if (!totpCode && !recoveryCode) {
        throw new UnauthorizedError(
          'Two-factor authentication code required.',
          'TOTP_REQUIRED',
        );
      }
      let twoFactorOk = false;
      if (totpCode && user.totp_secret_enc) {
        const secret = decryptSecret(user.totp_secret_enc, config.masterEncryptionKey);
        twoFactorOk = verifyTotpCode(secret, totpCode);
      } else if (recoveryCode && user.recovery_codes_json) {
        const codeHash = sha256Hex(recoveryCode.trim().toUpperCase());
        const storedHashes = JSON.parse(user.recovery_codes_json);
        const idx = storedHashes.indexOf(codeHash);
        if (idx !== -1) {
          storedHashes.splice(idx, 1);
          db.prepare('UPDATE users SET recovery_codes_json = ?, updated_at = ? WHERE id = ?').run(
            JSON.stringify(storedHashes),
            now.toISOString(),
            user.id,
          );
          twoFactorOk = true;
        }
      }

      if (!twoFactorOk) {
        writeAuditLog(db, {
          event: 'auth.login',
          userId: user.id,
          ipHash,
          requestId,
          outcome: 'failed_2fa',
        });
        throw new UnauthorizedError('Invalid two-factor authentication code.', 'INVALID_TOTP');
      }
    }

    // Reset lockout state on successful login
    db.prepare(`
      UPDATE users
      SET failed_login_attempts = 0, locked_until = NULL, updated_at = ?
      WHERE id = ?
    `).run(now.toISOString(), user.id);

    const migratedDocs = migrateGuestData(guestId, user.id);
    const tokens = await issueSessionTokens(user, { ipHash, userAgent });

    writeAuditLog(db, {
      event: 'auth.login',
      userId: user.id,
      ipHash,
      requestId,
      outcome: 'ok',
      meta: { migratedDocs },
    });

    return {
      user: sanitizeUser(user),
      tokens,
      migratedDocuments: migratedDocs,
    };
  }

  /**
   * Rotate refresh token with strict REUSE DETECTION.
   * If a previously rotated/revoked token is replayed, the ENTIRE session
   * family is immediately revoked to neutralize token theft.
   */
  async function refreshSession({ refreshToken, ipHash, userAgent, requestId }) {
    if (!refreshToken || typeof refreshToken !== 'string') {
      throw new UnauthorizedError('Refresh token missing.', 'INVALID_REFRESH_TOKEN');
    }

    const tokenHash = sha256Hex(refreshToken);
    const session = db.prepare('SELECT * FROM sessions WHERE token_hash = ?').get(tokenHash);
    if (!session) {
      throw new UnauthorizedError('Invalid refresh token.', 'INVALID_REFRESH_TOKEN');
    }

    const nowIso = new Date().toISOString();

    if (session.revoked_at || session.replaced_by_hash) {
      // Reuse of a rotated/revoked token => possible token theft! Kill entire family.
      db.prepare(`
        UPDATE sessions
        SET revoked_at = COALESCE(revoked_at, ?), revoked_reason = 'reuse_detected'
        WHERE family_id = ?
      `).run(nowIso, session.family_id);

      writeAuditLog(db, {
        event: 'auth.refresh_reuse_detected',
        userId: session.user_id,
        ipHash,
        requestId,
        outcome: 'alert_family_revoked',
        meta: { familyId: session.family_id },
      });

      throw new UnauthorizedError(
        'Session security alert detected. Please log in again.',
        'SESSION_COMPROMISED',
      );
    }

    if (session.expires_at < nowIso) {
      db.prepare(`
        UPDATE sessions SET revoked_at = ?, revoked_reason = 'expired' WHERE id = ?
      `).run(nowIso, session.id);
      throw new UnauthorizedError('Session expired. Please log in again.', 'REFRESH_EXPIRED');
    }

    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(session.user_id);
    if (!user) {
      throw new UnauthorizedError('User no longer exists.', 'INVALID_REFRESH_TOKEN');
    }

    const newTokens = await issueSessionTokens(user, {
      ipHash,
      userAgent,
      familyId: session.family_id,
    });

    db.prepare(`
      UPDATE sessions
      SET revoked_at = ?, revoked_reason = 'rotated', replaced_by_hash = ?
      WHERE id = ?
    `).run(nowIso, newTokens.tokenHash, session.id);

    writeAuditLog(db, {
      event: 'auth.refresh',
      userId: user.id,
      ipHash,
      requestId,
      outcome: 'ok',
    });

    return {
      user: sanitizeUser(user),
      tokens: newTokens,
    };
  }

  function logout({ refreshToken, userId, ipHash, requestId }) {
    if (refreshToken) {
      const tokenHash = sha256Hex(refreshToken);
      db.prepare(`
        UPDATE sessions
        SET revoked_at = COALESCE(revoked_at, ?), revoked_reason = 'logout'
        WHERE token_hash = ?
      `).run(new Date().toISOString(), tokenHash);
    }
    writeAuditLog(db, {
      event: 'auth.logout',
      userId: userId || null,
      ipHash,
      requestId,
      outcome: 'ok',
    });
  }

  function revokeAllSessions(userId, reason = 'logout_all', ipHash = null, requestId = null) {
    const result = db.prepare(`
      UPDATE sessions
      SET revoked_at = COALESCE(revoked_at, ?), revoked_reason = ?
      WHERE user_id = ? AND revoked_at IS NULL
    `).run(new Date().toISOString(), reason, userId);

    writeAuditLog(db, {
      event: 'auth.revoke_all_sessions',
      userId,
      ipHash,
      requestId,
      outcome: 'ok',
      meta: { reason, revokedCount: result.changes },
    });
    return result.changes;
  }

  async function changePassword({ userId, currentPassword, newPassword, ipHash, requestId }) {
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
    if (!user) throw new UnauthorizedError('User not found.');

    const valid = await verifyPassword(user.password_hash, currentPassword);
    if (!valid) {
      writeAuditLog(db, {
        event: 'auth.change_password',
        userId,
        ipHash,
        requestId,
        outcome: 'failed_bad_current',
      });
      throw new UnauthorizedError('Current password is incorrect.', 'INVALID_CREDENTIALS');
    }

    const sameAsOld = await verifyPassword(user.password_hash, newPassword);
    if (sameAsOld) {
      throw new BadRequestError('New password must be different from the current password.', 'PASSWORD_REUSED');
    }

    const newHash = await hashPassword(newPassword, config.argonMemoryKiB);
    withTransaction(db, () => {
      db.prepare('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?').run(
        newHash,
        new Date().toISOString(),
        userId,
      );
      db.prepare(`
        UPDATE sessions
        SET revoked_at = COALESCE(revoked_at, ?), revoked_reason = 'password_changed'
        WHERE user_id = ? AND revoked_at IS NULL
      `).run(new Date().toISOString(), userId);
    });

    writeAuditLog(db, {
      event: 'auth.change_password',
      userId,
      ipHash,
      requestId,
      outcome: 'ok',
    });
  }

  function setupTotp(userId) {
    const user = db.prepare('SELECT id, email, totp_enabled FROM users WHERE id = ?').get(userId);
    if (!user) throw new UnauthorizedError('User not found.');
    if (user.totp_enabled) {
      throw new ConflictError('Two-factor authentication is already enabled.', 'TOTP_ALREADY_ENABLED');
    }

    const secret = generateTotpSecret();
    const enc = encryptSecret(secret, config.masterEncryptionKey);
    db.prepare('UPDATE users SET totp_temp_secret_enc = ?, updated_at = ? WHERE id = ?').run(
      enc,
      new Date().toISOString(),
      userId,
    );

    return {
      secret,
      otpauthUri: buildTotpUri({ appName: config.appName, email: user.email, secretBase32: secret }),
    };
  }

  function confirmTotp({ userId, code, ipHash, requestId }) {
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
    if (!user || !user.totp_temp_secret_enc) {
      throw new BadRequestError('Start 2FA setup first before verifying.', 'TOTP_NOT_INITIALIZED');
    }

    const secret = decryptSecret(user.totp_temp_secret_enc, config.masterEncryptionKey);
    if (!verifyTotpCode(secret, code)) {
      throw new UnauthorizedError('Invalid authenticator code. Please try again.', 'INVALID_TOTP');
    }

    const recoveryCodes = generateRecoveryCodes(8);
    const recoveryHashes = recoveryCodes.map((c) => sha256Hex(c.toUpperCase()));

    db.prepare(`
      UPDATE users
      SET totp_enabled = 1,
          totp_secret_enc = ?,
          totp_temp_secret_enc = NULL,
          recovery_codes_json = ?,
          updated_at = ?
      WHERE id = ?
    `).run(user.totp_temp_secret_enc, JSON.stringify(recoveryHashes), new Date().toISOString(), userId);

    writeAuditLog(db, {
      event: 'auth.totp_enabled',
      userId,
      ipHash,
      requestId,
      outcome: 'ok',
    });

    return { totpEnabled: true, recoveryCodes };
  }

  async function disableTotp({ userId, password, code, ipHash, requestId }) {
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
    if (!user || !user.totp_enabled || !user.totp_secret_enc) {
      throw new BadRequestError('Two-factor authentication is not enabled.', 'TOTP_NOT_ENABLED');
    }

    const pwOk = await verifyPassword(user.password_hash, password);
    if (!pwOk) throw new UnauthorizedError('Invalid password.', 'INVALID_CREDENTIALS');

    const secret = decryptSecret(user.totp_secret_enc, config.masterEncryptionKey);
    if (!verifyTotpCode(secret, code)) {
      throw new UnauthorizedError('Invalid authenticator code.', 'INVALID_TOTP');
    }

    db.prepare(`
      UPDATE users
      SET totp_enabled = 0, totp_secret_enc = NULL, recovery_codes_json = NULL, updated_at = ?
      WHERE id = ?
    `).run(new Date().toISOString(), userId);

    writeAuditLog(db, {
      event: 'auth.totp_disabled',
      userId,
      ipHash,
      requestId,
      outcome: 'ok',
    });

    return { totpEnabled: false };
  }

  function createAuthToken(userId, purpose, ttlMinutes) {
    const rawToken = randomToken(32);
    const tokenHash = sha256Hex(rawToken);
    const now = new Date();
    const expiresAt = new Date(now.getTime() + ttlMinutes * 60 * 1000).toISOString();

    db.prepare(`
      INSERT INTO auth_tokens (id, user_id, purpose, token_hash, expires_at, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(randomUuid(), userId, purpose, tokenHash, expiresAt, now.toISOString());

    return { rawToken, expiresAt };
  }

  function requestPasswordReset(email, ipHash = null, requestId = null) {
    const normalizedEmail = normalizeEmail(email);
    const user = db.prepare('SELECT id FROM users WHERE email = ?').get(normalizedEmail);
    let devToken = null;
    if (user) {
      const { rawToken } = createAuthToken(user.id, 'password_reset', 30);
      // Only return token in dev/test; in production deliver via email SMTP provider
      if (config.nodeEnv !== 'production') {
        devToken = rawToken;
      }
      writeAuditLog(db, {
        event: 'auth.password_reset_requested',
        userId: user.id,
        ipHash,
        requestId,
        outcome: 'ok',
      });
    }
    return {
      message: 'If an account matches that email, a password reset link has been sent.',
      ...(devToken ? { devResetToken: devToken } : {}),
    };
  }

  async function confirmPasswordReset({ token, newPassword, ipHash = null, requestId = null }) {
    const tokenHash = sha256Hex(token);
    const nowIso = new Date().toISOString();
    const row = db
      .prepare(`
        SELECT * FROM auth_tokens
        WHERE token_hash = ? AND purpose = 'password_reset' AND used_at IS NULL AND expires_at > ?
      `)
      .get(tokenHash, nowIso);

    if (!row) {
      throw new BadRequestError('Invalid or expired password reset token.', 'INVALID_RESET_TOKEN');
    }

    const newHash = await hashPassword(newPassword, config.argonMemoryKiB);
    withTransaction(db, () => {
      db.prepare('UPDATE auth_tokens SET used_at = ? WHERE id = ?').run(nowIso, row.id);
      db.prepare(`
        UPDATE users
        SET password_hash = ?, failed_login_attempts = 0, locked_until = NULL, updated_at = ?
        WHERE id = ?
      `).run(newHash, nowIso, row.user_id);
      db.prepare(`
        UPDATE sessions
        SET revoked_at = COALESCE(revoked_at, ?), revoked_reason = 'password_reset'
        WHERE user_id = ? AND revoked_at IS NULL
      `).run(nowIso, row.user_id);
    });

    writeAuditLog(db, {
      event: 'auth.password_reset_completed',
      userId: row.user_id,
      ipHash,
      requestId,
      outcome: 'ok',
    });
  }

  function updatePreferences(userId, { displayName, preferredLanguage, preferredMode }) {
    const current = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
    if (!current) throw new UnauthorizedError('User not found.');

    db.prepare(`
      UPDATE users
      SET display_name = ?, preferred_language = ?, preferred_mode = ?, updated_at = ?
      WHERE id = ?
    `).run(
      displayName ?? current.display_name,
      preferredLanguage ?? current.preferred_language,
      preferredMode ?? current.preferred_mode,
      new Date().toISOString(),
      userId,
    );

    const updated = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
    return sanitizeUser(updated);
  }

  function getActiveSessions(userId) {
    const nowIso = new Date().toISOString();
    return db
      .prepare(`
        SELECT id, family_id, user_agent, created_at, expires_at
        FROM sessions
        WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
        ORDER BY created_at DESC
      `)
      .all(userId, nowIso);
  }

  return {
    register,
    login,
    refreshSession,
    logout,
    revokeAllSessions,
    changePassword,
    setupTotp,
    confirmTotp,
    disableTotp,
    requestPasswordReset,
    confirmPasswordReset,
    updatePreferences,
    getActiveSessions,
    setAuthCookies,
    clearAuthCookies,
    sanitizeUser,
  };
}
