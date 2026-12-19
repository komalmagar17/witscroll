import { REFRESH_COOKIE_NAME, issueCsrfCookie } from '../middlewares/csrf.js';
import { SUPPORTED_LANGUAGES, TEACHING_MODES } from '../validators/auth.validators.js';

export function createHealthController(db, config, aiRouter) {
  return {
    health(_req, res) {
      let dbOk = false;
      try {
        db.prepare('SELECT 1 AS ok').get();
        dbOk = true;
      } catch {
        dbOk = false;
      }

      const aiStatus = aiRouter.getPublicStatus();
      res.status(dbOk ? 200 : 503).json({
        status: dbOk ? 'ok' : 'degraded',
        app: config.appName,
        database: dbOk ? 'connected' : 'error',
        aiProvidersReady: aiStatus.totalConfiguredKeys > 0,
        supportedLanguages: SUPPORTED_LANGUAGES,
        teachingModes: TEACHING_MODES,
        guestFreeChats: config.guestFreeChats,
        timestamp: new Date().toISOString(),
      });
    },

    csrf(_req, res) {
      const csrfToken = issueCsrfCookie(res, config);
      res.json({ csrfToken });
    },
  };
}

export function createAuthController({ authService, guestService, config }) {
  return {
    async register(req, res) {
      const guestId = req.auth?.type === 'guest' ? req.auth.guestId : null;
      const result = await authService.register({
        ...req.validated.body,
        guestId,
        ipHash: req.ipHash,
        userAgent: req.get('user-agent'),
        requestId: req.requestId,
      });

      const csrfToken = authService.setAuthCookies(res, result.tokens);
      if (guestId) guestService.clearGuestCookie(res);

      res.status(201).json({
        user: result.user,
        accessToken: result.tokens.accessToken,
        csrfToken,
        migratedDocuments: result.migratedDocuments,
      });
    },

    async login(req, res) {
      const guestId = req.auth?.type === 'guest' ? req.auth.guestId : null;
      const result = await authService.login({
        ...req.validated.body,
        guestId,
        ipHash: req.ipHash,
        userAgent: req.get('user-agent'),
        requestId: req.requestId,
      });

      const csrfToken = authService.setAuthCookies(res, result.tokens);
      if (guestId) guestService.clearGuestCookie(res);

      res.json({
        user: result.user,
        accessToken: result.tokens.accessToken,
        csrfToken,
        migratedDocuments: result.migratedDocuments,
      });
    },

    async refresh(req, res) {
      const refreshToken = req.cookies?.[REFRESH_COOKIE_NAME] || req.body?.refreshToken;
      const result = await authService.refreshSession({
        refreshToken,
        ipHash: req.ipHash,
        userAgent: req.get('user-agent'),
        requestId: req.requestId,
      });

      const csrfToken = authService.setAuthCookies(res, result.tokens);
      res.json({
        user: result.user,
        accessToken: result.tokens.accessToken,
        csrfToken,
      });
    },

    logout(req, res) {
      const refreshToken = req.cookies?.[REFRESH_COOKIE_NAME];
      authService.logout({
        refreshToken,
        userId: req.auth?.type === 'user' ? req.auth.user.id : null,
        ipHash: req.ipHash,
        requestId: req.requestId,
      });
      authService.clearAuthCookies(res);
      res.json({ loggedOut: true });
    },

    logoutAll(req, res) {
      const revokedCount = authService.revokeAllSessions(
        req.auth.user.id,
        'logout_all',
        req.ipHash,
        req.requestId,
      );
      authService.clearAuthCookies(res);
      res.json({ loggedOutAll: true, revokedSessions: revokedCount });
    },

    me(req, res) {
      if (req.auth?.type === 'user') {
        return res.json({
          authenticated: true,
          user: authService.sanitizeUser(req.auth.user),
        });
      }
      const guestStatus = guestService.checkGuestStatus(req.auth?.guestId, req.ipHash);
      return res.json({
        authenticated: false,
        user: null,
        guestStatus,
      });
    },

    sessions(req, res) {
      const list = authService.getActiveSessions(req.auth.user.id);
      res.json({ sessions: list });
    },

    async changePassword(req, res) {
      await authService.changePassword({
        userId: req.auth.user.id,
        ...req.validated.body,
        ipHash: req.ipHash,
        requestId: req.requestId,
      });
      authService.clearAuthCookies(res);
      res.json({ message: 'Password updated. Please log in again on all devices.' });
    },

    updatePreferences(req, res) {
      const user = authService.updatePreferences(req.auth.user.id, req.validated.body);
      res.json({ user });
    },

    setupTotp(req, res) {
      const data = authService.setupTotp(req.auth.user.id);
      res.json(data);
    },

    confirmTotp(req, res) {
      const data = authService.confirmTotp({
        userId: req.auth.user.id,
        code: req.validated.body.code,
        ipHash: req.ipHash,
        requestId: req.requestId,
      });
      res.json(data);
    },

    async disableTotp(req, res) {
      const data = await authService.disableTotp({
        userId: req.auth.user.id,
        password: req.validated.body.password,
        code: req.validated.body.code,
        ipHash: req.ipHash,
        requestId: req.requestId,
      });
      res.json(data);
    },

    requestPasswordReset(req, res) {
      const data = authService.requestPasswordReset(
        req.validated.body.email,
        req.ipHash,
        req.requestId,
      );
      res.json(data);
    },

    async confirmPasswordReset(req, res) {
      await authService.confirmPasswordReset({
        ...req.validated.body,
        ipHash: req.ipHash,
        requestId: req.requestId,
      });
      res.json({ message: 'Password has been reset successfully. You may now log in.' });
    },

    getGuestCsrfAndStatus(req, res) {
      const csrfToken = issueCsrfCookie(res, config);
      const guestStatus = guestService.checkGuestStatus(req.auth?.guestId, req.ipHash);
      res.json({ csrfToken, guestStatus });
    },
  };
}
