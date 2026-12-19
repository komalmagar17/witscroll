import { Router } from 'express';
import { validate } from '../middlewares/validate.js';
import {
  changePasswordSchema,
  loginSchema,
  passwordResetConfirmSchema,
  passwordResetRequestSchema,
  registerSchema,
  totpDisableSchema,
  totpVerifySchema,
  updatePreferencesSchema,
} from '../validators/auth.validators.js';

export function createAuthRoutes({ authController, authMiddlewares, limiters }) {
  const router = Router();
  const { requireAuth, optionalAuthOrGuest } = authMiddlewares;

  router.get('/csrf', optionalAuthOrGuest, authController.getGuestCsrfAndStatus);
  router.get('/me', optionalAuthOrGuest, authController.me);

  router.post('/register', limiters.auth, optionalAuthOrGuest, validate({ body: registerSchema }), authController.register);
  router.post('/login', limiters.auth, optionalAuthOrGuest, validate({ body: loginSchema }), authController.login);
  router.post('/refresh', limiters.auth, authController.refresh);
  router.post('/logout', optionalAuthOrGuest, authController.logout);
  router.post('/logout-all', requireAuth, authController.logoutAll);

  router.get('/sessions', requireAuth, authController.sessions);
  router.post('/change-password', limiters.auth, requireAuth, validate({ body: changePasswordSchema }), authController.changePassword);
  router.patch('/preferences', requireAuth, validate({ body: updatePreferencesSchema }), authController.updatePreferences);

  router.post('/2fa/setup', limiters.auth, requireAuth, authController.setupTotp);
  router.post('/2fa/verify', limiters.auth, requireAuth, validate({ body: totpVerifySchema }), authController.confirmTotp);
  router.post('/2fa/disable', limiters.auth, requireAuth, validate({ body: totpDisableSchema }), authController.disableTotp);

  router.post('/password-reset/request', limiters.auth, validate({ body: passwordResetRequestSchema }), authController.requestPasswordReset);
  router.post('/password-reset/confirm', limiters.auth, validate({ body: passwordResetConfirmSchema }), authController.confirmPasswordReset);

  return router;
}
