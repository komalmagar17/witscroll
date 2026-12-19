import { z } from 'zod';

const COMMON_PASSWORDS = new Set([
  'password123',
  'password1234',
  '1234567890',
  '123456789012',
  'qwerty12345',
  'admin12345',
  'letmein1234',
  'welcome1234',
  'iloveyou123',
  'abc1234567',
]);

export const SUPPORTED_LANGUAGES = [
  'en', 'hi', 'hinglish', 'mr', 'es', 'fr', 'de', 'pt', 'ar', 'ja', 'ko', 'zh', 'ta', 'te', 'bn', 'gu', 'pa', 'auto',
];

export const TEACHING_MODES = ['funny', 'story', 'quiz', 'eli5', 'exam'];

export const passwordSchema = z
  .string()
  .min(10, 'Password must be at least 10 characters long')
  .max(128, 'Password must be at most 128 characters long')
  .refine((val) => !COMMON_PASSWORDS.has(val.toLowerCase()), {
    message: 'This password is too common. Please choose a stronger one.',
  })
  .refine((val) => {
    const classes = [
      /[a-z]/.test(val),
      /[A-Z]/.test(val),
      /\d/.test(val),
      /[^A-Za-z0-9]/.test(val),
    ].filter(Boolean).length;
    return classes >= 3 || val.length >= 16;
  }, {
    message: 'Use at least 3 of: lowercase, uppercase, numbers, symbols (or a 16+ character passphrase).',
  });

export const emailSchema = z
  .string()
  .trim()
  .toLowerCase()
  .email('Please provide a valid email address')
  .max(254);

export const registerSchema = z.strictObject({
  email: emailSchema,
  password: passwordSchema,
  displayName: z.string().trim().min(2).max(60),
  preferredLanguage: z.enum(SUPPORTED_LANGUAGES).optional().default('en'),
  preferredMode: z.enum(TEACHING_MODES).optional().default('funny'),
});

export const loginSchema = z.strictObject({
  email: emailSchema,
  password: z.string().min(1).max(128),
  totpCode: z.string().regex(/^\d{6}$/, 'TOTP code must be 6 digits').optional(),
  recoveryCode: z.string().trim().min(8).max(20).optional(),
});

export const changePasswordSchema = z.strictObject({
  currentPassword: z.string().min(1).max(128),
  newPassword: passwordSchema,
});

export const totpVerifySchema = z.strictObject({
  code: z.string().regex(/^\d{6}$/, 'TOTP code must be 6 digits'),
});

export const totpDisableSchema = z.strictObject({
  password: z.string().min(1).max(128),
  code: z.string().regex(/^\d{6}$/, 'TOTP code must be 6 digits'),
});

export const passwordResetRequestSchema = z.strictObject({
  email: emailSchema,
});

export const passwordResetConfirmSchema = z.strictObject({
  token: z.string().min(20).max(200),
  newPassword: passwordSchema,
});

export const verifyEmailSchema = z.strictObject({
  token: z.string().min(20).max(200),
});

export const updatePreferencesSchema = z.strictObject({
  displayName: z.string().trim().min(2).max(60).optional(),
  preferredLanguage: z.enum(SUPPORTED_LANGUAGES).optional(),
  preferredMode: z.enum(TEACHING_MODES).optional(),
});
