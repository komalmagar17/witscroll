import crypto from 'node:crypto';
import path from 'node:path';
import dotenv from 'dotenv';
import { z } from 'zod';

dotenv.config({ quiet: true });

function parseBool(val, fallback = false) {
  if (val === undefined || val === '') return fallback;
  return String(val).toLowerCase() === 'true' || String(val) === '1';
}

function parseList(val) {
  if (!val) return [];
  return String(val)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

const rawEnv = process.env;
const nodeEnv = rawEnv.NODE_ENV || 'development';
const isProd = nodeEnv === 'production';

// Fail-fast in production; generate ephemeral strong secrets in dev/test only.
function requireOrDevSecret(name, byteLen = 48, isHex = false) {
  const value = rawEnv[name];
  if (value && value.trim().length > 0) {
    return value.trim();
  }
  if (isProd) {
    throw new Error(`CRITICAL: Missing required production environment variable: ${name}`);
  }
  return isHex
    ? crypto.randomBytes(byteLen).toString('hex')
    : crypto.randomBytes(byteLen).toString('base64url');
}

const envSchema = z.object({
  appName: z.string().min(1).max(60),
  nodeEnv: z.enum(['development', 'test', 'production']),
  port: z.coerce.number().int().min(1).max(65535),
  host: z.string().min(1),
  allowedOrigins: z.array(z.string().min(1)),
  trustProxy: z.union([z.boolean(), z.coerce.number().int().min(0)]),

  jwtSecret: z.string().min(32, 'JWT_SECRET must be at least 32 characters'),
  jwtIssuer: z.string().min(1),
  jwtAudience: z.string().min(1),
  accessTokenTtlSeconds: z.coerce.number().int().min(60).max(3600),
  refreshTokenTtlDays: z.coerce.number().int().min(1).max(90),
  cookieSecret: z.string().min(32, 'COOKIE_SECRET must be at least 32 characters'),
  masterEncryptionKey: z
    .string()
    .regex(/^[0-9a-fA-F]{64}$/, 'MASTER_ENCRYPTION_KEY must be a 64-character hex string (32 bytes)'),
  ipHashPepper: z.string().min(16, 'IP_HASH_PEPPER must be at least 16 characters'),
  cookieSecure: z.boolean(),
  cookieSameSite: z.enum(['strict', 'lax', 'none']),

  dbPath: z.string().min(1),
  uploadTempDir: z.string().min(1),

  maxFileSizeBytes: z.number().int().positive(),
  guestMaxFileSizeBytes: z.number().int().positive(),
  maxDocsPerUser: z.coerce.number().int().min(1).max(200),
  guestFreeChats: z.coerce.number().int().min(0).max(5),
  guestChatsPerIpPerDay: z.coerce.number().int().min(1).max(100),
  guestTtlMinutes: z.coerce.number().int().min(10).max(1440),

  maxFailedLoginAttempts: z.coerce.number().int().min(3).max(20),
  accountLockMinutes: z.coerce.number().int().min(1).max(120),
  argonMemoryKiB: z.coerce.number().int().min(8192).max(262144),
  requireEmailVerification: z.boolean(),

  globalRateLimitMax: z.coerce.number().int().min(10),
  globalRateLimitWindowMs: z.coerce.number().int().min(1000),
  authRateLimitMax: z.coerce.number().int().min(5),
  authRateLimitWindowMs: z.coerce.number().int().min(1000),
  chatRateLimitMax: z.coerce.number().int().min(5),
  chatRateLimitWindowMs: z.coerce.number().int().min(1000),
  uploadRateLimitMax: z.coerce.number().int().min(3),
  uploadRateLimitWindowMs: z.coerce.number().int().min(1000),

  ai: z.object({
    requestTimeoutMs: z.coerce.number().int().min(3000).max(120000),
    keyCooldownSeconds: z.coerce.number().int().min(5).max(3600),
    maxOutputTokens: z.coerce.number().int().min(128).max(4096),
    maxContextChars: z.coerce.number().int().min(1000).max(60000),
    geminiKeys: z.array(z.string()),
    geminiModel: z.string(),
    groqKeys: z.array(z.string()),
    groqModel: z.string(),
    openrouterKeys: z.array(z.string()),
    openrouterModel: z.string(),
    mistralKeys: z.array(z.string()),
    mistralModel: z.string(),
    ollamaEnabled: z.boolean(),
    allowLocalOllama: z.boolean(),
    ollamaBaseUrl: z.string(),
    ollamaModel: z.string(),
    customBaseUrl: z.string(),
    customKeys: z.array(z.string()),
    customModel: z.string(),
    customName: z.string(),
  }),
});

export function loadConfig(overrides = {}) {
  const maxFileSizeMb = Number(rawEnv.MAX_FILE_SIZE_MB || 15);
  const guestMaxFileSizeMb = Number(rawEnv.GUEST_MAX_FILE_SIZE_MB || 5);
  const allowedOrigins = parseList(
    rawEnv.ALLOWED_ORIGINS || 'http://localhost:5173,http://127.0.0.1:5173',
  );

  const trustProxyRaw = rawEnv.TRUST_PROXY;
  const trustProxy =
    trustProxyRaw === 'true'
      ? 1
      : trustProxyRaw === 'false' || !trustProxyRaw
        ? 0
        : Number(trustProxyRaw);

  const candidate = {
    appName: rawEnv.APP_NAME || 'WitScroll',
    nodeEnv,
    port: rawEnv.PORT || 4000,
    host: rawEnv.HOST || '127.0.0.1',
    allowedOrigins,
    trustProxy,

    jwtSecret: requireOrDevSecret('JWT_SECRET', 48),
    jwtIssuer: rawEnv.JWT_ISSUER || 'witscroll-api',
    jwtAudience: rawEnv.JWT_AUDIENCE || 'witscroll-client',
    accessTokenTtlSeconds: rawEnv.ACCESS_TOKEN_TTL_SECONDS || 900,
    refreshTokenTtlDays: rawEnv.REFRESH_TOKEN_TTL_DAYS || 14,
    cookieSecret: requireOrDevSecret('COOKIE_SECRET', 48),
    masterEncryptionKey: requireOrDevSecret('MASTER_ENCRYPTION_KEY', 32, true),
    ipHashPepper: requireOrDevSecret('IP_HASH_PEPPER', 32),
    cookieSecure: parseBool(rawEnv.COOKIE_SECURE, isProd),
    cookieSameSite: (rawEnv.COOKIE_SAMESITE || (isProd ? 'strict' : 'lax')).toLowerCase(),

    dbPath: rawEnv.DB_PATH || path.resolve(process.cwd(), 'data', 'witscroll.db'),
    uploadTempDir: rawEnv.UPLOAD_TEMP_DIR || path.resolve(process.cwd(), 'data', 'tmp'),

    maxFileSizeBytes: Math.round(maxFileSizeMb * 1024 * 1024),
    guestMaxFileSizeBytes: Math.round(guestMaxFileSizeMb * 1024 * 1024),
    maxDocsPerUser: rawEnv.MAX_DOCS_PER_USER || 20,
    guestFreeChats: rawEnv.GUEST_FREE_CHATS ?? 1,
    guestChatsPerIpPerDay: rawEnv.GUEST_CHATS_PER_IP_PER_DAY || 3,
    guestTtlMinutes: rawEnv.GUEST_TTL_MINUTES || 120,

    maxFailedLoginAttempts: rawEnv.MAX_FAILED_LOGIN_ATTEMPTS || 5,
    accountLockMinutes: rawEnv.ACCOUNT_LOCK_MINUTES || 15,
    argonMemoryKiB: rawEnv.ARGON_MEMORY_KIB || (nodeEnv === 'test' ? 16384 : 65536),
    requireEmailVerification: parseBool(rawEnv.REQUIRE_EMAIL_VERIFICATION, false),

    globalRateLimitMax: rawEnv.GLOBAL_RATE_LIMIT_MAX || 120,
    globalRateLimitWindowMs: rawEnv.GLOBAL_RATE_LIMIT_WINDOW_MS || 60_000,
    authRateLimitMax: rawEnv.AUTH_RATE_LIMIT_MAX || 15,
    authRateLimitWindowMs: rawEnv.AUTH_RATE_LIMIT_WINDOW_MS || 900_000,
    chatRateLimitMax: rawEnv.CHAT_RATE_LIMIT_MAX || 30,
    chatRateLimitWindowMs: rawEnv.CHAT_RATE_LIMIT_WINDOW_MS || 60_000,
    uploadRateLimitMax: rawEnv.UPLOAD_RATE_LIMIT_MAX || 10,
    uploadRateLimitWindowMs: rawEnv.UPLOAD_RATE_LIMIT_WINDOW_MS || 600_000,

    ai: {
      requestTimeoutMs: rawEnv.AI_REQUEST_TIMEOUT_MS || 25_000,
      keyCooldownSeconds: rawEnv.AI_KEY_COOLDOWN_SECONDS || 60,
      maxOutputTokens: rawEnv.AI_MAX_OUTPUT_TOKENS || 1024,
      maxContextChars: rawEnv.AI_MAX_CONTEXT_CHARS || 12_000,
      geminiKeys: parseList(rawEnv.GEMINI_API_KEYS),
      geminiModel: rawEnv.GEMINI_MODEL || 'gemini-2.0-flash',
      groqKeys: parseList(rawEnv.GROQ_API_KEYS),
      groqModel: rawEnv.GROQ_MODEL || 'llama-3.3-70b-versatile',
      openrouterKeys: parseList(rawEnv.OPENROUTER_API_KEYS),
      openrouterModel: rawEnv.OPENROUTER_MODEL || 'meta-llama/llama-3.3-70b-instruct:free',
      mistralKeys: parseList(rawEnv.MISTRAL_API_KEYS),
      mistralModel: rawEnv.MISTRAL_MODEL || 'mistral-small-latest',
      ollamaEnabled: parseBool(rawEnv.OLLAMA_ENABLED, false),
      allowLocalOllama: parseBool(rawEnv.ALLOW_LOCAL_OLLAMA, true),
      ollamaBaseUrl: rawEnv.OLLAMA_BASE_URL || 'http://127.0.0.1:11434/v1',
      ollamaModel: rawEnv.OLLAMA_MODEL || 'llama3.2',
      customBaseUrl: (rawEnv.CUSTOM_AI_BASE_URL || '').trim(),
      customKeys: parseList(rawEnv.CUSTOM_AI_API_KEYS),
      customModel: (rawEnv.CUSTOM_AI_MODEL || '').trim(),
      customName: (rawEnv.CUSTOM_AI_NAME || 'custom').trim(),
    },
    ...overrides,
  };

  if (candidate.cookieSameSite === 'none' && !candidate.cookieSecure) {
    throw new Error('COOKIE_SECURE must be true when COOKIE_SAMESITE=none');
  }

  return envSchema.parse(candidate);
}

export const config = loadConfig();
