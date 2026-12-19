const REDACT_KEYS = new Set([
  'password',
  'currentPassword',
  'newPassword',
  'password_hash',
  'passwordHash',
  'token',
  'accessToken',
  'refreshToken',
  'token_hash',
  'tokenHash',
  'secret',
  'apiKey',
  'api_key',
  'apiKeys',
  'api_keys',
  'encrypted_key',
  'encryptedKey',
  'authorization',
  'cookie',
  'set-cookie',
  'x-csrf-token',
  'totpCode',
  'totpSecret',
  'totp_secret_enc',
  'recoveryCode',
  'recoveryCodes',
  'jwtSecret',
  'cookieSecret',
  'masterEncryptionKey',
]);

const SECRET_PATTERNS = [
  /AIza[0-9A-Za-z\-_]{25,}/g,
  /gsk_[0-9A-Za-z]{20,}/g,
  /sk-[0-9A-Za-z\-_]{20,}/g,
  /Bearer\s+[A-Za-z0-9\-_.~+/]+=*/gi,
];

function redactString(str) {
  let out = str;
  for (const pattern of SECRET_PATTERNS) {
    out = out.replace(pattern, '[REDACTED]');
  }
  return out;
}

function redactValue(value, seen = new WeakSet()) {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return redactString(value);
  if (typeof value !== 'object') return value;
  if (value instanceof Error) {
    return {
      name: value.name,
      message: redactString(value.message || ''),
      code: value.code,
    };
  }
  if (seen.has(value)) return '[CIRCULAR]';
  seen.add(value);
  if (Array.isArray(value)) return value.map((item) => redactValue(item, seen));

  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (REDACT_KEYS.has(k) || REDACT_KEYS.has(k.toLowerCase())) {
      out[k] = '[REDACTED]';
    } else {
      out[k] = redactValue(v, seen);
    }
  }
  return out;
}

function emit(level, message, meta = {}) {
  const entry = {
    ts: new Date().toISOString(),
    level,
    msg: redactString(String(message)),
    ...(meta && Object.keys(meta).length > 0 ? { meta: redactValue(meta) } : {}),
  };
  const line = JSON.stringify(entry);
  if (level === 'error') {
    console.error(line);
  } else if (level === 'warn') {
    console.warn(line);
  } else {
    console.log(line);
  }
}

export const logger = {
  info: (msg, meta) => emit('info', msg, meta),
  warn: (msg, meta) => emit('warn', msg, meta),
  error: (msg, meta) => emit('error', msg, meta),
  debug: (msg, meta) => {
    if (process.env.NODE_ENV !== 'production' && process.env.LOG_LEVEL === 'debug') {
      emit('debug', msg, meta);
    }
  },
};
