import crypto from 'node:crypto';
import argon2 from 'argon2';
import { SignJWT, jwtVerify } from 'jose';

let dummyHashPromise = null;

export function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function randomUuid() {
  return crypto.randomUUID();
}

export function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

export function hmacSha256Hex(value, secret) {
  return crypto.createHmac('sha256', secret).update(String(value)).digest('hex');
}

export function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Argon2id password hashing (OWASP recommended).
 */
export async function hashPassword(password, memoryCostKiB = 65536) {
  return argon2.hash(password, {
    type: argon2.argon2id,
    memoryCost: memoryCostKiB,
    timeCost: 3,
    parallelism: 1,
  });
}

export async function verifyPassword(hash, password) {
  if (!hash || typeof password !== 'string') return false;
  try {
    return await argon2.verify(hash, password);
  } catch {
    return false;
  }
}

/**
 * Constant-time mitigation: when login email does not exist, still run an
 * Argon2id verification against a dummy hash so attackers cannot enumerate
 * registered accounts via response timing.
 */
export async function runDummyPasswordCheck(password, memoryCostKiB = 65536) {
  if (!dummyHashPromise) {
    dummyHashPromise = hashPassword('WitScroll-Dummy-Constant-Time-Check-!9', memoryCostKiB);
  }
  const dummyHash = await dummyHashPromise;
  await verifyPassword(dummyHash, password || 'x');
}

/**
 * AES-256-GCM authenticated encryption for secrets stored at rest
 * (e.g., TOTP seeds, DB-stored AI API keys).
 */
function parseAesKey(keyHex) {
  const buf = Buffer.from(keyHex, 'hex');
  if (buf.length !== 32) {
    throw new Error('MASTER_ENCRYPTION_KEY must be a 64-character hex string (32 bytes)');
  }
  return buf;
}

export function encryptSecret(plaintext, keyHex) {
  const key = parseAesKey(keyHex);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `v1:${iv.toString('base64url')}:${authTag.toString('base64url')}:${ciphertext.toString('base64url')}`;
}

export function decryptSecret(encoded, keyHex) {
  const parts = String(encoded).split(':');
  if (parts.length !== 4 || parts[0] !== 'v1') {
    throw new Error('Invalid encrypted secret format');
  }
  const key = parseAesKey(keyHex);
  const iv = Buffer.from(parts[1], 'base64url');
  const authTag = Buffer.from(parts[2], 'base64url');
  const ciphertext = Buffer.from(parts[3], 'base64url');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
}

/**
 * Short-lived JWT access tokens signed with HS256 using jose.
 */
export async function signAccessToken(payload, { secret, issuer, audience, ttlSeconds }) {
  const key = new TextEncoder().encode(secret);
  return new SignJWT(payload)
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setIssuedAt()
    .setIssuer(issuer)
    .setAudience(audience)
    .setExpirationTime(`${ttlSeconds}s`)
    .setJti(randomUuid())
    .sign(key);
}

export async function verifyAccessToken(token, { secret, issuer, audience }) {
  const key = new TextEncoder().encode(secret);
  const { payload } = await jwtVerify(token, key, {
    algorithms: ['HS256'],
    issuer,
    audience,
  });
  return payload;
}

/**
 * Signed guest cookie helper (value = guestId.hmac).
 */
export function signGuestId(guestId, secret) {
  const sig = hmacSha256Hex(`guest:${guestId}`, secret);
  return `${guestId}.${sig}`;
}

export function verifySignedGuestId(cookieValue, secret) {
  if (typeof cookieValue !== 'string') return null;
  const dot = cookieValue.indexOf('.');
  if (dot <= 0) return null;
  const guestId = cookieValue.slice(0, dot);
  const sig = cookieValue.slice(dot + 1);
  if (!/^[0-9a-f-]{36}$/i.test(guestId)) return null;
  const expected = hmacSha256Hex(`guest:${guestId}`, secret);
  if (!timingSafeEqualStr(sig, expected)) return null;
  return guestId;
}

/**
 * Pure RFC 6238 TOTP (SHA-1, 6 digits, 30-second step) for 2FA.
 */
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function generateTotpSecret(bytes = 20) {
  const buf = crypto.randomBytes(bytes);
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function base32Decode(str) {
  const clean = str.toUpperCase().replace(/=+$/, '').replace(/\s+/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error('Invalid base32 character');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function generateTotpCode(secretBase32, counter) {
  const key = base32Decode(secretBase32);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter), 0);
  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binCode =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(binCode % 1_000_000).padStart(6, '0');
}

export function verifyTotpCode(secretBase32, code, window = 1, nowMs = Date.now()) {
  if (typeof code !== 'string' || !/^\d{6}$/.test(code)) return false;
  const step = Math.floor(nowMs / 30_000);
  for (let delta = -window; delta <= window; delta += 1) {
    const candidate = generateTotpCode(secretBase32, step + delta);
    if (timingSafeEqualStr(candidate, code)) {
      return true;
    }
  }
  return false;
}

export function buildTotpUri({ appName, email, secretBase32 }) {
  const issuer = encodeURIComponent(appName);
  const label = encodeURIComponent(`${appName}:${email}`);
  return `otpauth://totp/${label}?secret=${secretBase32}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`;
}

export function generateRecoveryCodes(count = 8) {
  return Array.from({ length: count }, () => {
    const raw = crypto.randomBytes(5).toString('hex').toUpperCase();
    return `${raw.slice(0, 5)}-${raw.slice(5, 10)}`;
  });
}

export function maskSecret(value) {
  if (!value || typeof value !== 'string') return '***';
  if (value.length <= 8) return '****';
  return `${value.slice(0, 4)}...${value.slice(-4)}`;
}
