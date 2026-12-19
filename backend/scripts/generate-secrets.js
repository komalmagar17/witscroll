import crypto from 'node:crypto';

const secrets = {
  JWT_SECRET: crypto.randomBytes(48).toString('base64url'),
  COOKIE_SECRET: crypto.randomBytes(48).toString('base64url'),
  MASTER_ENCRYPTION_KEY: crypto.randomBytes(32).toString('hex'),
  IP_HASH_PEPPER: crypto.randomBytes(32).toString('base64url'),
};

console.log('# Copy these values into your production secret manager (Fly / Render / VPS .env).');
console.log('# NEVER commit these secrets to git!\n');
for (const [key, value] of Object.entries(secrets)) {
  console.log(`${key}=${value}`);
}
