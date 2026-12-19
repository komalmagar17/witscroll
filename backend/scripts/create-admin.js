/**
 * Securely promote an existing registered user to admin, OR create a new admin user
 * using environment variables (ADMIN_EMAIL, ADMIN_PASSWORD, ADMIN_NAME).
 * Never hardcode admin credentials in source code!
 *
 * Usage:
 *   ADMIN_EMAIL=you@example.com ADMIN_PASSWORD='Your#StrongPassword2026!' node scripts/create-admin.js
 *   (Or omit ADMIN_PASSWORD to promote an already-registered user.)
 */
import { config } from '../src/config/env.js';
import { initDatabase, closeDatabase } from '../src/config/database.js';
import { hashPassword, randomUuid } from '../src/utils/crypto.js';
import { normalizeEmail } from '../src/utils/sanitize.js';
import { passwordSchema, emailSchema } from '../src/validators/auth.validators.js';

const rawEmail = process.env.ADMIN_EMAIL;
const rawPassword = process.env.ADMIN_PASSWORD;
const displayName = (process.env.ADMIN_NAME || 'WitScroll Admin').trim().slice(0, 60);

const parsedEmail = emailSchema.safeParse(rawEmail);
if (!parsedEmail.success) {
  console.error('Error: Set a valid ADMIN_EMAIL environment variable.');
  process.exit(1);
}
const email = normalizeEmail(parsedEmail.data);

const db = initDatabase(config.dbPath);

try {
  const existing = db.prepare('SELECT id, role FROM users WHERE email = ?').get(email);
  const nowIso = new Date().toISOString();

  if (existing) {
    db.prepare("UPDATE users SET role = 'admin', updated_at = ? WHERE id = ?").run(nowIso, existing.id);
    console.log(`Promoted existing user ${email} to role=admin.`);
  } else {
    const parsedPw = passwordSchema.safeParse(rawPassword);
    if (!parsedPw.success) {
      console.error('Error: User does not exist yet. Provide a strong ADMIN_PASSWORD:');
      for (const issue of parsedPw.error.issues) {
        console.error(` - ${issue.message}`);
      }
      process.exit(1);
    }

    const passwordHash = await hashPassword(parsedPw.data, config.argonMemoryKiB);
    db.prepare(`
      INSERT INTO users (
        id, email, display_name, password_hash, role, email_verified,
        preferred_language, preferred_mode, created_at, updated_at
      )
      VALUES (?, ?, ?, ?, 'admin', 1, 'en', 'funny', ?, ?)
    `).run(randomUuid(), email, displayName, passwordHash, nowIso, nowIso);
    console.log(`Created admin user ${email}. Remember to enable TOTP 2FA after logging in!`);
  }
} finally {
  closeDatabase();
}
