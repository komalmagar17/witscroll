/**
 * Safe online SQLite backup using VACUUM INTO (works while WAL mode is active).
 *
 * Usage:
 *   npm run db:backup
 *   BACKUP_DIR=/secure/backups npm run db:backup
 */
import fs from 'node:fs';
import path from 'node:path';
import { config } from '../src/config/env.js';
import { initDatabase, closeDatabase } from '../src/config/database.js';

if (config.dbPath === ':memory:') {
  console.error('Cannot back up an in-memory database.');
  process.exit(1);
}

const backupDir = path.resolve(process.env.BACKUP_DIR || path.join(path.dirname(config.dbPath), 'backups'));
fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 });

const stamp = new Date().toISOString().replace(/[:.]/g, '-');
const destPath = path.join(backupDir, `witscroll-${stamp}.db`);

const db = initDatabase(config.dbPath);
try {
  // Single quotes escaped safely for VACUUM INTO literal path
  const safeDest = destPath.replace(/'/g, "''");
  db.exec(`VACUUM INTO '${safeDest}';`);
  fs.chmodSync(destPath, 0o600);
  console.log(`Backup written safely to: ${destPath}`);
} finally {
  closeDatabase();
}
