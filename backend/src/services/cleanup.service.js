import { withTransaction } from '../config/database.js';
import { logger } from '../utils/logger.js';

export function runCleanup(db) {
  const nowIso = new Date().toISOString();
  const oldDayKey = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
  const oldAuditCutoff = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString();

  let expiredDocs = 0;
  let expiredSessions = 0;
  let expiredTokens = 0;
  let expiredGuests = 0;

  withTransaction(db, () => {
    const docs = db
      .prepare('SELECT id FROM documents WHERE expires_at IS NOT NULL AND expires_at < ?')
      .all(nowIso);
    for (const d of docs) {
      db.prepare('DELETE FROM document_chunks_fts WHERE document_id = ?').run(d.id);
      db.prepare('DELETE FROM documents WHERE id = ?').run(d.id);
    }
    expiredDocs = docs.length;

    expiredSessions = db
      .prepare('DELETE FROM sessions WHERE expires_at < ? OR (revoked_at IS NOT NULL AND revoked_at < ?)')
      .run(nowIso, oldAuditCutoff).changes;

    expiredTokens = db
      .prepare('DELETE FROM auth_tokens WHERE expires_at < ? OR used_at IS NOT NULL')
      .run(nowIso).changes;

    expiredGuests = db
      .prepare('DELETE FROM guest_usage WHERE expires_at < ?')
      .run(nowIso).changes;

    db.prepare('DELETE FROM guest_ip_daily WHERE day_key < ?').run(oldDayKey);
    db.prepare('DELETE FROM audit_logs WHERE created_at < ?').run(oldAuditCutoff);
  });

  if (expiredDocs || expiredSessions || expiredTokens || expiredGuests) {
    logger.info('Cleanup sweep finished', {
      expiredDocs,
      expiredSessions,
      expiredTokens,
      expiredGuests,
    });
  }
}

export function startCleanupScheduler(db, intervalMs = 15 * 60 * 1000) {
  const timer = setInterval(() => {
    try {
      runCleanup(db);
    } catch (err) {
      logger.error('Cleanup sweep failed', { error: err });
    }
  }, intervalMs);
  timer.unref?.();
  return timer;
}
