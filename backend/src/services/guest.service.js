import { withTransaction, writeAuditLog } from '../config/database.js';
import { randomUuid, signGuestId } from '../utils/crypto.js';
import { UnauthorizedError } from '../utils/errors.js';
import { GUEST_COOKIE_NAME } from '../middlewares/csrf.js';

function todayKey() {
  return new Date().toISOString().slice(0, 10);
}

export function createGuestService(db, config) {
  function setGuestCookie(res, guestId) {
    const signed = signGuestId(guestId, config.cookieSecret);
    res.cookie(GUEST_COOKIE_NAME, signed, {
      httpOnly: true,
      secure: config.cookieSecure,
      sameSite: config.cookieSameSite,
      path: '/',
      maxAge: config.guestTtlMinutes * 60 * 1000,
    });
  }

  function ensureGuestRecord(guestId, ipHash) {
    const now = new Date();
    const nowIso = now.toISOString();
    const expiresIso = new Date(now.getTime() + config.guestTtlMinutes * 60 * 1000).toISOString();

    const existing = db
      .prepare('SELECT guest_id, ip_hash, chat_count, doc_count, expires_at FROM guest_usage WHERE guest_id = ?')
      .get(guestId);

    if (existing) {
      if (existing.expires_at < nowIso) {
        db.prepare(`
          UPDATE guest_usage
          SET ip_hash = ?, expires_at = ?, updated_at = ?
          WHERE guest_id = ?
        `).run(ipHash, expiresIso, nowIso, guestId);
      }
      return db
        .prepare('SELECT guest_id, ip_hash, chat_count, doc_count, expires_at FROM guest_usage WHERE guest_id = ?')
        .get(guestId);
    }

    db.prepare(`
      INSERT INTO guest_usage (guest_id, ip_hash, chat_count, doc_count, expires_at, created_at, updated_at)
      VALUES (?, ?, 0, 0, ?, ?, ?)
    `).run(guestId, ipHash, expiresIso, nowIso, nowIso);

    return { guest_id: guestId, ip_hash: ipHash, chat_count: 0, doc_count: 0, expires_at: expiresIso };
  }

  function getOrCreateGuest(req, res) {
    let guestId = req.auth?.guestId || null;
    if (!guestId) {
      guestId = randomUuid();
    }
    const record = ensureGuestRecord(guestId, req.ipHash);
    if (!req.auth?.guestId) {
      setGuestCookie(res, guestId);
      req.auth = { type: 'guest', id: guestId, guestId, needsNewCookie: false };
    }
    return record;
  }

  function checkGuestStatus(guestId, ipHash) {
    const dayKey = todayKey();
    const guestRow = guestId
      ? db.prepare('SELECT chat_count, doc_count, expires_at FROM guest_usage WHERE guest_id = ?').get(guestId)
      : null;
    const ipRow = db
      .prepare('SELECT chat_count FROM guest_ip_daily WHERE ip_hash = ? AND day_key = ?')
      .get(ipHash, dayKey);

    const guestUsed = guestRow?.chat_count || 0;
    const ipUsed = ipRow?.chat_count || 0;
    const freeByGuest = Math.max(0, config.guestFreeChats - guestUsed);
    const freeByIp = Math.max(0, config.guestChatsPerIpPerDay - ipUsed);

    return {
      isGuest: true,
      freeChatsLimit: config.guestFreeChats,
      freeChatsUsed: guestUsed,
      freeChatsRemaining: Math.min(freeByGuest, freeByIp),
      ipDailyLimit: config.guestChatsPerIpPerDay,
      ipDailyUsed: ipUsed,
      loginRequired: Math.min(freeByGuest, freeByIp) <= 0,
    };
  }

  /**
   * Atomically reserve 1 free guest chat turn inside a BEGIN IMMEDIATE transaction.
   * Prevents race-condition bypass where a visitor fires multiple concurrent chat
   * requests to get more than 1 free chat without logging in.
   */
  function reserveGuestChat(guestId, ipHash, requestId = null) {
    const dayKey = todayKey();
    const nowIso = new Date().toISOString();

    return withTransaction(db, () => {
      ensureGuestRecord(guestId, ipHash);

      const guestUpdate = db
        .prepare(`
          UPDATE guest_usage
          SET chat_count = chat_count + 1, updated_at = ?
          WHERE guest_id = ? AND chat_count < ?
        `)
        .run(nowIso, guestId, config.guestFreeChats);

      if (guestUpdate.changes === 0) {
        writeAuditLog(db, {
          event: 'guest.chat_limit_hit',
          ipHash,
          requestId,
          outcome: 'denied',
          meta: { reason: 'guest_limit' },
        });
        throw new UnauthorizedError(
          'You have used your 1 free guest chat! Please create an account or log in to keep chatting with WitScroll.',
          'LOGIN_REQUIRED',
          { freeChatsLimit: config.guestFreeChats, freeChatsRemaining: 0 },
        );
      }

      db.prepare(`
        INSERT INTO guest_ip_daily (ip_hash, day_key, chat_count)
        VALUES (?, ?, 0)
        ON CONFLICT(ip_hash, day_key) DO NOTHING
      `).run(ipHash, dayKey);

      const ipUpdate = db
        .prepare(`
          UPDATE guest_ip_daily
          SET chat_count = chat_count + 1
          WHERE ip_hash = ? AND day_key = ? AND chat_count < ?
        `)
        .run(ipHash, dayKey, config.guestChatsPerIpPerDay);

      if (ipUpdate.changes === 0) {
        // Roll back guest increment via throwing inside transaction
        writeAuditLog(db, {
          event: 'guest.chat_limit_hit',
          ipHash,
          requestId,
          outcome: 'denied',
          meta: { reason: 'ip_daily_limit' },
        });
        throw new UnauthorizedError(
          'Free guest trial limit reached for this network today. Please log in to continue chatting!',
          'LOGIN_REQUIRED',
          { freeChatsLimit: config.guestFreeChats, freeChatsRemaining: 0 },
        );
      }

      return { reserved: true, dayKey };
    });
  }

  /**
   * Refund a reserved guest chat if the upstream AI call failed before delivering
   * a response, so the visitor doesn't lose their 1 free chat due to a transient error.
   */
  function refundGuestChat(guestId, ipHash, dayKey) {
    withTransaction(db, () => {
      db.prepare(`
        UPDATE guest_usage
        SET chat_count = CASE WHEN chat_count > 0 THEN chat_count - 1 ELSE 0 END,
            updated_at = ?
        WHERE guest_id = ?
      `).run(new Date().toISOString(), guestId);

      db.prepare(`
        UPDATE guest_ip_daily
        SET chat_count = CASE WHEN chat_count > 0 THEN chat_count - 1 ELSE 0 END
        WHERE ip_hash = ? AND day_key = ?
      `).run(ipHash, dayKey);
    });
  }

  function clearGuestCookie(res) {
    res.clearCookie(GUEST_COOKIE_NAME, {
      httpOnly: true,
      secure: config.cookieSecure,
      sameSite: config.cookieSameSite,
      path: '/',
    });
  }

  return {
    getOrCreateGuest,
    checkGuestStatus,
    reserveGuestChat,
    refundGuestChat,
    clearGuestCookie,
  };
}
