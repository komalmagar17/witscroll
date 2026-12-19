import { randomUuid } from '../utils/crypto.js';
import { writeAuditLog } from '../config/database.js';
import { buildConversationMessages } from './prompt.service.js';

export function createChatService(db, config, { documentService, guestService, aiRouter }) {
  function getHistory({ documentId, ownerType, ownerId, limit = 50 }) {
    // Enforce ownership before returning history
    documentService.getOwnedDocument(documentId, ownerType, ownerId);

    const rows = db
      .prepare(`
        SELECT id, role, content, mode, language, provider, model, citations_json, created_at
        FROM chat_messages
        WHERE document_id = ? AND owner_type = ? AND owner_id = ?
        ORDER BY created_at ASC
        LIMIT ?
      `)
      .all(documentId, ownerType, ownerId, limit);

    return rows.map((row) => ({
      id: row.id,
      role: row.role,
      content: row.content,
      mode: row.mode,
      language: row.language,
      provider: row.provider,
      model: row.model,
      citations: row.citations_json ? JSON.parse(row.citations_json) : [],
      createdAt: row.created_at,
    }));
  }

  async function sendMessage({
    req,
    res,
    documentId,
    message,
    mode,
    language,
    provider = 'auto',
  }) {
    const isGuest = req.auth.type === 'guest';
    let ownerType;
    let ownerId;
    let effectiveMode = mode || 'funny';
    let effectiveLanguage = language || 'auto';
    let reservedDayKey = null;

    if (isGuest) {
      const guestRecord = guestService.getOrCreateGuest(req, res);
      ownerType = 'guest';
      ownerId = guestRecord.guest_id;
    } else {
      ownerType = 'user';
      ownerId = req.auth.user.id;
      effectiveMode = mode || req.auth.user.preferred_mode || 'funny';
      effectiveLanguage = language || req.auth.user.preferred_language || 'auto';
    }

    // 1. Strictly verify ownership (IDOR protection) BEFORE consuming guest credit
    const doc = documentService.getOwnedDocument(documentId, ownerType, ownerId);

    // 2. If guest, atomically reserve the 1 free chat turn BEFORE calling the AI
    if (isGuest) {
      const reservation = guestService.reserveGuestChat(ownerId, req.ipHash, req.requestId);
      reservedDayKey = reservation.dayKey;
    }

    try {
      // 3. Retrieve relevant document chunks via SQLite FTS5 BM25
      const chunks = documentService.retrieveRelevantChunks(doc.id, message, {
        maxChunks: 6,
        maxChars: config.ai.maxContextChars,
      });

      const history = db
        .prepare(`
          SELECT role, content
          FROM chat_messages
          WHERE document_id = ? AND owner_type = ? AND owner_id = ?
          ORDER BY created_at DESC
          LIMIT 8
        `)
        .all(doc.id, ownerType, ownerId)
        .reverse();

      const promptMessages = buildConversationMessages({
        documentName: doc.original_name,
        fileType: doc.file_type,
        mode: effectiveMode,
        language: effectiveLanguage,
        chunks,
        history,
        userMessage: message,
      });

      // 4. Route through multi-provider AI router with smart failover
      const aiResult = await aiRouter.generate({
        messages: promptMessages,
        userMessage: message,
        language: effectiveLanguage,
        preferredProvider: provider,
      });

      const citations = [...new Set(chunks.map((c) => ({
        label: c.label,
        number: c.pageOrSlide,
      })).map((c) => `${c.label}:${c.number}`))].map((key) => {
        const [label, num] = key.split(':');
        return { label, number: Number(num) };
      });

      // 5. Persist user & assistant messages
      const userMsgId = randomUuid();
      const assistantMsgId = randomUuid();
      const nowUser = new Date();
      const nowAssistant = new Date(nowUser.getTime() + 1);

      const insertMsg = db.prepare(`
        INSERT INTO chat_messages (
          id, document_id, owner_type, owner_id, role, content, mode, language,
          provider, model, citations_json, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);

      insertMsg.run(
        userMsgId,
        doc.id,
        ownerType,
        ownerId,
        'user',
        message,
        effectiveMode,
        effectiveLanguage,
        null,
        null,
        null,
        nowUser.toISOString(),
      );

      insertMsg.run(
        assistantMsgId,
        doc.id,
        ownerType,
        ownerId,
        'assistant',
        aiResult.text,
        effectiveMode,
        effectiveLanguage,
        aiResult.provider,
        aiResult.model,
        JSON.stringify(citations),
        nowAssistant.toISOString(),
      );

      writeAuditLog(db, {
        event: 'chat.message',
        userId: ownerType === 'user' ? ownerId : null,
        ipHash: req.ipHash,
        requestId: req.requestId,
        outcome: 'ok',
        meta: {
          ownerType,
          provider: aiResult.provider,
          intent: aiResult.intent,
          mode: effectiveMode,
          language: effectiveLanguage,
        },
      });

      const guestStatus = isGuest ? guestService.checkGuestStatus(ownerId, req.ipHash) : null;

      return {
        message: {
          id: assistantMsgId,
          role: 'assistant',
          content: aiResult.text,
          mode: effectiveMode,
          language: effectiveLanguage,
          citations,
          createdAt: nowAssistant.toISOString(),
        },
        routing: {
          provider: aiResult.provider,
          model: aiResult.model,
          intent: aiResult.intent,
        },
        guestStatus,
      };
    } catch (err) {
      // Refund the reserved guest chat credit if AI generation failed
      if (isGuest && reservedDayKey) {
        guestService.refundGuestChat(ownerId, req.ipHash, reservedDayKey);
      }
      throw err;
    }
  }

  return {
    getHistory,
    sendMessage,
  };
}
