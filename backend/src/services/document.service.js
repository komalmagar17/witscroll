import { withTransaction, writeAuditLog } from '../config/database.js';
import { randomUuid, sha256Hex } from '../utils/crypto.js';
import { ForbiddenError, NotFoundError } from '../utils/errors.js';
import { buildSafeFtsQuery } from '../utils/sanitize.js';
import { parseUploadedDocument } from './documentParser.service.js';

const CHUNK_SIZE = 1200;
const CHUNK_OVERLAP = 180;

function chunkPages(pages) {
  const chunks = [];
  let chunkIndex = 0;

  for (const page of pages) {
    const text = page.text || '';
    if (text.length <= CHUNK_SIZE) {
      chunks.push({
        chunkIndex: chunkIndex++,
        pageOrSlide: page.pageOrSlide,
        label: page.label,
        content: text,
      });
      continue;
    }

    let start = 0;
    while (start < text.length) {
      let end = Math.min(text.length, start + CHUNK_SIZE);
      // Prefer breaking cleanly at a newline or sentence boundary
      if (end < text.length) {
        const newlineIdx = text.lastIndexOf('\n', end);
        const spaceIdx = text.lastIndexOf(' ', end);
        if (newlineIdx > start + CHUNK_SIZE * 0.6) {
          end = newlineIdx;
        } else if (spaceIdx > start + CHUNK_SIZE * 0.6) {
          end = spaceIdx;
        }
      }

      const slice = text.slice(start, end).trim();
      if (slice.length > 0) {
        chunks.push({
          chunkIndex: chunkIndex++,
          pageOrSlide: page.pageOrSlide,
          label: page.label,
          content: slice,
        });
      }

      if (end >= text.length) break;
      start = Math.max(start + 1, end - CHUNK_OVERLAP);
    }
  }

  return chunks;
}

function serializeDocument(row) {
  return {
    id: row.id,
    name: row.original_name,
    fileType: row.file_type,
    fileSizeBytes: row.file_size_bytes,
    pageCount: row.page_count,
    chunkCount: row.chunk_count,
    charCount: row.char_count,
    summaryPreview: row.summary_preview,
    expiresAt: row.expires_at,
    createdAt: row.created_at,
  };
}

export function createDocumentService(db, config) {
  async function uploadDocument({ file, ownerType, ownerId, ipHash = null, requestId = null }) {
    if (ownerType === 'user') {
      const countRow = db
        .prepare("SELECT COUNT(*) AS cnt FROM documents WHERE owner_type = 'user' AND owner_id = ?")
        .get(ownerId);
      if ((countRow?.cnt || 0) >= config.maxDocsPerUser) {
        throw new ForbiddenError(
          `Document limit reached (${config.maxDocsPerUser} documents). Please delete an old document first.`,
          'DOC_QUOTA_EXCEEDED',
        );
      }
    } else if (ownerType === 'guest') {
      const countRow = db
        .prepare("SELECT COUNT(*) AS cnt FROM documents WHERE owner_type = 'guest' AND owner_id = ?")
        .get(ownerId);
      if ((countRow?.cnt || 0) >= 1) {
        // Replace guest's previous doc cleanly so they can swap before their 1 free chat
        const oldDocs = db
          .prepare("SELECT id FROM documents WHERE owner_type = 'guest' AND owner_id = ?")
          .all(ownerId);
        for (const old of oldDocs) {
          deleteDocumentByIdUnchecked(old.id);
        }
      }
    }

    const parsed = await parseUploadedDocument({
      buffer: file.buffer,
      originalname: file.originalname,
    });

    const chunks = chunkPages(parsed.pages);
    const charCount = parsed.pages.reduce((sum, p) => sum + p.text.length, 0);
    const summaryPreview = parsed.pages
      .map((p) => p.text)
      .join('\n')
      .slice(0, 600);

    const docId = randomUuid();
    const digest = sha256Hex(file.buffer);
    const now = new Date();
    const nowIso = now.toISOString();
    const expiresAt =
      ownerType === 'guest'
        ? new Date(now.getTime() + config.guestTtlMinutes * 60 * 1000).toISOString()
        : null;

    withTransaction(db, () => {
      db.prepare(`
        INSERT INTO documents (
          id, owner_type, owner_id, original_name, file_type, file_size_bytes,
          page_count, chunk_count, char_count, sha256, summary_preview, expires_at, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        docId,
        ownerType,
        ownerId,
        parsed.safeName,
        parsed.fileType,
        file.size,
        parsed.pageCount,
        chunks.length,
        charCount,
        digest,
        summaryPreview,
        expiresAt,
        nowIso,
      );

      const insertChunk = db.prepare(`
        INSERT INTO document_chunks (document_id, chunk_index, page_or_slide, label, content)
        VALUES (?, ?, ?, ?, ?)
      `);
      const insertFts = db.prepare(`
        INSERT INTO document_chunks_fts (rowid, document_id, content)
        VALUES (?, ?, ?)
      `);

      for (const chunk of chunks) {
        const res = insertChunk.run(docId, chunk.chunkIndex, chunk.pageOrSlide, chunk.label, chunk.content);
        insertFts.run(res.lastInsertRowid, docId, chunk.content);
      }

      if (ownerType === 'guest') {
        db.prepare(`
          UPDATE guest_usage SET doc_count = doc_count + 1, updated_at = ? WHERE guest_id = ?
        `).run(nowIso, ownerId);
      }
    });

    writeAuditLog(db, {
      event: 'document.upload',
      userId: ownerType === 'user' ? ownerId : null,
      ipHash,
      requestId,
      outcome: 'ok',
      meta: { fileType: parsed.fileType, size: file.size, pages: parsed.pageCount, chunks: chunks.length, ownerType },
    });

    const row = db.prepare('SELECT * FROM documents WHERE id = ?').get(docId);
    return serializeDocument(row);
  }

  function getOwnedDocument(documentId, ownerType, ownerId) {
    const row = db
      .prepare('SELECT * FROM documents WHERE id = ? AND owner_type = ? AND owner_id = ?')
      .get(documentId, ownerType, ownerId);

    if (!row) {
      throw new NotFoundError('Document not found.', 'DOCUMENT_NOT_FOUND');
    }

    if (row.expires_at && row.expires_at < new Date().toISOString()) {
      deleteDocumentByIdUnchecked(row.id);
      throw new NotFoundError('This guest document has expired. Please upload again or log in.', 'DOCUMENT_EXPIRED');
    }

    return row;
  }

  function listDocuments(ownerType, ownerId, { limit = 20, offset = 0 } = {}) {
    const nowIso = new Date().toISOString();
    const rows = db
      .prepare(`
        SELECT * FROM documents
        WHERE owner_type = ? AND owner_id = ? AND (expires_at IS NULL OR expires_at > ?)
        ORDER BY created_at DESC
        LIMIT ? OFFSET ?
      `)
      .all(ownerType, ownerId, nowIso, limit, offset);
    return rows.map(serializeDocument);
  }

  function deleteDocumentByIdUnchecked(documentId) {
    withTransaction(db, () => {
      db.prepare('DELETE FROM document_chunks_fts WHERE document_id = ?').run(documentId);
      db.prepare('DELETE FROM documents WHERE id = ?').run(documentId);
    });
  }

  function deleteDocument({ documentId, ownerType, ownerId, ipHash = null, requestId = null }) {
    const doc = getOwnedDocument(documentId, ownerType, ownerId);
    deleteDocumentByIdUnchecked(doc.id);
    writeAuditLog(db, {
      event: 'document.delete',
      userId: ownerType === 'user' ? ownerId : null,
      ipHash,
      requestId,
      outcome: 'ok',
      meta: { docId: doc.id, ownerType },
    });
    return { deleted: true, id: doc.id };
  }

  /**
   * Retrieve the most relevant chunks using SQLite FTS5 BM25 ranking.
   * Falls back to opening/representative chunks for broad questions like
   * "summarize this" or "tell me a funny story about the whole deck".
   */
  function retrieveRelevantChunks(documentId, query, { maxChunks = 6, maxChars = 12_000 } = {}) {
    const ftsQuery = buildSafeFtsQuery(query);
    let rows = [];

    if (ftsQuery) {
      try {
        rows = db
          .prepare(`
            SELECT c.id, c.chunk_index, c.page_or_slide, c.label, c.content,
                   bm25(document_chunks_fts) AS score
            FROM document_chunks_fts
            JOIN document_chunks c ON c.id = document_chunks_fts.rowid
            WHERE document_chunks_fts.document_id = ? AND document_chunks_fts MATCH ?
            ORDER BY score ASC
            LIMIT ?
          `)
          .all(documentId, ftsQuery, maxChunks);
      } catch {
        rows = [];
      }
    }

    // Fallback or supplement for general prompts ("summarize", "quiz me", etc.)
    const isBroadQuery = /\b(summar|overview|whole|entire|all|everything|quiz|story|explain this|what is this)\b/i.test(query);
    if (rows.length < 2 || isBroadQuery) {
      const openingRows = db
        .prepare(`
          SELECT id, chunk_index, page_or_slide, label, content
          FROM document_chunks
          WHERE document_id = ?
          ORDER BY chunk_index ASC
          LIMIT ?
        `)
        .all(documentId, maxChunks);

      const seen = new Set(rows.map((r) => r.id));
      for (const r of openingRows) {
        if (!seen.has(r.id) && rows.length < maxChunks) {
          rows.push(r);
          seen.add(r.id);
        }
      }
    }

    // Respect character budget & sort back into natural reading order
    const selected = [];
    let usedChars = 0;
    for (const row of rows) {
      if (usedChars + row.content.length > maxChars && selected.length > 0) break;
      selected.push({
        chunkIndex: row.chunk_index,
        pageOrSlide: row.page_or_slide,
        label: row.label,
        content: row.content.slice(0, Math.max(200, maxChars - usedChars)),
      });
      usedChars += row.content.length;
    }

    selected.sort((a, b) => a.chunkIndex - b.chunkIndex);
    return selected;
  }

  /**
   * Claim a guest's uploaded document and first chat when they register or log in.
   */
  function claimGuestDocuments(guestId, userId) {
    if (!guestId || !userId) return 0;
    return withTransaction(db, () => {
      const docsRes = db
        .prepare(`
          UPDATE documents
          SET owner_type = 'user', owner_id = ?, expires_at = NULL
          WHERE owner_type = 'guest' AND owner_id = ?
        `)
        .run(userId, guestId);

      db.prepare(`
        UPDATE chat_messages
        SET owner_type = 'user', owner_id = ?
        WHERE owner_type = 'guest' AND owner_id = ?
      `).run(userId, guestId);

      return docsRes.changes || 0;
    });
  }

  return {
    uploadDocument,
    getOwnedDocument,
    listDocuments,
    deleteDocument,
    retrieveRelevantChunks,
    claimGuestDocuments,
    serializeDocument,
  };
}
