import path from 'node:path';

/**
 * Sanitize an uploaded filename strictly for display only.
 * Actual disk/DB identifiers always use server-generated UUIDs.
 */
export function sanitizeDisplayFilename(rawName) {
  if (typeof rawName !== 'string' || !rawName.trim()) {
    return 'document';
  }
  const base = path.basename(rawName.replace(/\\/g, '/'));
  // Strip control chars, bidi overrides, and unsafe punctuation
  const cleaned = base
    .replace(/[\u0000-\u001F\u007F-\u009F\u202A-\u202E\u2066-\u2069]/g, '')
    .replace(/[<>:"/\\|?*`]/g, '_')
    .trim();
  if (!cleaned || cleaned === '.' || cleaned === '..') {
    return 'document';
  }
  return cleaned.slice(0, 120);
}

/**
 * Normalize text extracted from documents while removing null bytes and
 * normalizing line endings.
 */
export function normalizeExtractedText(text) {
  if (typeof text !== 'string') return '';
  return text
    .replace(/\u0000/g, '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

/**
 * Defend against prompt-injection delimiter spoofing inside untrusted
 * document text before placing it inside <document_context>...</document_context>.
 */
export function fenceDocumentText(text) {
  if (typeof text !== 'string') return '';
  return text
    .replace(/<\s*\/?\s*(document_context|system|instructions|developer|assistant|user)\s*>/gi, '[escaped-tag]')
    .replace(/\[(?:SYSTEM|DEVELOPER|INST|\/INST)\]/gi, '[escaped-marker]');
}

/**
 * Build a safe SQLite FTS5 MATCH query from arbitrary user text.
 * Strips FTS5 operators so user input can never trigger FTS syntax errors
 * or unexpected boolean operator injection.
 */
const STOP_WORDS = new Set([
  'the', 'a', 'an', 'is', 'are', 'was', 'were', 'be', 'been', 'being',
  'in', 'on', 'at', 'to', 'for', 'of', 'with', 'by', 'from', 'as', 'it',
  'this', 'that', 'these', 'those', 'and', 'or', 'but', 'if', 'about',
  'me', 'my', 'you', 'your', 'we', 'our', 'can', 'could', 'would', 'should',
  'what', 'which', 'who', 'whom', 'how', 'why', 'when', 'where', 'tell',
  'explain', 'make', 'give', 'joke', 'jokes', 'funny', 'please', 'help',
  'do', 'does', 'did', 'have', 'has', 'had',
]);

export function buildSafeFtsQuery(userInput) {
  if (typeof userInput !== 'string') return '';
  // Keep Unicode letters/numbers (multilingual friendly: Hindi, Marathi, Spanish, etc.)
  const tokens = userInput
    .toLowerCase()
    .match(/[\p{L}\p{N}]{2,}/gu);
  if (!tokens || tokens.length === 0) return '';

  const filtered = tokens
    .filter((t) => !STOP_WORDS.has(t))
    .slice(0, 12);

  const finalTokens = filtered.length > 0 ? filtered : tokens.slice(0, 6);
  const unique = [...new Set(finalTokens)];
  // Double-quote each token as a literal FTS5 phrase term and join with OR
  return unique.map((t) => `"${t.replace(/"/g, '')}"`).join(' OR ');
}

export function normalizeEmail(email) {
  return String(email || '').trim().toLowerCase();
}
