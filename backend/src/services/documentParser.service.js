import path from 'node:path';
import JSZip from 'jszip';
import { extractText as extractPdfText } from 'unpdf';
import { BadRequestError, UnsupportedMediaError } from '../utils/errors.js';
import { normalizeExtractedText, sanitizeDisplayFilename } from '../utils/sanitize.js';

const MAX_ZIP_ENTRIES = 1000;
const MAX_ZIP_UNCOMPRESSED_BYTES = 50 * 1024 * 1024; // 50 MB
const MAX_SINGLE_ENTRY_BYTES = 10 * 1024 * 1024; // 10 MB
const MAX_COMPRESSION_RATIO = 100;
const MAX_PAGES_OR_SLIDES = 500;
const MAX_EXTRACTED_CHARS = 500_000;

const ALLOWED_TEXT_EXTS = new Set(['.txt', '.md', '.markdown', '.csv']);
const PDF_MAGIC = Buffer.from([0x25, 0x50, 0x44, 0x46, 0x2d]); // %PDF-
const ZIP_MAGIC = Buffer.from([0x50, 0x4b, 0x03, 0x04]); // PK\x03\x04
const OLE_MAGIC = Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]); // Legacy .ppt/.doc

function startsWithBytes(buffer, sig) {
  return buffer.length >= sig.length && buffer.subarray(0, sig.length).equals(sig);
}

function decodeXmlEntities(str) {
  return str
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_m, dec) => {
      const code = Number(dec);
      return Number.isFinite(code) && code > 0 && code < 0x110000 ? String.fromCodePoint(code) : '';
    })
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, hex) => {
      const code = parseInt(hex, 16);
      return Number.isFinite(code) && code > 0 && code < 0x110000 ? String.fromCodePoint(code) : '';
    });
}

function rejectDangerousXml(xml) {
  if (/<!\s*(DOCTYPE|ENTITY)\b/i.test(xml)) {
    throw new BadRequestError('Uploaded document contains disallowed XML declarations.', 'MALICIOUS_XML');
  }
}

function extractXmlTagText(xml, tagPattern, joinWith = ' ') {
  rejectDangerousXml(xml);
  const parts = [];
  let match;
  while ((match = tagPattern.exec(xml)) !== null) {
    const decoded = decodeXmlEntities(match[1]).trim();
    if (decoded) parts.push(decoded);
  }
  return parts.join(joinWith);
}

function isProbablyUtf8Text(buffer) {
  // Reject binary files containing null bytes
  const sampleLen = Math.min(buffer.length, 65_536);
  for (let i = 0; i < sampleLen; i += 1) {
    if (buffer[i] === 0x00) return false;
  }
  try {
    const decoder = new TextDecoder('utf-8', { fatal: true });
    decoder.decode(buffer);
    return true;
  } catch {
    return false;
  }
}

async function safeLoadZip(buffer) {
  let zip;
  try {
    zip = await JSZip.loadAsync(buffer, { checkCRC32: true });
  } catch {
    throw new BadRequestError('Uploaded archive file is corrupted or unreadable.', 'CORRUPT_ARCHIVE');
  }

  const names = Object.keys(zip.files);
  if (names.length > MAX_ZIP_ENTRIES) {
    throw new BadRequestError('Archive has too many internal files.', 'ZIP_BOMB_DETECTED');
  }

  let totalClaimedUncompressed = 0;
  for (const name of names) {
    // Reject zip-slip traversal paths inside Office archives
    if (name.includes('..') || path.isAbsolute(name)) {
      throw new BadRequestError('Archive contains unsafe internal paths.', 'UNSAFE_ARCHIVE');
    }
    const entry = zip.files[name];
    const size = entry?._data?.uncompressedSize;
    if (typeof size === 'number' && size > 0) {
      totalClaimedUncompressed += size;
    }
  }

  if (totalClaimedUncompressed > MAX_ZIP_UNCOMPRESSED_BYTES) {
    throw new BadRequestError('Expanded document size exceeds safety limit.', 'ZIP_BOMB_DETECTED');
  }
  if (buffer.length > 0 && totalClaimedUncompressed / buffer.length > MAX_COMPRESSION_RATIO) {
    throw new BadRequestError('Document compression ratio exceeds safety limit.', 'ZIP_BOMB_DETECTED');
  }

  return zip;
}

async function readZipEntrySafe(zip, entryName, tracker) {
  const entry = zip.file(entryName);
  if (!entry) return '';
  const bytes = await entry.async('uint8array');
  if (bytes.byteLength > MAX_SINGLE_ENTRY_BYTES) {
    throw new BadRequestError('An internal document component exceeds safety size limits.', 'ZIP_BOMB_DETECTED');
  }
  tracker.total += bytes.byteLength;
  if (tracker.total > MAX_ZIP_UNCOMPRESSED_BYTES) {
    throw new BadRequestError('Expanded document content exceeds safety size limits.', 'ZIP_BOMB_DETECTED');
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
}

async function parsePdf(buffer) {
  let result;
  try {
    result = await extractPdfText(new Uint8Array(buffer), { mergePages: false });
  } catch {
    throw new BadRequestError('Could not extract text from this PDF. It may be encrypted or corrupted.', 'PDF_PARSE_ERROR');
  }

  const rawPages = Array.isArray(result.text) ? result.text : [String(result.text || '')];
  const pages = [];
  let totalChars = 0;

  for (let i = 0; i < Math.min(rawPages.length, MAX_PAGES_OR_SLIDES); i += 1) {
    const text = normalizeExtractedText(rawPages[i]);
    if (!text) continue;
    if (totalChars + text.length > MAX_EXTRACTED_CHARS) {
      const remaining = MAX_EXTRACTED_CHARS - totalChars;
      if (remaining > 50) {
        pages.push({ pageOrSlide: i + 1, label: 'page', text: text.slice(0, remaining) });
      }
      break;
    }
    pages.push({ pageOrSlide: i + 1, label: 'page', text });
    totalChars += text.length;
  }

  return { fileType: 'pdf', pageCount: rawPages.length || pages.length || 1, pages };
}

async function parsePptx(zip) {
  const slideRegex = /^ppt\/slides\/slide(\d+)\.xml$/;
  const slideEntries = Object.keys(zip.files)
    .map((name) => {
      const m = slideRegex.exec(name);
      return m ? { name, num: Number(m[1]) } : null;
    })
    .filter(Boolean)
    .sort((a, b) => a.num - b.num)
    .slice(0, MAX_PAGES_OR_SLIDES);

  if (slideEntries.length === 0) {
    throw new BadRequestError('No readable slides found in this PPTX file.', 'PPTX_EMPTY');
  }

  const tracker = { total: 0 };
  const pages = [];
  let totalChars = 0;

  for (const slide of slideEntries) {
    const xml = await readZipEntrySafe(zip, slide.name, tracker);
    // Split paragraphs (<a:p>) and extract runs (<a:t>)
    const slideText = normalizeExtractedText(
      extractXmlTagText(xml, /<a:t(?:\s[^>]*)?>([\s\S]*?)<\/a:t>/g, ' '),
    );

    // Also include speaker notes if present
    let notesText = '';
    const notesName = `ppt/notesSlides/notesSlide${slide.num}.xml`;
    if (zip.file(notesName)) {
      const notesXml = await readZipEntrySafe(zip, notesName, tracker);
      notesText = normalizeExtractedText(
        extractXmlTagText(notesXml, /<a:t(?:\s[^>]*)?>([\s\S]*?)<\/a:t>/g, ' '),
      );
    }

    const combined = normalizeExtractedText(
      notesText ? `${slideText}\n[Speaker Notes]: ${notesText}` : slideText,
    );
    if (!combined) continue;

    if (totalChars + combined.length > MAX_EXTRACTED_CHARS) {
      const remaining = MAX_EXTRACTED_CHARS - totalChars;
      if (remaining > 50) {
        pages.push({ pageOrSlide: slide.num, label: 'slide', text: combined.slice(0, remaining) });
      }
      break;
    }
    pages.push({ pageOrSlide: slide.num, label: 'slide', text: combined });
    totalChars += combined.length;
  }

  return { fileType: 'pptx', pageCount: slideEntries.length, pages };
}

async function parseDocx(zip) {
  const tracker = { total: 0 };
  const xml = await readZipEntrySafe(zip, 'word/document.xml', tracker);
  if (!xml) {
    throw new BadRequestError('No readable content found in this DOCX file.', 'DOCX_EMPTY');
  }

  rejectDangerousXml(xml);
  // Extract paragraph-by-paragraph for clean structure
  const paragraphs = [];
  const pRegex = /<w:p(?:\s[^>]*)?>([\s\S]*?)<\/w:p>/g;
  let pMatch;
  while ((pMatch = pRegex.exec(xml)) !== null) {
    const line = extractXmlTagText(pMatch[1], /<w:t(?:\s[^>]*)?>([\s\S]*?)<\/w:t>/g, '');
    if (line.trim()) paragraphs.push(line.trim());
  }

  const fullText = normalizeExtractedText(paragraphs.join('\n\n')).slice(0, MAX_EXTRACTED_CHARS);
  const pages = fullText ? [{ pageOrSlide: 1, label: 'page', text: fullText }] : [];
  return { fileType: 'docx', pageCount: 1, pages };
}

function parsePlainText(buffer, ext) {
  if (!isProbablyUtf8Text(buffer)) {
    throw new UnsupportedMediaError('File content is not valid UTF-8 text.', 'INVALID_TEXT_FILE');
  }
  const text = normalizeExtractedText(buffer.toString('utf8')).slice(0, MAX_EXTRACTED_CHARS);
  const fileType = ext === '.csv' ? 'csv' : ext === '.md' || ext === '.markdown' ? 'md' : 'txt';
  const pages = text ? [{ pageOrSlide: 1, label: 'section', text }] : [];
  return { fileType, pageCount: 1, pages };
}

/**
 * Inspect magic bytes + safe extension, then parse into page/slide-annotated text.
 * Never trusts client-supplied Content-Type header!
 */
export async function parseUploadedDocument({ buffer, originalname }) {
  if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
    throw new BadRequestError('Uploaded file is empty.', 'EMPTY_FILE');
  }

  const safeName = sanitizeDisplayFilename(originalname);
  const ext = path.extname(safeName).toLowerCase();

  let parsed;
  if (startsWithBytes(buffer, PDF_MAGIC)) {
    parsed = await parsePdf(buffer);
  } else if (startsWithBytes(buffer, OLE_MAGIC)) {
    throw new UnsupportedMediaError(
      'Legacy binary .ppt/.doc format is not supported directly. Please save/export as .pptx, .docx, or .pdf.',
      'LEGACY_OFFICE_UNSUPPORTED',
    );
  } else if (startsWithBytes(buffer, ZIP_MAGIC)) {
    const zip = await safeLoadZip(buffer);
    if (zip.file('ppt/presentation.xml')) {
      parsed = await parsePptx(zip);
    } else if (zip.file('word/document.xml')) {
      parsed = await parseDocx(zip);
    } else {
      throw new UnsupportedMediaError(
        'Only .pptx and .docx Office archives are supported.',
        'UNSUPPORTED_ARCHIVE',
      );
    }
  } else if (ALLOWED_TEXT_EXTS.has(ext)) {
    parsed = parsePlainText(buffer, ext);
  } else {
    throw new UnsupportedMediaError(
      'Unsupported file type. Supported formats: PDF, PPTX, DOCX, TXT, MD, CSV.',
      'UNSUPPORTED_FILE_TYPE',
    );
  }

  if (!parsed.pages || parsed.pages.length === 0) {
    throw new BadRequestError(
      'No readable text could be extracted from this file. If it is a scanned image PDF, please upload a text-based PDF/PPTX/DOCX.',
      'NO_TEXT_EXTRACTED',
    );
  }

  return {
    safeName,
    fileType: parsed.fileType,
    pageCount: parsed.pageCount,
    pages: parsed.pages,
  };
}
