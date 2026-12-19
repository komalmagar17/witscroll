import { z } from 'zod';
import { SUPPORTED_LANGUAGES, TEACHING_MODES } from './auth.validators.js';

export const chatMessageSchema = z.strictObject({
  documentId: z.string().uuid('Invalid document ID'),
  message: z.string().trim().min(1, 'Message cannot be empty').max(2000, 'Message is too long (max 2000 chars)'),
  mode: z.enum(TEACHING_MODES).optional(),
  language: z.enum(SUPPORTED_LANGUAGES).optional(),
  provider: z.enum(['auto', 'gemini', 'groq', 'openrouter', 'mistral', 'ollama', 'custom']).optional().default('auto'),
});

export const chatHistoryQuerySchema = z.strictObject({
  documentId: z.string().uuid('Invalid document ID'),
  limit: z.coerce.number().int().min(1).max(100).optional().default(50),
});
