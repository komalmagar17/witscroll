import { z } from 'zod';

export const addProviderKeySchema = z.strictObject({
  provider: z.enum(['gemini', 'groq', 'openrouter', 'mistral', 'custom']),
  label: z.string().trim().min(2).max(60),
  apiKey: z.string().trim().min(8).max(500),
  model: z.string().trim().min(2).max(120).optional(),
  baseUrl: z.string().url().max(300).optional(),
});

export const providerKeyIdParamSchema = z.strictObject({
  id: z.string().uuid('Invalid key ID'),
});
