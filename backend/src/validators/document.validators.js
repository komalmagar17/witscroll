import { z } from 'zod';

export const uuidParamSchema = z.strictObject({
  id: z.string().uuid('Invalid document ID'),
});

export const listDocumentsQuerySchema = z.strictObject({
  limit: z.coerce.number().int().min(1).max(50).optional().default(20),
  offset: z.coerce.number().int().min(0).max(1000).optional().default(0),
});
