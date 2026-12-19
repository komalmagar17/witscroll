import multer from 'multer';
import { BadRequestError, PayloadTooLargeError } from '../utils/errors.js';

/**
 * In-memory multipart upload middleware with strict limits.
 * We NEVER save user filenames to disk or trust MIME headers;
 * magic-byte inspection happens inside documentParser.service.js.
 */
export function createUploadMiddleware(config) {
  const upload = multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: config.maxFileSizeBytes,
      files: 1,
      fields: 5,
      parts: 6,
      fieldSize: 4 * 1024,
      headerPairs: 100,
    },
  }).single('file');

  return (req, res, next) => {
    upload(req, res, (err) => {
      if (!err) {
        if (!req.file) {
          return next(new BadRequestError('Please attach a file in the "file" field.', 'FILE_REQUIRED'));
        }
        // Stricter size cap for guests (unauthenticated visitors)
        if (req.auth?.type === 'guest' && req.file.size > config.guestMaxFileSizeBytes) {
          const maxMb = Math.round(config.guestMaxFileSizeBytes / (1024 * 1024));
          return next(
            new PayloadTooLargeError(
              `Guest uploads are limited to ${maxMb} MB. Please log in to upload larger files.`,
              'GUEST_FILE_TOO_LARGE',
            ),
          );
        }
        return next();
      }

      if (err instanceof multer.MulterError) {
        if (err.code === 'LIMIT_FILE_SIZE') {
          const maxMb = Math.round(config.maxFileSizeBytes / (1024 * 1024));
          return next(new PayloadTooLargeError(`File exceeds maximum size of ${maxMb} MB.`, 'FILE_TOO_LARGE'));
        }
        return next(new BadRequestError(`Upload error: ${err.message}`, 'UPLOAD_ERROR'));
      }

      return next(err);
    });
  };
}
