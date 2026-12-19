# WitScroll Backend

Security-first, 100% open-source backend for **WitScroll** — upload PDFs, PPTX, DOCX, TXT, MD, or CSV files and chat with a hilarious, multilingual AI tutor that uses jokes, stories, analogies, quizzes, and memory hooks so concepts stick!

## Quick Start

```bash
cd backend
cp .env.example .env
# Add at least one free-tier API key (GEMINI_API_KEYS, GROQ_API_KEYS, OPENROUTER_API_KEYS, or MISTRAL_API_KEYS)
# OR set OLLAMA_ENABLED=true to run 100% locally with Ollama.
npm run dev
```

Health check: `GET http://127.0.0.1:4000/api/v1/health`

Run automated security & integration test suite:
```bash
npm test
```

## API Endpoints (`/api/v1`)

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/health` | Public | Server, DB, AI readiness & supported languages/modes |
| `GET` | `/csrf` | Public | Issue double-submit `witscroll_csrf` cookie |
| `GET` | `/auth/csrf` | Public/Guest | Issue CSRF cookie + guest trial status |
| `GET` | `/auth/me` | Optional | Current user profile OR guest free-chat status |
| `POST` | `/auth/register` | Public | Create account (Argon2id), migrates guest doc/chat |
| `POST` | `/auth/login` | Public | Login with password (+ optional `totpCode` / `recoveryCode`) |
| `POST` | `/auth/refresh` | Cookie/Body | Rotate refresh token (with family reuse detection) |
| `POST` | `/auth/logout` | Optional | Revoke current session & clear cookies |
| `POST` | `/auth/logout-all` | User | Revoke all active sessions on all devices |
| `GET` | `/auth/sessions` | User | List active sessions |
| `POST` | `/auth/change-password` | User | Change password & revoke all sessions |
| `PATCH` | `/auth/preferences` | User | Update display name, language & teaching mode |
| `POST` | `/auth/2fa/setup` | User | Generate TOTP secret + `otpauth://` URI |
| `POST` | `/auth/2fa/verify` | User | Enable TOTP 2FA & receive 8 one-time recovery codes |
| `POST` | `/auth/2fa/disable` | User | Disable TOTP 2FA (requires password + TOTP code) |
| `POST` | `/auth/password-reset/request` | Public | Request reset token (enumeration-safe) |
| `POST` | `/auth/password-reset/confirm` | Public | Consume single-use hashed token & reset password |
| `POST` | `/documents/upload` | Guest/User | Upload PDF/PPTX/DOCX/TXT/MD/CSV (`file` field) |
| `GET` | `/documents` | Guest/User | List own documents |
| `GET` | `/documents/:id` | Guest/User | Get own document metadata |
| `DELETE` | `/documents/:id` | Guest/User | Delete own document & FTS5 chunks |
| `GET` | `/chat/guest-status` | Guest/User | Check remaining free guest chat(s) |
| `GET` | `/chat/history?documentId=...` | Guest/User | Get chat history for own document |
| `POST` | `/chat` | Guest/User | Chat (guests get **1 free chat**, then `401 LOGIN_REQUIRED`) |
| `GET` | `/ai/status` | Public | Aggregate multi-AI health (never exposes keys) |
| `GET` | `/ai/keys` | Admin | List masked DB-stored provider keys |
| `POST` | `/ai/keys` | Admin | Add AES-256-GCM encrypted provider key |
| `DELETE` | `/ai/keys/:id` | Admin | Remove provider key |

## Security Highlights

- **Argon2id** password hashing + dummy hash verification (anti-timing enumeration)
- **Short-lived HS256 JWT** access tokens + **opaque rotating refresh tokens** (SHA-256 hashed in DB) with **reuse detection** that revokes the entire token family
- **Account lockout** persisted in SQLite (survives restarts) + multi-tier rate limiting
- **Optional RFC 6238 TOTP 2FA** with AES-256-GCM encrypted secrets & hashed single-use recovery codes
- **CSRF protection**: strict `Origin`/`Referer` validation + double-submit `X-CSRF-Token` cookie
- **Atomic guest trial gate**: `BEGIN IMMEDIATE` transaction enforces 1 free chat per guest + daily IP-hash cap (HMAC-SHA256 hashed IPs, no raw IP storage)
- **Upload hardening**: in-memory storage, UUID IDs, magic-byte inspection, zip-bomb & zip-slip checks, XXE/DOCTYPE rejection, UTF-8 validation
- **Prompt-injection defense**: document context fenced inside `<document_context>` with spoof-tag escaping
- **SSRF protection**: custom provider URLs checked against loopback, link-local, metadata, and RFC1918 private IPs
- **Strict SQLite FTS5** parameterized queries with `secure_delete = ON`, WAL mode, and automatic cleanup of expired guest data
