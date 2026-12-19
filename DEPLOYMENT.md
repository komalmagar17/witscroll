# WitScroll Deployment Guide

This guide walks through deploying **WitScroll** safely on free/open-source infrastructure with zero leaked secrets and same-origin `HttpOnly` cookie security.

## Architecture

```text
Browser ──HTTPS──► Vercel (React + Vite, witscroll.vercel.app)
                      │
                      │ /api/* rewrite proxy (keeps cookies same-origin!)
                      ▼
                   Backend Container (Node 24 + Express 5 + SQLite WAL/FTS5)
                      ├── Persistent Volume: /app/data (witscroll.db + backups)
                      └── Outbound HTTPS: Gemini / Groq / OpenRouter / Mistral (or local Ollama)
```

Why proxy `/api/*` through Vercel instead of calling the backend directly?
- Cookies (`witscroll_access`, `witscroll_refresh`, `witscroll_guest`, `witscroll_csrf`) stay **100% same-origin** — so Safari, Brave, Firefox, and Chrome never block them as third-party cookies.
- Tighter CSRF defense (`SameSite=lax` or `strict` + double-submit `X-CSRF-Token` + `Origin` check).

---

## 1. Initialize Git & Push to GitHub

The root [.gitignore](.gitignore) already excludes `.env`, `node_modules/`, `data/`, `*.db`, and `dist/`.

```bash
git init
git add .
git status   # double-check NO .env or .db files are staged!
git commit -m "Initial WitScroll backend and deployment configs"
git branch -M main
git remote add origin https://github.com/<your-username>/witscroll.git
git push -u origin main
```

---

## 2. Generate Strong Production Secrets

Run this locally and save the output in a password manager (never commit it):

```bash
npm run secrets:generate
```

It prints 4 cryptographically random values:
- `JWT_SECRET` (48 bytes base64url)
- `COOKIE_SECRET` (48 bytes base64url)
- `MASTER_ENCRYPTION_KEY` (32 bytes = 64 hex chars, used for AES-256-GCM encryption of TOTP 2FA secrets & DB-stored AI keys)
- `IP_HASH_PEPPER` (32 bytes base64url, for privacy-preserving HMAC IP hashing)

---

## 3. Gather Free-Tier AI API Keys

You can put **multiple comma-separated keys** per provider (automatic round-robin + failover when a key hits `429`):
- **Google Gemini** (`GEMINI_API_KEYS`): https://aistudio.google.com
- **Groq** (`GROQ_API_KEYS`): https://console.groq.com
- **OpenRouter** (`OPENROUTER_API_KEYS`): https://openrouter.ai (free `:free` models)
- **Mistral** (`MISTRAL_API_KEYS`): https://console.mistral.ai
- **Ollama** (`OLLAMA_ENABLED=true`): 100% local open-source LLM, no API key needed (for VPS/Docker self-hosting)

---

## 4. Deploy the Backend

> SQLite needs a **persistent disk** so users, sessions, and documents survive restarts. Do NOT deploy the backend as serverless functions.

### Option A: Fly.io (Recommended — Persistent Volume `/app/data`)

Config file: [backend/fly.toml](backend/fly.toml)

```bash
cd backend
fly launch --no-deploy --copy-config
fly volumes create witscroll_data --size 1 --region sin

# Set secrets (paste values from step 2 and step 3)
fly secrets set \
  JWT_SECRET="<generated>" \
  COOKIE_SECRET="<generated>" \
  MASTER_ENCRYPTION_KEY="<generated-64-hex>" \
  IP_HASH_PEPPER="<generated>" \
  GEMINI_API_KEYS="<key1,key2>" \
  GROQ_API_KEYS="<key1,key2>" \
  OPENROUTER_API_KEYS="<key1>" \
  MISTRAL_API_KEYS="<key1>" \
  ALLOWED_ORIGINS="https://witscroll.vercel.app"

fly deploy
```

### Option B: Render Blueprint

Config file: [render.yaml](render.yaml)
1. In Render dashboard → **New** → **Blueprint** → select your GitHub repo.
2. Render auto-generates `JWT_SECRET`, `COOKIE_SECRET`, and `IP_HASH_PEPPER`.
3. Paste `MASTER_ENCRYPTION_KEY` (64-char hex) and your AI API keys (`GEMINI_API_KEYS`, `GROQ_API_KEYS`, etc.).
4. Set `ALLOWED_ORIGINS` to your exact Vercel URL (`https://witscroll.vercel.app`).
5. **Storage note:** Render Free tier has an ephemeral disk (data resets on redeploy/sleep). Attach a persistent disk at `/app/data` on a Starter plan when you want durable SQLite storage.

### Option C: Free VPS + Docker Compose + HTTPS Reverse Proxy (Caddy/Nginx)

```bash
cd backend
cp .env.example .env
# Edit .env: set NODE_ENV=production, COOKIE_SECURE=true, TRUST_PROXY=1, secrets, and AI keys
docker compose up -d --build
```
Put **Caddy** (automatic free Let's Encrypt HTTPS) or **Nginx + Certbot** in front of `127.0.0.1:4000`.

---

## 5. Deploy the Frontend on Vercel

1. Edit [frontend/ChatWithPDF/vercel.json](frontend/ChatWithPDF/vercel.json) and replace `REPLACE_WITH_YOUR_BACKEND_URL` with your live backend origin (no trailing slash), e.g.:
   ```json
   "destination": "https://witscroll-api.fly.dev/api/:path*"
   ```
2. Commit and push that change to GitHub.
3. In Vercel → **Add New Project** → import your repo:
   - **Root Directory:** `frontend/ChatWithPDF`
   - **Framework Preset:** `Vite`
   - **Build Command:** `npm run build`
   - **Output Directory:** `dist`
   - **Project Name:** `witscroll` (verify `witscroll.vercel.app` is available)
   - Leave `VITE_API_BASE_URL` empty (uses the same-origin `/api/*` rewrite!).
4. Deploy!

---

## 6. Create Your Admin Account & Enable 2FA

Never hardcode admin passwords. Register your account via the app or run inside the backend container:

```bash
# Promote an already-registered user to admin (for /api/v1/ai/keys encrypted key management)
ADMIN_EMAIL="you@example.com" npm run admin:create

# Or create a new admin user directly
ADMIN_EMAIL="you@example.com" ADMIN_PASSWORD="Your#StrongPassword2026!" npm run admin:create
```

Then immediately enable **TOTP 2FA** via `POST /api/v1/auth/2fa/setup` → `/api/v1/auth/2fa/verify` and save your 8 recovery codes offline.

---

## 7. Post-Deploy Verification & Backups

Check health & security headers (replace with your URL):

```bash
curl -i https://witscroll.vercel.app/api/v1/health
curl -i https://witscroll.vercel.app/api/v1/ai/status
```

Verify:
- `status: "ok"`, `database: "connected"`, `aiProvidersReady: true`
- Headers include `x-content-type-options: nosniff`, `x-frame-options: DENY`, `referrer-policy: no-referrer`, `strict-transport-security`, and `cache-control: no-store`
- No API keys appear in `/api/v1/ai/status`
- If multiple demo users share the same Wi-Fi/NAT IP, raise `GUEST_CHATS_PER_IP_PER_DAY` (e.g., `10`)

Online SQLite backup (safe while the server is running in WAL mode):

```bash
cd backend && npm run db:backup
```
