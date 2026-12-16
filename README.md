# RoseChat / NebulaDesk AI Studio

A full-stack, local-first AI chat, multi-language project builder, live web lookup, image/video studio, and persistent PostgreSQL workspace powered by **FastAPI**, **PostgreSQL**, a pooled **Redis** layer, and **Ollama** (or any OpenAI-compatible API).

## Features

- **Modern Chat & Project Studio (`/app`)**: Dark Mode, Light Mode, and System theme sync across all pages; Gemini-style sidebar with `Chat` / `Spark BETA`, `Search chats`, `Students` Study Hub, `Images`, `Videos`, `Library`, `Customise`, and persistent PostgreSQL `Notebooks`.
- **Multi-Language Project Builder & Live Preview**: Generate multi-file projects across 17+ languages with tabbed code exploration, sandboxed HTML/CSS/JS live preview, and one-click `.zip` export.
- **Attachments & AI Tools (`+` Menu)**: Upload files, import code folders, attach public URLs (SSRF-protected), paste screenshots (`Ctrl+V`) with palette analysis, live multi-engine web search + direct remote URL inspection, visual SVG/PNG artwork generation, and 60fps HTML5 Canvas animations.
- **Accounts, Quotas & Settings**: Unified `/auth/login` page with email/password and verified Google OAuth, rolling 5-hour & weekly usage quotas in PostgreSQL, custom instructions, voice dictation, and read-aloud. Phone/Apple sign-in remain disabled until their real providers are configured.
- **AI Support & Telegram Admin Help**: Every visitor gets a support button, signed-in users can ask the dynamic support AI, and administrators can CRUD the published support knowledge base plus manage the Telegram contact from `/admin`.
- **Serverless-ready runtime**: PostgreSQL and Redis connection pools are capped through environment variables, Redis-backed rate limiting is shared across replicas, and `/api/health` reports database, Redis, AI, and serverless status.
- **3D Interactive Landing Page (`/`) & Native Windows `.exe` Installer**: Three.js interactive 3D voxel developer desk, EN/Khmer toggle, and a native C# Windows setup executable (`dist/RoseChatAI_1.2.3_x64-setup.exe`).
- **Hosted first-run fallback**: The Windows launcher opens the hosted Railway app when local PostgreSQL or AI configuration is unavailable; private provider keys remain server-side and developers can force local mode with `NEBULA_DESK_USE_CLOUD=0`.
- **Hosted-first installation**: The Windows wizard can finish without Python, PostgreSQL, or Ollama; those tools are optional for local mode, while the hosted Railway app remains available immediately.

## Quick Start

1. **Create a PostgreSQL database** (e.g., `nebulachat`) and run `schema.sql`.
2. **Configure environment variables**:
   ```bash
   cp .env.example .env
   ```
   Edit `.env` with your PostgreSQL credentials, `APP_ENV`, a strong `JWT_SECRET_KEY`, and your AI model settings (local Ollama `qwen2.5-coder:7b` or OpenAI-compatible API). Set `REDIS_URL` when using Redis; keep `REDIS_REQUIRED=false` for local development.
3. **Install dependencies and run**:
   ```bash
   python -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt
   uvicorn main:app --host 127.0.0.1 --port 8000
   ```
4. Open `http://localhost:8000` (RoseChatAI AI Studio) or `http://localhost:8000/landing` (Standalone Product & Download Page).

## CI/CD and RackNerd deployment

Every pull request and push to `main` runs Python compilation, inline HTML/JavaScript syntax checks, update-manifest verification, and whitespace checks through `.github/workflows/ci-cd.yml`. A successful push to `main` deploys the application to the RackNerd server, refreshes the Python environment, restarts `rosechat`, and checks `/api/health`.

For automatic production deploys, add these production-environment GitHub Actions secrets: `RACKNERD_HOST`, `RACKNERD_USER`, `RACKNERD_SSH_KEY`, and `RACKNERD_KNOWN_HOSTS`. The deploy job runs only after validation passes and only on `main`. Use the restricted `rosechat-deploy` account created for CI/CD; do not use the server root key.

The RackNerd service remains serverless-compatible: PostgreSQL and Redis connection pools are capped through environment variables, Redis-backed rate limiting is shared across replicas, and `/api/health` reports database, Redis, AI, and serverless status. Set `SERVERLESS_MODE=true` only when running behind a serverless platform; RackNerd uses the normal systemd service.

In Railway, attach a Redis service or managed Redis provider and set `REDIS_URL`, `REDIS_REQUIRED=true`, and `SERVERLESS_MODE=true`. Railway's injected `PORT` is used automatically; `APP_PORT` is only the local fallback. Set `PUBLIC_APP_URL` to the new server's exact HTTPS origin when using a custom domain, or let the app derive the origin from `RAILWAY_STATIC_URL` / `RAILWAY_PUBLIC_DOMAIN`. Enable Serverless and set the service healthcheck path to `/api/health`. Keep `DB_POOL_MIN_CONN=1` and choose `DB_POOL_MAX_CONN` for the database plan; Redis uses `REDIS_MAX_CONNECTIONS` for its async pool.

### AI support and Telegram

The support widget is enabled by default and uses the configured AI provider. Set `TELEGRAM_SUPPORT_USERNAME` (for example, `@RoeunVathana`) and `TELEGRAM_SUPPORT_LABEL` if you want to change the public contact. Administrators can open `/admin` → **AI Support & Telegram** to enable or disable the widget, edit the welcome text, and create, publish, reorder, update, or delete support articles. Support questions require a signed-in user session and are rate-limited by `SUPPORT_RATE_LIMIT`.

### Security alerts and Telegram bot management

RoseChatAI detects repeated failed logins and rate-limit abuse without storing passwords or bot credentials. After the configured failed-login threshold, or when a rate limit is exceeded, a redacted security event is written to PostgreSQL and sent to Telegram when the alert threshold allows it. Redis-backed counters and deduplication prevent one source from flooding the administrator.

Create a bot with [BotFather](https://t.me/BotFather), add it to the private administrator chat or group, and set these values only in Railway Variables: `TELEGRAM_BOT_TOKEN` and `TELEGRAM_SECURITY_CHAT_ID`. Then open `/admin` → **Security & Telegram Bot** to enable alerts, choose the minimum severity, enable/disable event types, send a test message, and review recent redacted events. The bot token is never returned to the browser or stored in `admin_settings`.

The Windows installer is Authenticode-signed when `WINDOWS_CODESIGN_PFX_BASE64`, `WINDOWS_CODESIGN_PFX_PASSWORD`, and `signtool.exe` are available during the build. Without a trusted publisher certificate, Windows SmartScreen may show an “unrecognized app” warning; verify the release SHA-256 before running it.

### Google sign-in

Create a Google OAuth 2.0 **Web application** client in [Google Cloud Credentials](https://console.cloud.google.com/apis/credentials). Add `<PUBLIC_APP_URL>/api/auth/google/callback` as an Authorized redirect URI, then set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` as Railway Variables. Leave `GOOGLE_REDIRECT_URI` empty to use the configured Railway public URL automatically, or set it to the same exact HTTPS callback URL. Never commit or paste the client secret into source files.

### Visa / Mastercard payments

Paid checkout uses Stripe-hosted Checkout. The browser redirects users to Stripe to enter card details, so full card numbers and CVC values never reach RoseChat or PostgreSQL. Set these as Railway Variables (keep all secrets server-side):

- `STRIPE_SECRET_KEY`: use `sk_test_...` while testing, then `sk_live_...` for real payments.
- `STRIPE_WEBHOOK_SECRET`: the signing secret for `<PUBLIC_APP_URL>/api/payments/stripe-webhook`.
- `APP_BASE_URL`: the exact public HTTPS origin used for success/cancel redirects.

Create a Stripe webhook endpoint for `checkout.session.completed` and `checkout.session.async_payment_succeeded`. Plans are unlocked only after a signed Stripe event or a server-side Stripe session verification confirms payment; the browser cannot mark an order paid.

