# RoseChat / NebulaDesk AI Studio

A full-stack, local-first AI chat, multi-language project builder, live web lookup, image/video studio, and persistent PostgreSQL workspace powered by **FastAPI**, **PostgreSQL**, a pooled **Redis** layer, and **Ollama** (or any OpenAI-compatible API).

## Features

- **Modern Chat & Project Studio (`/app`)**: Dark Mode, Light Mode, and System theme sync across all pages; Gemini-style sidebar with `Chat` / `Spark BETA`, `Search chats`, `Students` Study Hub, `Images`, `Videos`, `Library`, `Customise`, and persistent PostgreSQL `Notebooks`.
- **Multi-Language Project Builder & Live Preview**: Generate multi-file projects across 17+ languages with tabbed code exploration, sandboxed HTML/CSS/JS live preview, and one-click `.zip` export.
- **Attachments & AI Tools (`+` Menu)**: Upload files, import code folders, attach public URLs (SSRF-protected), paste screenshots (`Ctrl+V`) with palette analysis, live multi-engine web search + direct remote URL inspection, visual SVG/PNG artwork generation, and 60fps HTML5 Canvas animations.
- **Accounts, Quotas & Settings**: Unified `/auth/login` page with email/password and verified Google OAuth, rolling 5-hour & weekly usage quotas in PostgreSQL, custom instructions, voice dictation, and read-aloud. Phone/Apple sign-in remain disabled until their real providers are configured.
- **Serverless-ready runtime**: PostgreSQL and Redis connection pools are capped through environment variables, Redis-backed rate limiting is shared across replicas, and `/api/health` reports database, Redis, AI, and serverless status.
- **3D Interactive Landing Page (`/`) & Native Windows `.exe` Installer**: Three.js interactive 3D voxel developer desk, EN/Khmer toggle, and a native C# Windows setup executable (`dist/NebulaDesk_1.2.2_x64-setup.exe`).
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

## CI/CD and Railway serverless mode

Every pull request and push to `main` runs Python compilation, inline HTML/JavaScript syntax checks, update-manifest verification, and whitespace checks through `.github/workflows/ci-cd.yml`.

For automatic production deploys, add these GitHub Actions secrets: `RAILWAY_TOKEN`, `RAILWAY_PROJECT_ID`, and `RAILWAY_SERVICE_ID`. The deploy job runs only after validation passes and only on `main`.

In Railway, attach a Redis service or managed Redis provider and set `REDIS_URL`, `REDIS_REQUIRED=true`, and `SERVERLESS_MODE=true`. Enable Serverless and set the service healthcheck path to `/api/health`. Keep `DB_POOL_MIN_CONN=1` and choose `DB_POOL_MAX_CONN` for the database plan; Redis uses `REDIS_MAX_CONNECTIONS` for its async pool.

The Windows installer is Authenticode-signed when `WINDOWS_CODESIGN_PFX_BASE64`, `WINDOWS_CODESIGN_PFX_PASSWORD`, and `signtool.exe` are available during the build. Without a trusted publisher certificate, Windows SmartScreen may show an “unrecognized app” warning; verify the release SHA-256 before running it.

### Google sign-in

Create a Google OAuth 2.0 **Web application** client in [Google Cloud Credentials](https://console.cloud.google.com/apis/credentials). Add `https://rosechat-production.up.railway.app/api/auth/google/callback` as an Authorized redirect URI, then set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` as Railway Variables. Leave `GOOGLE_REDIRECT_URI` empty to use the public Railway URL automatically, or set it to the same exact HTTPS callback URL. Never commit or paste the client secret into source files.

