# RoseChat / NebulaDesk AI Studio

A full-stack, local-first AI chat, multi-language project builder, live web lookup, image/video studio, and persistent PostgreSQL workspace powered by **FastAPI**, **PostgreSQL**, and **Ollama** (or any OpenAI-compatible API).

## Features

- **Modern Chat & Project Studio (`/app`)**: Dark Mode, Light Mode, and System theme sync across all pages; Gemini-style sidebar with `Chat` / `Spark BETA`, `Search chats`, `Students` Study Hub, `Images`, `Videos`, `Library`, `Customise`, and persistent PostgreSQL `Notebooks`.
- **Multi-Language Project Builder & Live Preview**: Generate multi-file projects across 17+ languages with tabbed code exploration, sandboxed HTML/CSS/JS live preview, and one-click `.zip` export.
- **Attachments & AI Tools (`+` Menu)**: Upload files, import code folders, attach public URLs (SSRF-protected), paste screenshots (`Ctrl+V`) with palette analysis, live multi-engine web search + direct remote URL inspection, visual SVG/PNG artwork generation, and 60fps HTML5 Canvas animations.
- **Accounts, Quotas & Settings**: Unified `/auth/login` page with email/password and verified Google OAuth, rolling 5-hour & weekly usage quotas in PostgreSQL, custom instructions, voice dictation, and read-aloud. Phone/Apple sign-in remain disabled until their real providers are configured.
- **3D Interactive Landing Page (`/`) & Native Windows `.exe` Installer**: Three.js interactive 3D voxel developer desk, EN/Khmer toggle, and a native C# Windows setup executable (`dist/NebulaDesk_1.0.0_x64-setup.exe`).

## Quick Start

1. **Create a PostgreSQL database** (e.g., `nebulachat`) and run `schema.sql`.
2. **Configure environment variables**:
   ```bash
   cp .env.example .env
   ```
   Edit `.env` with your PostgreSQL credentials, `APP_ENV`, a strong `JWT_SECRET_KEY`, and your AI model settings (local Ollama `qwen2.5-coder:7b` or OpenAI-compatible API).
3. **Install dependencies and run**:
   ```bash
   python -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt
   uvicorn main:app --host 127.0.0.1 --port 8000
   ```
4. Open `http://localhost:8000` (RoseChatAI AI Studio) or `http://localhost:8000/landing` (Standalone Product & Download Page).

