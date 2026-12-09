-- ============================================================================
-- RoseChatAI — PostgreSQL Database Schema (pgAdmin Ready)
-- ============================================================================
-- How to run in pgAdmin 4:
--   1. Create a database (e.g., `nebulachat`).
--   2. Right-click the database -> Query Tool.
--   3. Paste or open this file and click Execute (F5).
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ----------------------------------------------------------------------------
-- 1. Users Table (Auth + Subscription Plan & Credits)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username            VARCHAR(50)  NOT NULL UNIQUE,
    email               VARCHAR(255) NOT NULL UNIQUE,
    phone               VARCHAR(32)  UNIQUE,
    auth_provider       VARCHAR(24)  NOT NULL DEFAULT 'email',
    password_hash       TEXT         NOT NULL,
    display_name        VARCHAR(100) NOT NULL DEFAULT '',
    builder_profile     VARCHAR(100) NOT NULL DEFAULT '',
    age_group           VARCHAR(32)  NOT NULL DEFAULT '18 or older',
    custom_instructions TEXT         NOT NULL DEFAULT '',
    voice_rate          NUMERIC(3,2) NOT NULL DEFAULT 1.00,
    theme_accent        VARCHAR(24)  NOT NULL DEFAULT 'purple',
    plan_id             VARCHAR(32)  NOT NULL DEFAULT 'gold',
    plan_scope          VARCHAR(16)  NOT NULL DEFAULT 'personal',
    credits             INTEGER      NOT NULL DEFAULT 0,
    is_admin            BOOLEAN      NOT NULL DEFAULT FALSE,
    is_active           BOOLEAN      NOT NULL DEFAULT TRUE,
    plan_updated_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    plan_expires_at     TIMESTAMPTZ,
    monthly_tokens_reset_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    monthly_reset_count INTEGER      NOT NULL DEFAULT 0,
    password_changed_at TIMESTAMPTZ,
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- Safe idempotent column additions for existing databases
ALTER TABLE users ADD COLUMN IF NOT EXISTS phone               VARCHAR(32);
ALTER TABLE users ADD COLUMN IF NOT EXISTS auth_provider       VARCHAR(24)  NOT NULL DEFAULT 'email';
ALTER TABLE users ADD COLUMN IF NOT EXISTS display_name        VARCHAR(100) NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS builder_profile     VARCHAR(100) NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS age_group           VARCHAR(32)  NOT NULL DEFAULT '18 or older';
ALTER TABLE users ADD COLUMN IF NOT EXISTS custom_instructions TEXT         NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS voice_rate          NUMERIC(3,2) NOT NULL DEFAULT 1.00;
ALTER TABLE users ADD COLUMN IF NOT EXISTS theme_accent        VARCHAR(24)  NOT NULL DEFAULT 'purple';
ALTER TABLE users ADD COLUMN IF NOT EXISTS plan_id             VARCHAR(32)  NOT NULL DEFAULT 'gold';
ALTER TABLE users ALTER COLUMN plan_id SET DEFAULT 'gold';
ALTER TABLE users ADD COLUMN IF NOT EXISTS plan_scope          VARCHAR(16)  NOT NULL DEFAULT 'personal';
ALTER TABLE users ADD COLUMN IF NOT EXISTS credits             INTEGER      NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN IF NOT EXISTS is_admin            BOOLEAN      NOT NULL DEFAULT FALSE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS is_active           BOOLEAN      NOT NULL DEFAULT TRUE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS plan_updated_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW();
ALTER TABLE users ADD COLUMN IF NOT EXISTS plan_expires_at     TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS monthly_tokens_reset_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
ALTER TABLE users ADD COLUMN IF NOT EXISTS monthly_reset_count INTEGER      NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN IF NOT EXISTS password_changed_at TIMESTAMPTZ;
UPDATE users
   SET plan_expires_at = COALESCE(plan_updated_at, NOW()) + INTERVAL '30 days'
 WHERE plan_id NOT IN ('gold', 'go')
   AND plan_expires_at IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_phone_unique
    ON users (phone) WHERE phone IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_users_email_lower
    ON users (LOWER(email));

CREATE INDEX IF NOT EXISTS idx_users_username_lower
    ON users (LOWER(username));

-- ----------------------------------------------------------------------------
-- 2. Chat Sessions Table
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS chat_sessions (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title      VARCHAR(255) NOT NULL DEFAULT 'New Chat',
    created_at TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_chat_sessions_user_updated
    ON chat_sessions (user_id, updated_at DESC);

-- ----------------------------------------------------------------------------
-- 3. Chat Messages Table
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS chat_messages (
    id         BIGSERIAL PRIMARY KEY,
    session_id UUID        NOT NULL REFERENCES chat_sessions(id) ON DELETE CASCADE,
    role       VARCHAR(20) NOT NULL CHECK (role IN ('system', 'user', 'assistant')),
    content    TEXT        NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_chat_messages_session_order
    ON chat_messages (session_id, created_at ASC, id ASC);

-- ----------------------------------------------------------------------------
-- 4. Usage Events Table (Real 5-Hour & Weekly Plan Quota Tracking)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS usage_events (
    id              BIGSERIAL PRIMARY KEY,
    user_id         UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id      UUID        REFERENCES chat_sessions(id) ON DELETE SET NULL,
    thinking_effort VARCHAR(16) NOT NULL DEFAULT 'medium',
    cost_units      INTEGER     NOT NULL DEFAULT 1,
    used_credit     BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_usage_events_user_created
    ON usage_events (user_id, created_at DESC);

-- ----------------------------------------------------------------------------
-- 5. Automatic `updated_at` Maintenance Trigger
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION touch_chat_session_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    UPDATE chat_sessions
       SET updated_at = NOW()
     WHERE id = NEW.session_id;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_touch_chat_session_on_message ON chat_messages;

CREATE TRIGGER trg_touch_chat_session_on_message
AFTER INSERT ON chat_messages
FOR EACH ROW
EXECUTE FUNCTION touch_chat_session_updated_at();

-- ----------------------------------------------------------------------------
-- 6. Notebooks Table (Persistent Research & Study Notebooks)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS notebooks (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title      VARCHAR(255) NOT NULL DEFAULT 'Untitled Notebook',
    content    TEXT         NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_notebooks_user_updated
    ON notebooks (user_id, updated_at DESC);

-- ----------------------------------------------------------------------------
-- 7. Admin Settings Table (Live AI Process Toggles & System Configuration)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS admin_settings (
    key        VARCHAR(80) PRIMARY KEY,
    value      TEXT        NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ----------------------------------------------------------------------------
-- 8. AI Support Knowledge Base (Admin CRUD + Public Support Widget)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS support_articles (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    title        VARCHAR(180) NOT NULL,
    category     VARCHAR(80) NOT NULL DEFAULT 'General',
    content      TEXT NOT NULL,
    is_published BOOLEAN NOT NULL DEFAULT TRUE,
    sort_order   INTEGER NOT NULL DEFAULT 0,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_support_articles_published
    ON support_articles (is_published, sort_order, updated_at DESC);

INSERT INTO support_articles (title, category, content, is_published, sort_order)
SELECT
    'How do I get help with RoseChatAI?',
    'Getting started',
    'Ask me about RoseChatAI features, account access, AI tools, payments, installers, or troubleshooting. If you need a human administrator, use the Telegram Admin Support button.',
    TRUE,
    0
WHERE NOT EXISTS (SELECT 1 FROM support_articles);

-- ----------------------------------------------------------------------------
-- 9. Security Events (Redacted Threat Detection & Telegram Alert Audit)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS security_events (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_type     VARCHAR(80) NOT NULL,
    severity       VARCHAR(16) NOT NULL DEFAULT 'high',
    source_ip      VARCHAR(80) NOT NULL DEFAULT 'unknown',
    path           VARCHAR(240) NOT NULL DEFAULT '',
    user_agent     VARCHAR(500) NOT NULL DEFAULT '',
    details        JSONB NOT NULL DEFAULT '{}'::jsonb,
    telegram_sent  BOOLEAN NOT NULL DEFAULT FALSE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_security_events_created
    ON security_events (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_security_events_type_created
    ON security_events (event_type, created_at DESC);

-- ----------------------------------------------------------------------------
-- 10. Custom AI Agents Table (User-Built Autonomous AI Agents)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ai_agents (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id       UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name          VARCHAR(120) NOT NULL,
    role          VARCHAR(180) NOT NULL DEFAULT 'Autonomous AI Specialist',
    avatar        VARCHAR(16)  NOT NULL DEFAULT '🤖',
    accent        VARCHAR(24)  NOT NULL DEFAULT '#7C3AED',
    system_prompt TEXT         NOT NULL DEFAULT '',
    tools_json    TEXT         NOT NULL DEFAULT '["web_search","run_python"]',
    max_steps     INTEGER      NOT NULL DEFAULT 5,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ai_agents_user_updated
    ON ai_agents (user_id, updated_at DESC);

-- ----------------------------------------------------------------------------
-- 10. AI Agent Runs Table (Persistent Step-by-Step Execution Traces)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agent_runs (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    agent_id     VARCHAR(80)  NOT NULL,
    agent_name   VARCHAR(120) NOT NULL,
    goal         TEXT         NOT NULL,
    status       VARCHAR(24)  NOT NULL DEFAULT 'completed',
    steps_json   TEXT         NOT NULL DEFAULT '[]',
    final_answer TEXT         NOT NULL DEFAULT '',
    duration_ms  INTEGER      NOT NULL DEFAULT 0,
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_agent_runs_user_created
    ON agent_runs (user_id, created_at DESC);

-- ----------------------------------------------------------------------------
-- 11. Payment Orders Table (Protected Visa Card & KHQR Bakong Checkout)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS payment_orders (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    order_ref       VARCHAR(40)   NOT NULL UNIQUE,
    user_id         UUID          NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_type     VARCHAR(24)   NOT NULL DEFAULT 'plan',
    target_key      VARCHAR(60)   NOT NULL,
    target_label    VARCHAR(140)  NOT NULL,
    amount_usd      NUMERIC(10,2) NOT NULL DEFAULT 0,
    amount_khr      INTEGER       NOT NULL DEFAULT 0,
    payment_method  VARCHAR(32)   NOT NULL DEFAULT 'khqr_bakong',
    khqr_payload    TEXT          NOT NULL DEFAULT '',
    khqr_md5        VARCHAR(64)   NOT NULL DEFAULT '',
    card_brand      VARCHAR(32)   NOT NULL DEFAULT '',
    card_last4      VARCHAR(8)    NOT NULL DEFAULT '',
    stripe_session_id VARCHAR(255) NOT NULL DEFAULT '',
    stripe_payment_intent_id VARCHAR(255) NOT NULL DEFAULT '',
    payer_reference VARCHAR(160)  NOT NULL DEFAULT '',
    status          VARCHAR(24)   NOT NULL DEFAULT 'pending',
    admin_note      TEXT          NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    verified_at     TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_payment_orders_user_created
    ON payment_orders (user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_payment_orders_status_created
    ON payment_orders (status, created_at DESC);

-- Safe in-place migration for databases created before Stripe Checkout support.
-- The CREATE TABLE definition above only applies to new databases; existing
-- Railway databases need these columns added before the unique index is built.
ALTER TABLE payment_orders
    ADD COLUMN IF NOT EXISTS stripe_session_id VARCHAR(255) NOT NULL DEFAULT '';
ALTER TABLE payment_orders
    ADD COLUMN IF NOT EXISTS stripe_payment_intent_id VARCHAR(255) NOT NULL DEFAULT '';

CREATE UNIQUE INDEX IF NOT EXISTS uq_payment_orders_stripe_session_id
    ON payment_orders (stripe_session_id) WHERE stripe_session_id <> '';

-- ----------------------------------------------------------------------------
-- 12. Rose Memory Core Table (4-Tier Scoped Agent Memory: L0-L3 + Governance)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agent_memories (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id       UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    project_scope VARCHAR(80)  NOT NULL DEFAULT 'default',
    agent_id      VARCHAR(80)  NOT NULL DEFAULT 'shadow_orchestrator',
    tier          VARCHAR(24)  NOT NULL DEFAULT 'L1_episodic',
    title         VARCHAR(180) NOT NULL DEFAULT '',
    content       TEXT         NOT NULL DEFAULT '',
    keywords      TEXT         NOT NULL DEFAULT '',
    confidence    NUMERIC(3,2) NOT NULL DEFAULT 0.85,
    expires_at    TIMESTAMPTZ,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_agent_memories_user_scope
    ON agent_memories (user_id, project_scope, tier, updated_at DESC);
