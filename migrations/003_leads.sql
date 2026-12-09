-- Signup funnel leads (email-only). Status advances across registration steps.
CREATE TABLE IF NOT EXISTS leads (
    id                  UUID PRIMARY KEY,
    user_id             UUID,
    first_name          TEXT NOT NULL DEFAULT '',
    last_name           TEXT NOT NULL DEFAULT '',
    email               TEXT NOT NULL,
    country             TEXT NOT NULL DEFAULT 'IN',
    referral            TEXT,
    eid                 TEXT NOT NULL DEFAULT '',
    source              TEXT,
    status              TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS leads_email_uidx ON leads (email);
