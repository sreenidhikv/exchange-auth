-- Signup funnel leads (Node Leads table). Status advances across registration steps.
CREATE TABLE IF NOT EXISTS leads (
    id                  UUID PRIMARY KEY,
    user_id             UUID,
    first_name          TEXT NOT NULL DEFAULT '',
    last_name           TEXT NOT NULL DEFAULT '',
    email               TEXT NOT NULL,
    phone_number        TEXT,
    country             TEXT NOT NULL DEFAULT 'IN',
    referral            TEXT,
    eid                 TEXT NOT NULL DEFAULT '',
    pid                 TEXT,
    adjust_device_id    TEXT,
    apps_flyer_device_id TEXT,
    source              TEXT,
    status              TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS leads_email_uidx ON leads (email);
CREATE UNIQUE INDEX IF NOT EXISTS leads_phone_uidx ON leads (phone_number) WHERE phone_number IS NOT NULL;
