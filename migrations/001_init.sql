-- Minimal users table for email existence checks during signup.
CREATE TABLE IF NOT EXISTS users (
    id              UUID PRIMARY KEY,
    email           TEXT NOT NULL,
    email_normalized TEXT NOT NULL,
    password_hash   TEXT NOT NULL,
    first_name      TEXT NOT NULL DEFAULT '',
    last_name       TEXT NOT NULL DEFAULT '',
    account_verified BOOLEAN NOT NULL DEFAULT FALSE,
    eid             TEXT,
    phone_number    TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS users_email_normalized_uidx
    ON users (email_normalized);

-- Seed: verified existing user (anti-enum / soft-success path).
INSERT INTO users (id, email, email_normalized, password_hash, first_name, last_name, account_verified, eid)
VALUES (
    '11111111-1111-1111-1111-111111111111',
    'existing@coindcx.com',
    'existing@coindcx.com',
    '$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy', -- "password"
    'Existing',
    'User',
    TRUE,
    'seed_eid_existing_coindcx_com'
) ON CONFLICT DO NOTHING;
