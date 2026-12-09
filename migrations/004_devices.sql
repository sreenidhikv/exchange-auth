-- Session-bound devices (Node Devices). session_id links JWT claim ↔ Auth DB.
CREATE TABLE IF NOT EXISTS devices (
    id                 UUID PRIMARY KEY,
    user_id            UUID NOT NULL REFERENCES users(id),
    device_token       TEXT UNIQUE,
    device             TEXT NOT NULL,
    ip                 TEXT NOT NULL,
    user_agent         TEXT,
    blocked            BOOLEAN NOT NULL DEFAULT FALSE,
    status             TEXT NOT NULL DEFAULT 'verified',
    source             TEXT NOT NULL DEFAULT 'web',
    session_id         UUID UNIQUE,
    last_logged_in     TIMESTAMPTZ,
    last_rotated       TIMESTAMPTZ,
    session_expire_at  TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS devices_user_id_idx ON devices (user_id);
CREATE INDEX IF NOT EXISTS devices_user_source_idx ON devices (user_id, source) WHERE blocked = FALSE;
