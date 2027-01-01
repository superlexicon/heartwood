-- Heartwood v3 Reference Schema:
-- Bounded Living-Ring Entities + Algebraic LEDGER(MIN 0) + Native BLOBs + Unified 7-Year WORM WITH HISTORY

CREATE TABLE IF NOT EXISTS organizations (
    id UUID PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    max_seats BIGINT NOT NULL,
    created_at TIMESTAMP NOT NULL
) WITH HISTORY;

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES organizations(id),
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL REDACTED,
    avatar_blob BLOB,
    last_seen_at TIMESTAMP UNTRACKED,
    created_at TIMESTAMP NOT NULL
) WITH HISTORY (
    HOT 90 DAYS MAX 250 GB,
    ARCHIVE 7 YEARS IMMUTABLE
);

CREATE INDEX IF NOT EXISTS idx_users_org ON users (org_id);

CREATE TABLE IF NOT EXISTS wallets (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL UNIQUE REFERENCES users(id),
    currency TEXT NOT NULL,
    balance LEDGER(MIN 0) NOT NULL,
    kyc_blob BLOB,
    last_ping_at TIMESTAMP UNTRACKED
) WITH HISTORY (
    HOT 90 DAYS MAX 250 GB,
    ARCHIVE 7 YEARS IMMUTABLE
);

CREATE TABLE IF NOT EXISTS welcome_dispatches (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL UNIQUE REFERENCES users(id),
    dispatched_by TEXT NOT NULL,
    badge_blob BLOB,
    processed_at TIMESTAMP NOT NULL
) WITH HISTORY;
