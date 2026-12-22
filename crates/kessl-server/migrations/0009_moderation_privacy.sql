-- Bans: the account is disabled, and its owner is told why.
ALTER TABLE users
    ADD COLUMN banned_reason        TEXT,
    ADD COLUMN banned_at            TIMESTAMPTZ,
    -- a self-registered account unused for long: when its owner was told it will be deleted
    ADD COLUMN inactivity_warned_at TIMESTAMPTZ;

-- Banned addresses, as the SHA-256 of the lowercase address: enough to refuse a new account
-- with one, even once the banned account is deleted, without keeping the address. Kept until an
-- administrator lifts the ban.
CREATE TABLE banned_emails (
    email_hash BYTEA PRIMARY KEY,
    banned_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- What French law requires of a service open to the public (KESSL_LEGAL_RECORDS; law 2004-575
-- article 6, decree 2021-1362), and nothing more. Not linked to the users table: the records
-- outlive the accounts. Read by the operator only, to answer a lawful request.

-- Who used the server, from which address, when: kept one year.
CREATE TABLE connection_records (
    id          BIGSERIAL PRIMARY KEY,
    at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    user_id     BIGINT NOT NULL,
    -- registered (the account was created), web (signed in on the web), app (an app connected to
    -- the server), connection (asked to connect to a computer)
    event       TEXT NOT NULL,
    -- IP address and port as the server saw them (the web, behind a proxy: the address only)
    address     TEXT NOT NULL,
    -- the computer, for app and connection
    device      TEXT,
    -- connection: the owner of the computer asked for, and the computer
    peer_user_id BIGINT,
    peer_device TEXT
);
CREATE INDEX connection_records_at ON connection_records (at);
CREATE INDEX connection_records_user ON connection_records (user_id);

-- Deleted accounts: the address is kept five years, the name one year.
CREATE TABLE closed_accounts (
    user_id    BIGINT PRIMARY KEY,
    email      TEXT NOT NULL,
    name       TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    closed_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX closed_accounts_email ON closed_accounts (email);
