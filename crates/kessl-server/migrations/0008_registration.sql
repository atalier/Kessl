-- What an account may use of the server, NULL: unlimited. Accounts that register by themselves
-- get the server's defaults (KESSL_REGISTRATION_*); administrators change them per account.
ALTER TABLE users
    -- computers shared at the same time
    ADD COLUMN max_computers   INTEGER CHECK (max_computers >= 0),
    -- relayed connections at the same time, to or from the account's computers
    ADD COLUMN max_relayed     INTEGER CHECK (max_relayed >= 0),
    -- bitrate of a relayed connection, kbit/s
    ADD COLUMN max_relay_kbps  INTEGER CHECK (max_relay_kbps > 0),
    -- created through the registration page (not by an administrator or single sign-on)
    ADD COLUMN self_registered BOOLEAN NOT NULL DEFAULT false;

-- Registrations waiting for their email address to be confirmed: the account is created when
-- the link mailed to it is followed. With KESSL_REGISTRATION=approval, a confirmed request then
-- waits for an administrator.
CREATE TABLE registrations (
    id            BIGSERIAL PRIMARY KEY,
    token_hash    BYTEA NOT NULL UNIQUE,
    email         TEXT NOT NULL,
    name          TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL,
    -- the address was confirmed, the request waits for an administrator
    confirmed_at  TIMESTAMPTZ,
    -- where from (KESSL_LEGAL_RECORDS): recorded with the account once approved
    confirmed_from TEXT
);
CREATE INDEX registrations_email ON registrations (email);
CREATE INDEX registrations_created ON registrations (created_at);
