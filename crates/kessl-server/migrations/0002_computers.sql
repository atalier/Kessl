-- kessl apps signed in to an account, one per computer.
CREATE TABLE computers (
    id           BIGSERIAL PRIMARY KEY,
    user_id      BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    machine_id   TEXT NOT NULL,            -- kept by the app: signing in again replaces the entry
    name         TEXT NOT NULL,
    token_hash   BYTEA NOT NULL UNIQUE,    -- SHA-256 of the app's token
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ,
    UNIQUE (user_id, machine_id)
);

-- App sign-ins waiting for approval in a browser (device authorization flow).
CREATE TABLE device_logins (
    device_code_hash BYTEA PRIMARY KEY,    -- SHA-256 of the code the app polls with
    user_code        TEXT NOT NULL UNIQUE, -- shown by the app and the browser
    machine_id       TEXT NOT NULL,
    name             TEXT NOT NULL,
    approved_by      BIGINT REFERENCES users(id) ON DELETE CASCADE,
    expires_at       TIMESTAMPTZ NOT NULL
);

-- The server's key pair for the rendezvous (QUIC): apps pin its certificate.
CREATE TABLE server_identity (
    id   INT PRIMARY KEY CHECK (id = 1),
    cert BYTEA NOT NULL,
    key  BYTEA NOT NULL
);
