-- Accounts: local (password) and/or single sign-on (OpenID Connect).
CREATE TABLE users (
    id            BIGSERIAL PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,      -- lowercase
    name          TEXT NOT NULL,
    password_hash TEXT,                      -- argon2id; NULL: single sign-on only
    oidc_subject  TEXT UNIQUE,               -- "<issuer> <sub>" once linked
    is_admin      BOOLEAN NOT NULL DEFAULT FALSE,
    disabled      BOOLEAN NOT NULL DEFAULT FALSE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login_at TIMESTAMPTZ
);

-- Browser sessions of the web administration: the cookie holds a random token, the table its
-- SHA-256 (a database leak does not leak sessions).
CREATE TABLE web_sessions (
    token_hash BYTEA PRIMARY KEY,
    user_id    BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf       TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX web_sessions_user ON web_sessions (user_id);
