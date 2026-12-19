-- Connections between computers of an account through the rendezvous, one row per guest
-- request, filled in as the attempt goes (statistics: hole punching, relay, failures). Rows
-- older than 90 days are deleted.
CREATE TABLE connection_attempts (
    id                 BIGSERIAL PRIMARY KEY,
    session            BIGINT,                    -- rendezvous session number (server logs; restarts with the server); NULL: refused
    started_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    user_id            BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    guest_computer_id  BIGINT REFERENCES computers(id) ON DELETE SET NULL,
    host_computer_id   BIGINT REFERENCES computers(id) ON DELETE SET NULL,
    guest_name         TEXT NOT NULL,
    host_name          TEXT,
    guest_version      TEXT,                      -- app versions (NULL: before they said)
    host_version       TEXT,
    guest_public       TEXT NOT NULL,             -- addresses as the server sees them
    host_public        TEXT,
    guest_candidates   TEXT[] NOT NULL DEFAULT '{}',
    host_candidates    TEXT[] NOT NULL DEFAULT '{}',
    -- refused (by the server), direct, relayed, failed; NULL: the guest never said (an older
    -- app, or it quit or crashed while connecting)
    outcome            TEXT,
    connect_ms         BIGINT,                    -- from the route to the connection (or the failure)
    remote             TEXT,                      -- where the guest connected: a host candidate, or the relay
    error              TEXT,
    relay_port         INT,
    relay_requested_at TIMESTAMPTZ,
    relay_host_bound   BOOLEAN,                   -- each side's bind packets reached the relay
    relay_guest_bound  BOOLEAN,
    relay_bytes        BIGINT,
    relay_seconds      DOUBLE PRECISION,
    relay_closed_at    TIMESTAMPTZ
);
CREATE INDEX connection_attempts_started ON connection_attempts (started_at);
