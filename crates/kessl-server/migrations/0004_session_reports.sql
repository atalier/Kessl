-- How sessions went, as the guest app reports it when a session ends (only if its user agreed
-- to send reports): the main figures in columns, for the statistics; the whole report (every
-- stream, the timeline) in `report`.
CREATE TABLE session_reports (
    id BIGSERIAL PRIMARY KEY,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at TIMESTAMPTZ NOT NULL,
    seconds DOUBLE PRECISION NOT NULL,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    guest_computer_id BIGINT REFERENCES computers(id) ON DELETE SET NULL,
    host_computer_id BIGINT REFERENCES computers(id) ON DELETE SET NULL,
    guest_name TEXT NOT NULL,
    host_name TEXT NOT NULL,
    app_version TEXT NOT NULL,
    -- the rendezvous session (connection_attempts.session), NULL for a share link
    session BIGINT,
    relayed BOOLEAN NOT NULL,
    bitrate_kbps INT NOT NULL,
    -- the first stream's
    codec TEXT,
    width INT,
    height INT,
    mbps_p50 REAL,
    fps_p50 REAL,
    latency_p50 REAL,
    latency_p95 REAL,
    rtt_p50 REAL NOT NULL,
    rtt_p95 REAL NOT NULL,
    -- every stream's
    frames_lost BIGINT NOT NULL,
    packets_lost BIGINT NOT NULL,
    keyframe_requests BIGINT NOT NULL,
    error TEXT,
    report JSONB NOT NULL
);

CREATE INDEX session_reports_started_at ON session_reports (started_at);
CREATE INDEX session_reports_guest ON session_reports (guest_computer_id, received_at);
