-- Allow lists: other accounts of this server that may connect to a computer. The person at the
-- computer's screen still accepts each of their sessions; its owner connects without asking.
CREATE TABLE computer_access (
    computer_id BIGINT NOT NULL REFERENCES computers(id) ON DELETE CASCADE,
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    added_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (computer_id, user_id)
);
CREATE INDEX computer_access_user ON computer_access (user_id);
