-- Organisations: accounts that share computers with each other. Any account can create one and
-- becomes its first owner.
CREATE TABLE organisations (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Owners manage the organisation and connect to its computers without the question; members
-- connect once the person at the computer's screen accepts.
CREATE TABLE organisation_members (
    organisation_id BIGINT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    user_id         BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role            TEXT NOT NULL CHECK (role IN ('owner', 'member')),
    added_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organisation_id, user_id)
);
CREATE INDEX organisation_members_user ON organisation_members (user_id);

-- Computers their owner shares with an organisation they belong to (unshared when they leave it).
CREATE TABLE computer_organisations (
    computer_id     BIGINT NOT NULL REFERENCES computers(id) ON DELETE CASCADE,
    organisation_id BIGINT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    added_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (computer_id, organisation_id)
);
CREATE INDEX computer_organisations_organisation ON computer_organisations (organisation_id);
