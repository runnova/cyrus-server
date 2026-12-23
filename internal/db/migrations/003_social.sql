ALTER TABLE sessions ADD COLUMN IF NOT EXISTS user_agent text NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS connections (
    id UUID PRIMARY KEY,
    requester_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN ('pending', 'accepted')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    accepted_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS connections_requester_idx ON connections (requester_id);
CREATE INDEX IF NOT EXISTS connections_target_idx ON connections (target_id);
CREATE UNIQUE INDEX IF NOT EXISTS connections_pair_idx
ON connections (least(requester_id, target_id), greatest(requester_id, target_id));

CREATE TABLE IF NOT EXISTS banned_emails (
    email TEXT PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS banned_usernames (
    username TEXT PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
