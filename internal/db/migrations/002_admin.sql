ALTER TABLE sessions ADD COLUMN IF NOT EXISTS ip text NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS created_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE users ADD COLUMN IF NOT EXISTS banned_at timestamptz;
ALTER TABLE users ADD COLUMN IF NOT EXISTS register_ip text NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS ip_bans (
	ip text PRIMARY KEY,
	reason text NOT NULL DEFAULT '',
	created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS sessions_ip_idx ON sessions (ip);
CREATE INDEX IF NOT EXISTS sessions_user_id_idx ON sessions (user_id);
