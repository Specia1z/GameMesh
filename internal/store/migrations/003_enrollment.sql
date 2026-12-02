CREATE TABLE IF NOT EXISTS relay_enrollment_tickets (
  jti text PRIMARY KEY,
  user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id text NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  room_id text NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
  expires_at timestamptz NOT NULL,
  redeemed_at timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS relay_enrollment_tickets_expiry_idx ON relay_enrollment_tickets(expires_at);

CREATE TABLE IF NOT EXISTS relay_enrollment_sessions (
  id text PRIMARY KEY,
  user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id text NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  room_id text NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  closed_at timestamptz,
  CHECK (expires_at > created_at)
);

CREATE UNIQUE INDEX IF NOT EXISTS relay_enrollment_sessions_one_active_idx
  ON relay_enrollment_sessions(device_id, room_id) WHERE closed_at IS NULL;
CREATE INDEX IF NOT EXISTS relay_enrollment_sessions_expiry_idx
  ON relay_enrollment_sessions(expires_at) WHERE closed_at IS NULL;
