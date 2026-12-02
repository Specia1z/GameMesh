-- Existing room membership assigns one virtual IP per user, so only one
-- active endpoint per user-room is safe until distinct device IP allocation.
UPDATE relay_enrollment_sessions s
SET closed_at=now()
WHERE s.closed_at IS NULL
  AND EXISTS (
    SELECT 1 FROM relay_enrollment_sessions older
    WHERE older.user_id=s.user_id AND older.room_id=s.room_id
      AND older.closed_at IS NULL
      AND (older.created_at<s.created_at OR (older.created_at=s.created_at AND older.id<s.id))
  );

DROP INDEX IF EXISTS relay_enrollment_sessions_one_active_idx;
CREATE UNIQUE INDEX IF NOT EXISTS relay_enrollment_sessions_one_user_room_idx
  ON relay_enrollment_sessions(user_id,room_id) WHERE closed_at IS NULL;

ALTER TABLE relay_enrollment_sessions ADD COLUMN IF NOT EXISTS packet_key bytea;

-- Pre-frame enrollment sessions have no protected packet key and must renew.
UPDATE relay_enrollment_sessions SET closed_at=COALESCE(closed_at,now())
WHERE closed_at IS NULL AND packet_key IS NULL;
