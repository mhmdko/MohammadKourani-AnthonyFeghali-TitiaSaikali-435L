BEGIN;
CREATE INDEX IF NOT EXISTS ix_incidents_recent ON incidents(created_date DESC, incident_id DESC);
CREATE TABLE IF NOT EXISTS saved_investigations (
  user_id INTEGER NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  incident_id INTEGER NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
  PRIMARY KEY (user_id, incident_id)
);
CREATE TABLE IF NOT EXISTS workflow_alerts (
  action_id INTEGER PRIMARY KEY REFERENCES response_actions(action_id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
COMMIT;
