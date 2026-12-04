BEGIN;
CREATE TABLE IF NOT EXISTS login_rate_limit (
  client_ip TEXT PRIMARY KEY NOT NULL,
  window_start INTEGER NOT NULL,
  attempts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_login_rate_expiry ON login_rate_limit(window_start);
CREATE INDEX IF NOT EXISTS ix_users_login_name ON users(lower(username));
CREATE INDEX IF NOT EXISTS ix_users_login_email ON users(lower(email));
CREATE INDEX IF NOT EXISTS ix_logs_severity_time ON logs(severity, timestamp DESC, log_id DESC);
CREATE INDEX IF NOT EXISTS ix_notifications_inbox_time
    ON notifications(user_id, creation_date DESC, notification_id DESC);
COMMIT;
