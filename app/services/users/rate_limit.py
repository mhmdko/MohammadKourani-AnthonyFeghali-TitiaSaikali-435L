"""SQLite-backed fixed-window login throttling shared by service replicas."""
from time import time

from flask import current_app, request
from sqlalchemy import text

from app.common.errors import ApiError
from app.extensions import db


def enforce_login_rate():
    limit = current_app.config.get("LOGIN_RATE_LIMIT", 20)
    seconds = current_app.config.get("LOGIN_RATE_WINDOW_SECONDS", 60)
    now = int(time())
    start = now - now % seconds
    ip = request.remote_addr or "unknown"
    db.session.execute(text("DELETE FROM login_rate_limit WHERE window_start < :start"), {"start": start})
    count = db.session.execute(text("""
        INSERT INTO login_rate_limit (client_ip, window_start, attempts) VALUES (:ip, :start, 1)
        ON CONFLICT(client_ip) DO UPDATE SET attempts = attempts + 1
        WHERE attempts < :limit
        RETURNING attempts
        """), {"ip": ip, "start": start, "limit": limit}).scalar()
    db.session.commit()
    if count is None:
        raise ApiError("Login rate limit exceeded. Retry later.", 429,
                       {"Retry-After": str(start + seconds - now)})
