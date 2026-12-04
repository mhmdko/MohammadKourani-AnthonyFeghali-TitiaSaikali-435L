"""Check the schema dependencies of a running service."""
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from app.common.errors import error, success
from app.extensions import db

TABLES = {
    "users": ("users", "logs", "login_rate_limit"),
    "logs": ("users", "logs"),
    "notifications": ("users", "logs", "notifications"),
    "assets": ("users", "logs", "assets", "vulnerabilities"),
    "threats": ("users", "logs", "threats", "notifications"),
    "vulnerabilities": ("users", "logs", "assets", "vulnerabilities", "notifications"),
    "incidents": ("users", "logs", "assets", "incidents", "investigation_notes", "playbooks",
                  "response_actions", "notifications", "saved_investigations"),
    "reports": ("users", "logs", "assets", "threats", "vulnerabilities", "incidents", "playbooks"),
    "playbooks": ("users", "logs", "playbooks", "response_actions", "action_history",
                  "notifications", "workflow_alerts"),
}


def readiness(service=None):
    required = TABLES[service] if service else dict.fromkeys(t for tables in TABLES.values() for t in tables)
    try:
        for table in required:
            db.session.execute(text(f"SELECT 1 FROM {table} LIMIT 1"))
    except OperationalError:
        db.session.rollback()
        return error("Database dependency is unavailable", 503)
    return success("Database dependency is ready", {"service": service or "all"})
