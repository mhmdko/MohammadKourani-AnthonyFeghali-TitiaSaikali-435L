"""Run deterministic local demonstrations outside Docker or Postman."""
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from contextlib import closing
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "course-evidence-flask-only-00000")
os.environ.setdefault("JWT_SECRET", "course-evidence-jwt-only-0000000")

from app import create_app
from app.config import Config, _require
from app.database_setup import prepare_database
from app.extensions import db


def record(client, method, url, **options):
    response = client.open(url, method=method, **options)
    print(method, url, "->", response.status_code, response.json["message"])
    if "Retry-After" in response.headers:
        print("Retry-After:", response.headers["Retry-After"])
    return response


def main():
    with TemporaryDirectory() as folder:
        path = Path(folder) / "enhancements.db"
        prepare_database(path)

        class DemoConfig(Config):
            DATABASE_PATH = path
            SQLALCHEMY_DATABASE_URI = f"sqlite:///{path.as_posix()}"
            LOGIN_RATE_LIMIT = 2
            LOGIN_RATE_WINDOW_SECONDS = 60

        app = create_app(DemoConfig)
        client = app.test_client()
        print("\n=== Users | Throttling ===")
        print("Fixed window: 2 attempts in 60 seconds")
        with patch("app.services.users.rate_limit.time", return_value=120):
            codes = [record(client, "POST", "/users/login", json={"username": "admin", "password": "invalid"}).status_code
                     for _ in range(3)]
            assert codes == [401, 401, 429]
        with patch("app.services.users.rate_limit.time", return_value=180):
            assert record(client, "POST", "/users/login", json={"username": "admin", "password": "invalid"}).status_code == 401

        print("\n=== Vulnerabilities | Signing key file replacement ===")
        key = Path(folder) / "jwt_key"
        key.write_text("a" * 40)
        with patch.dict(os.environ, {"JWT_SECRET": "", "JWT_SECRET_FILE": str(key)}):
            app.config["JWT_SECRET"] = _require("JWT_SECRET")
            with patch("app.services.users.rate_limit.time", return_value=240):
                auth_response = record(client, "POST", "/users/login", json={"username": "admin", "password": "Admin@1234"})
                token = auth_response.json["data"]["token"]
                assert record(client, "GET", "/vulnerabilities", headers={"Authorization": "Bearer " + token}).status_code == 200
                key.write_text("b" * 40)
                app.config["JWT_SECRET"] = _require("JWT_SECRET")
                print("Signing key file replaced and reloaded")
                assert record(client, "GET", "/vulnerabilities", headers={"Authorization": "Bearer " + token}).status_code == 401
                auth_response = record(client, "POST", "/users/login", json={"username": "admin", "password": "Admin@1234"})
                replacement = auth_response.json["data"]["token"]
                assert record(client, "GET", "/vulnerabilities", headers={"Authorization": "Bearer " + replacement}).status_code == 200

        print("\n=== Threats | Feed dependency down ===")
        app.config["THREAT_FEED_URL"] = "http://127.0.0.1:1/fixture"
        assert record(client, "GET", "/threats/feed/lookup?type=Domain&value=training-indicator.example",
                      headers={"Authorization": "Bearer " + replacement}).status_code == 503

        print("\n=== Logs | Readiness states ===")
        assert record(client, "GET", "/logs/readyz").status_code == 200
        with app.app_context():
            db.session.remove()
            db.engine.dispose()
        with closing(sqlite3.connect(path)) as db_file:
            db_file.execute("ALTER TABLE logs RENAME TO offline_logs")
            db_file.commit()
        print("Audit table renamed in this disposable fixture to simulate unavailable schema")
        assert record(client, "GET", "/").status_code == 200
        assert record(client, "GET", "/logs/readyz").status_code == 503
        with app.app_context():
            db.session.remove()
            db.engine.dispose()

        with closing(sqlite3.connect(path)) as db_file:
            db_file.execute("ALTER TABLE offline_logs RENAME TO logs")
            db_file.commit()

        print("\n=== Assets | Compound query plan ===")
        query = "EXPLAIN QUERY PLAN SELECT asset_id FROM assets WHERE criticality='Critical' AND status='Active'"
        with closing(sqlite3.connect(path)) as db_file:
            db_file.execute("DROP INDEX ix_assets_criticality_status")
        with closing(sqlite3.connect(path)) as db_file:
            print("Without index:", db_file.execute(query).fetchall())
        prepare_database(path)
        with closing(sqlite3.connect(path)) as db_file:
            print("With index:", db_file.execute(query).fetchall())


if __name__ == "__main__":
    main()
