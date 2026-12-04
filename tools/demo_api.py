"""Disposable loopback API for exercising error handlers from Postman."""
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

from flask import request
from sqlalchemy.exc import OperationalError


def install_fault_harness(app):
    """Deliberately register this hook only on the course demonstration server."""
    @app.before_request
    def simulate_database_failure():
        fault = request.headers.get("X-Lab-Fault")
        if not request.blueprint or fault not in {"unexpected", "readonly"}:
            return None
        with sqlite3.connect(":memory:") as db:
            db.execute("CREATE TABLE lab_probe (id INTEGER)")
            if fault == "readonly":
                db.execute("PRAGMA query_only = ON")
                statement = "INSERT INTO lab_probe VALUES (1)"
            else:
                statement = "SELECT * FROM missing_lab_table"
            try:
                db.execute(statement)
            except sqlite3.OperationalError as exc:
                raise OperationalError(statement, None, exc) from exc
        return None


def main():
    from app import create_app
    from app.config import Config
    from app.database_setup import prepare_database

    with TemporaryDirectory(prefix="eece435l-postman-") as folder:
        path = Path(folder) / "postman.db"
        prepare_database(path)
        with sqlite3.connect(path) as fixture:
            fixture.execute("UPDATE response_actions SET assigned_user_id=2 WHERE action_id=3")

        class DemoConfig(Config):
            DATABASE_PATH = path
            SQLALCHEMY_DATABASE_URI = f"sqlite:///{path.as_posix()}"

        application = create_app(DemoConfig)
        install_fault_harness(application)
        application.run(host="127.0.0.1", port=5090)


if __name__ == "__main__":
    main()
