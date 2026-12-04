"""Independent SQLite fixture per test, using the same schema as deployment."""
import os
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("SECRET_KEY", "course-test-fixture-key-only-00000")
os.environ.setdefault("JWT_SECRET", "course-test-fixture-jwt-only-00000")

from app import create_app
from app.common.auth import create_token
from app.config import Config
from app.database_setup import prepare_database
from app.extensions import db
from app.services.users.models import User
from tools.demo_api import install_fault_harness


@pytest.fixture
def app(tmp_path):
    database = tmp_path / "security.db"
    prepare_database(database)

    class TestConfig(Config):
        TESTING = True
        DATABASE_PATH = database
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{database.as_posix()}"

    application = create_app(TestConfig)
    install_fault_harness(application)
    yield application
    with application.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def role_headers(app):
    with app.app_context():
        return {
            role: {"Authorization": "Bearer " + create_token(db.session.get(User, uid))}
            for role, uid in (("admin", 1), ("analyst", 2), ("employee", 3), ("auditor", 4))
        }


@pytest.fixture
def admin(role_headers):
    return role_headers["admin"]
