"""
Configuration loaded from the .env file.

Secrets (SECRET_KEY, JWT_SECRET) are never written in the code. They live in
.env, which Git ignores, so they cannot leak to GitHub.

Author: Mohammad Kourani
"""
import os
from pathlib import Path

from dotenv import load_dotenv

PROJECT_DIR = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_DIR / ".env")


def _require(name):
    """Read a required setting from the environment, or stop with a clear message."""
    filename = os.getenv(f"{name}_FILE")
    value = os.getenv(name)
    if filename:
        if value:
            raise RuntimeError(f"Set only one of {name} and {name}_FILE")
        value = Path(filename).read_text(encoding="utf-8").strip()
        if len(value) < 32:
            raise RuntimeError(f"{name}_FILE must contain at least 32 characters")
    if not value:
        raise RuntimeError(
            f"Missing setting '{name}'. Copy .env.example to .env and fill it in."
        )
    return value


class Config:
    THREAT_FEED_URL = os.getenv("THREAT_FEED_URL")
    SECRET_KEY = _require("SECRET_KEY")
    JWT_SECRET = _require("JWT_SECRET")
    LOGIN_RATE_LIMIT = int(os.getenv("LOGIN_RATE_LIMIT", "20"))
    LOGIN_RATE_WINDOW_SECONDS = int(os.getenv("LOGIN_RATE_WINDOW_SECONDS", "60"))
    if min(LOGIN_RATE_LIMIT, LOGIN_RATE_WINDOW_SECONDS) < 1:
        raise ValueError("Login throttling settings must be positive integers")
    TOKEN_EXPIRY_HOURS = int(os.getenv("TOKEN_EXPIRY_HOURS", "8"))

    DATABASE_PATH = PROJECT_DIR / os.getenv("DATABASE_PATH", "instance/security.db")
    SQLALCHEMY_DATABASE_URI = f"sqlite:///{DATABASE_PATH.as_posix()}"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
