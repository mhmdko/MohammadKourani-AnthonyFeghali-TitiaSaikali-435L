"""Initialize a fresh database or apply additive Sprint II schema changes."""
import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[1]


def prepare_database(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    scripts = sorted((ROOT / "database").glob("*.sql"))
    if path.exists():
        with closing(sqlite3.connect(path)) as database:
            database.execute("PRAGMA foreign_keys = ON")
            for script in scripts:
                if script.name[:2] >= "04":
                    database.executescript(script.read_text(encoding="utf-8"))
            database.execute("PRAGMA journal_mode = WAL")
        print("Existing database migrated.")
        return

    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix="database-")
    os.close(fd)
    try:
        with closing(sqlite3.connect(temporary)) as database:
            database.execute("PRAGMA foreign_keys = ON")
            for script in scripts:
                database.executescript(script.read_text(encoding="utf-8"))
        os.replace(temporary, path)
        with closing(sqlite3.connect(path)) as database:
            database.execute("PRAGMA journal_mode = WAL")
        print("Database initialized from the course fixtures.")
    finally:
        Path(temporary).unlink(missing_ok=True)


if __name__ == "__main__":
    load_dotenv(ROOT / ".env")
    prepare_database(ROOT / os.getenv("DATABASE_PATH", "instance/security.db"))
