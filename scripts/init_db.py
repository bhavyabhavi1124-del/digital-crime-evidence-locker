"""Initialize or migrate the SQLite database schema and verify SQLite PRAGMAs."""

import os
from pathlib import Path
import sys

from dotenv import load_dotenv
from flask_migrate import stamp, upgrade
from sqlalchemy import inspect, text

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

load_dotenv(PROJECT_ROOT / ".env")

from app import create_app  # noqa: E402
from app.extensions import db  # noqa: E402


def init_database() -> None:
    env_name = os.environ.get("FLASK_ENV", "development")
    app = create_app(env_name)
    migrations_dir = str(PROJECT_ROOT / "migrations")
    with app.app_context():
        inspector = inspect(db.engine)
        if not inspector.has_table("alembic_version") and inspector.has_table("cases"):
            db.create_all()
            stamp(directory=migrations_dir, revision="head")
        else:
            upgrade(directory=migrations_dir)

        fk_status = db.session.execute(text("PRAGMA foreign_keys;")).scalar()
        journal_mode = db.session.execute(text("PRAGMA journal_mode;")).scalar()
        print(
            f"Database initialized ({app.config['SQLALCHEMY_DATABASE_URI']}). "
            f"foreign_keys={fk_status}, journal_mode={journal_mode}"
        )


if __name__ == "__main__":
    init_database()
