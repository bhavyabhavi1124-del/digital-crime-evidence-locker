"""Bootstrap a System Administrator account via CLI without hardcoded credentials."""

import argparse
import getpass
import os
from pathlib import Path
import sys

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

load_dotenv(PROJECT_ROOT / ".env")

from app import create_app  # noqa: E402
from app.extensions import db  # noqa: E402
from app.models.user import ROLE_ADMIN, User  # noqa: E402
from app.security.validators import validate_password_strength  # noqa: E402
from app.services.audit_service import record_audit  # noqa: E402


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Create an initial System Administrator account."
    )
    parser.add_argument("--username", required=False, help="Admin username")
    parser.add_argument("--email", required=False, help="Admin email address")
    parser.add_argument("--full-name", required=False, help="Admin full name")
    parser.add_argument("--badge-id", required=False, help="Staff or badge ID")
    parser.add_argument(
        "--password",
        required=False,
        help="Admin password (if omitted, reads ADMIN_INIT_PASSWORD or prompts securely)",
    )
    return parser.parse_args()


def create_admin_user() -> int:
    args = parse_args()

    username = (args.username or input("Admin username: ")).strip()
    email = (args.email or input("Admin email: ")).strip()
    full_name = (args.full_name or input("Full name: ")).strip()
    badge_id = (args.badge_id or input("Badge / Staff ID: ")).strip()

    password = args.password or os.environ.get("ADMIN_INIT_PASSWORD")
    if not password:
        password = getpass.getpass("Password: ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("Error: Passwords do not match.", file=sys.stderr)
            return 1

    if not all([username, email, full_name, badge_id, password]):
        print("Error: All administrator fields are required.", file=sys.stderr)
        return 1

    policy_errors = validate_password_strength(password)
    if policy_errors:
        print("Password policy errors:", file=sys.stderr)
        for err in policy_errors:
            print(f" - {err}", file=sys.stderr)
        return 1

    env_name = os.environ.get("FLASK_ENV", "development")
    app = create_app(env_name)
    with app.app_context():
        db.create_all()

        existing = User.query.filter(
            (User.username == username)
            | (User.email == email)
            | (User.badge_or_staff_id == badge_id)
        ).first()
        if existing is not None:
            print(
                "Error: A user with that username, email, or badge/staff ID already exists.",
                file=sys.stderr,
            )
            return 1

        admin = User(
            username=username,
            email=email,
            full_name=full_name,
            badge_or_staff_id=badge_id,
            role=ROLE_ADMIN,
            is_active=True,
        )
        admin.set_password(password)
        db.session.add(admin)
        db.session.flush()

        record_audit(
            action="ADMIN_BOOTSTRAPPED",
            outcome="SUCCESS",
            user=admin,
            target_type="USER",
            target_id=str(admin.id),
            details="System Administrator account created via CLI setup script.",
        )
        db.session.commit()
        print(f"System Administrator '{admin.username}' created (id={admin.id}).")
        return 0


if __name__ == "__main__":
    raise SystemExit(create_admin_user())
