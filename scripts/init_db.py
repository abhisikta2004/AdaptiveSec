"""Create the database and the two local accounts."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.bootstrap import initialize
from backend.config import get_settings
from backend.database import session_scope
from backend.errors import AppError
from backend.services.users import create_user
from sqlalchemy import select
from backend.models import User


def _require_password(value: str, label: str) -> str:
    if len(value) < 12 or value.startswith("replace-with"):
        raise SystemExit(f"Set {label} to a password of at least 12 characters before init.")
    return value


def main() -> None:
    initialize()
    settings = get_settings()
    admin_password = _require_password(settings.admin_password, "ADAPTIVESEC_ADMIN_PASSWORD")
    employee_password = _require_password(settings.employee_password, "ADAPTIVESEC_EMPLOYEE_PASSWORD")
    if settings.admin_username == settings.employee_username:
        raise SystemExit("Admin and employee usernames must be different.")
    with session_scope() as db:
        for username, password, role in (
            (settings.admin_username, admin_password, "security_admin"),
            (settings.employee_username, employee_password, "employee"),
        ):
            existing = db.scalars(select(User).where(User.username == username)).first()
            if existing is None:
                try:
                    create_user(db, username, password, role)
                except AppError as exc:
                    raise SystemExit(exc.detail) from exc
                print(f"created {role} account {username}")
            else:
                print(f"account already exists: {username}")


if __name__ == "__main__":
    main()
