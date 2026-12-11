"""Local account creation."""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.errors import AppError
from backend.models import User
from backend.timeutil import utcnow
from security.passwords import hash_password

ROLES = {"employee", "security_admin"}


def create_user(db: Session, username: str, password: str, role: str) -> User:
    if role not in ROLES:
        raise AppError("unknown role")
    if db.scalars(select(User).where(User.username == username)).first() is not None:
        raise AppError("username already exists", 409)
    user = User(
        id=str(uuid.uuid4()),
        username=username,
        password_hash=hash_password(password),
        role=role,
        totp_enabled=False,
        is_active=True,
        failed_login_count=0,
        created_at=utcnow(),
    )
    db.add(user)
    db.commit()
    return user
