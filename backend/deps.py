"""Request dependencies."""

from __future__ import annotations

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.errors import AppError
from backend.models import SessionToken, User
from backend.services.auth_service import session_from_token


def client_ip(request: Request) -> str:
    if request.client is None:
        return ""
    return request.client.host or ""


def bearer_token(request: Request) -> str:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="authentication required")
    token = header.split(" ", 1)[1].strip()
    if not token:
        raise HTTPException(status_code=401, detail="authentication required")
    return token


def get_context(token: str = Depends(bearer_token), db: Session = Depends(get_db)) -> tuple[User, SessionToken]:
    try:
        return session_from_token(db, token)
    except AppError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


def require_admin(context: tuple[User, SessionToken] = Depends(get_context)) -> tuple[User, SessionToken]:
    user, _session = context
    if user.role != "security_admin":
        raise HTTPException(status_code=403, detail="security administrator role required")
    return context
