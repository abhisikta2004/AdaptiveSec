"""Authentication and activity routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.deps import client_ip, get_context
from backend.models import AuditLog, LoginEvent, User
from backend.schemas import LoginIn, OtpIn, RegisterIn
from backend.services.auth_service import enable_totp, login, logout, register_employee, setup_totp, step_up
from backend.timeutil import isoformat

router = APIRouter()


def _public_user(user: User, mfa_verified: bool, risk_score, risk_source, risk_calibrated) -> dict:
    return {
        "id": user.id,
        "username": user.username,
        "role": user.role,
        "totp_enabled": user.totp_enabled,
        "mfa_verified": mfa_verified,
        "risk_score": risk_score,
        "risk_source": risk_source,
        "risk_calibrated": risk_calibrated,
    }


@router.post("/auth/register")
def register(payload: RegisterIn, request: Request, db: Session = Depends(get_db)):
    user = register_employee(db, payload.username, payload.password, client_ip(request))
    return {"id": user.id, "username": user.username, "role": user.role}


@router.post("/auth/login")
def login_route(payload: LoginIn, request: Request, db: Session = Depends(get_db)):
    return login(db, payload.username, payload.password, payload.otp, client_ip(request), request.headers.get("user-agent", ""))


@router.post("/auth/logout")
def logout_route(request: Request, context=Depends(get_context), db: Session = Depends(get_db)):
    logout(db, request.headers.get("authorization", "").split(" ", 1)[1], client_ip(request))
    return {"status": "logged_out"}


@router.get("/auth/me")
def me(context=Depends(get_context)):
    user, session = context
    return _public_user(user, session.mfa_verified, session.risk_score, session.risk_source, session.risk_calibrated)


@router.post("/auth/totp/setup")
def totp_setup(context=Depends(get_context), db: Session = Depends(get_db)):
    user, _session = context
    return setup_totp(db, user)


@router.post("/auth/totp/enable")
def totp_enable(payload: OtpIn, request: Request, context=Depends(get_context), db: Session = Depends(get_db)):
    user, session = context
    return enable_totp(db, user, session, payload.otp, client_ip(request))


@router.post("/auth/totp/step-up")
def totp_step_up(payload: OtpIn, request: Request, context=Depends(get_context), db: Session = Depends(get_db)):
    user, session = context
    return step_up(db, user, session, payload.otp, client_ip(request))


@router.get("/activity")
def activity(context=Depends(get_context), db: Session = Depends(get_db)):
    user, _session = context
    audits = db.scalars(select(AuditLog).where(AuditLog.actor_id == user.id).order_by(AuditLog.created_at.desc()).limit(200)).all()
    logins = db.scalars(select(LoginEvent).where(LoginEvent.user_id == user.id).order_by(LoginEvent.timestamp.desc()).limit(200)).all()
    return {
        "audit": [
            {
                "action": row.action,
                "resource_type": row.resource_type,
                "resource_id": row.resource_id,
                "outcome": row.outcome,
                "detail": row.detail,
                "latency_ms": row.latency_ms,
                "created_at": isoformat(row.created_at),
            }
            for row in audits
        ],
        "logins": [
            {
                "success": row.success,
                "risk_score": row.risk_score,
                "risk_source": row.risk_source,
                "risk_calibrated": row.risk_calibrated,
                "ip_address": row.ip_address,
                "created_at": isoformat(row.timestamp),
            }
            for row in logins
        ],
    }
