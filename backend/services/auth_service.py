"""Password login, sessions, and optional TOTP."""

from __future__ import annotations

import hashlib
import json
import secrets
import uuid
from datetime import timedelta

import pyotp
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.errors import AppError
from backend.models import LoginEvent, SessionToken, User
from backend.services.audit import add_audit
from backend.services.keys import totp_aad, unwrap_plaintext, wrap_plaintext
from backend.timeutil import as_utc, isoformat, utcnow
from ml.login_risk import score_local_login
from security.passwords import hash_password, verify_password

_DUMMY_HASH: str | None = None


def _dummy_hash() -> str:
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password("dummy-password-value")
    return _DUMMY_HASH


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _past_events(db: Session, user_id: str) -> list[dict]:
    rows = db.scalars(select(LoginEvent).where(LoginEvent.user_id == user_id).order_by(LoginEvent.timestamp)).all()
    return [
        {"timestamp": as_utc(row.timestamp).timestamp(), "success": row.success, "user_agent": row.user_agent}
        for row in rows
        if as_utc(row.timestamp) is not None
    ]


def _record_login(db: Session, **kwargs) -> None:
    db.add(LoginEvent(**kwargs, timestamp=utcnow()))


def register_employee(db: Session, username: str, password: str, ip_address: str) -> User:
    from backend.services.users import create_user

    user = create_user(db, username, password, "employee")
    add_audit(db, actor_id=user.id, action="register", resource_type="user", resource_id=user.id, outcome="allow", ip_address=ip_address)
    return user


def login(db: Session, username: str, password: str, otp: str | None, ip_address: str, user_agent: str) -> dict:
    settings = get_settings()
    user = db.scalars(select(User).where(User.username == username)).first()
    if user is None or not user.is_active:
        verify_password(_dummy_hash(), password)
        _record_login(db, user_id=None, username_attempted=username[:32], success=False, ip_address=ip_address[:64], user_agent=user_agent[:300], risk_score=None, risk_source=None, risk_calibrated=False)
        add_audit(db, actor_id=None, action="login", resource_type="session", outcome="deny", detail="rejected login", ip_address=ip_address)
        raise AppError("invalid username or password", 401)
    locked = as_utc(user.locked_until)
    if locked is not None and locked > utcnow():
        add_audit(db, actor_id=user.id, action="login", resource_type="session", outcome="deny", detail="account locked", ip_address=ip_address)
        raise AppError("account temporarily locked", 423)
    if not verify_password(user.password_hash, password):
        user.failed_login_count += 1
        if user.failed_login_count >= settings.login_lockout_threshold:
            user.locked_until = utcnow() + timedelta(minutes=settings.login_lockout_minutes)
        _record_login(db, user_id=user.id, username_attempted=username[:32], success=False, ip_address=ip_address[:64], user_agent=user_agent[:300], risk_score=None, risk_source=None, risk_calibrated=False)
        add_audit(db, actor_id=user.id, action="login", resource_type="session", outcome="deny", detail="rejected login", ip_address=ip_address)
        raise AppError("invalid username or password", 401)
    mfa_verified = False
    if user.totp_enabled:
        if not otp:
            add_audit(db, actor_id=user.id, action="login", resource_type="session", outcome="deny", detail="mfa code required", ip_address=ip_address)
            raise AppError("mfa code required", 401)
        if not _otp_matches(db, user, otp):
            user.failed_login_count += 1
            add_audit(db, actor_id=user.id, action="login", resource_type="session", outcome="deny", detail="rejected mfa code", ip_address=ip_address)
            raise AppError("invalid authentication code", 401)
        mfa_verified = True
    now = utcnow()
    risk = score_local_login(_past_events(db, user.id), timestamp=now.timestamp(), success=True, user_agent=user_agent)
    user.failed_login_count = 0
    user.locked_until = None
    raw = secrets.token_urlsafe(32)
    session = SessionToken(
        id=str(uuid.uuid4()),
        user_id=user.id,
        token_hash=_token_hash(raw),
        mfa_verified=mfa_verified,
        created_at=now,
        expires_at=now + timedelta(hours=settings.session_hours),
        user_agent=user_agent[:300],
        ip_address=ip_address[:64],
        risk_score=float(risk["score"]),
        risk_source=risk["source"],
        risk_calibrated=bool(risk["calibrated"]),
        revoked=False,
    )
    db.add(session)
    _record_login(
        db,
        user_id=user.id,
        username_attempted=username[:32],
        success=True,
        ip_address=ip_address[:64],
        user_agent=user_agent[:300],
        risk_score=float(risk["score"]),
        risk_source=risk["source"],
        risk_calibrated=bool(risk["calibrated"]),
    )
    add_audit(db, actor_id=user.id, action="login", resource_type="session", resource_id=session.id, outcome="allow", ip_address=ip_address)
    return {"token": raw, "token_type": "bearer", "expires_at": isoformat(session.expires_at), "role": user.role, "mfa_verified": mfa_verified, "risk": risk}


def _otp_matches(db: Session, user: User, otp: str) -> bool:
    if not user.totp_wrapped:
        return False
    secret = unwrap_plaintext(db, json.loads(user.totp_wrapped), totp_aad(user.id))
    try:
        text = secret.decode()
        return bool(pyotp.TOTP(text).verify(otp.strip(), valid_window=1))
    finally:
        del secret


def session_from_token(db: Session, token: str) -> tuple[User, SessionToken]:
    if not token:
        raise AppError("authentication required", 401)
    row = db.scalars(select(SessionToken).where(SessionToken.token_hash == _token_hash(token), SessionToken.revoked.is_(False))).first()
    if row is None:
        raise AppError("authentication required", 401)
    expires = as_utc(row.expires_at)
    if expires is None or expires <= utcnow():
        row.revoked = True
        db.commit()
        raise AppError("authentication required", 401)
    user = db.get(User, row.user_id)
    if user is None or not user.is_active:
        raise AppError("authentication required", 401)
    return user, row


def logout(db: Session, token: str, ip_address: str) -> None:
    try:
        user, row = session_from_token(db, token)
    except AppError:
        return
    row.revoked = True
    add_audit(db, actor_id=user.id, action="logout", resource_type="session", resource_id=row.id, outcome="allow", ip_address=ip_address)


def setup_totp(db: Session, user: User) -> dict:
    if user.totp_enabled:
        raise AppError("MFA is already enabled", 400)
    secret = pyotp.random_base32()
    user.totp_wrapped = json.dumps(wrap_plaintext(db, secret.encode(), totp_aad(user.id)))
    user.totp_enabled = False
    db.commit()
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.username, issuer_name="AdaptiveSec")
    return {"secret": secret, "provisioning_uri": uri, "enabled": False}


def enable_totp(db: Session, user: User, session: SessionToken, otp: str, ip_address: str) -> dict:
    if not user.totp_wrapped:
        raise AppError("call totp setup first", 400)
    if not _otp_matches(db, user, otp):
        add_audit(db, actor_id=user.id, action="totp_enable", resource_type="user", resource_id=user.id, outcome="deny", detail="rejected mfa code", ip_address=ip_address)
        raise AppError("invalid authentication code", 401)
    user.totp_enabled = True
    session.mfa_verified = True
    add_audit(db, actor_id=user.id, action="totp_enable", resource_type="user", resource_id=user.id, outcome="allow", ip_address=ip_address)
    return {"enabled": True, "mfa_verified": True}


def step_up(db: Session, user: User, session: SessionToken, otp: str, ip_address: str) -> dict:
    if not user.totp_enabled:
        raise AppError("MFA is not enabled", 400)
    if not _otp_matches(db, user, otp):
        add_audit(db, actor_id=user.id, action="totp_step_up", resource_type="session", resource_id=session.id, outcome="deny", detail="rejected mfa code", ip_address=ip_address)
        raise AppError("invalid authentication code", 401)
    session.mfa_verified = True
    add_audit(db, actor_id=user.id, action="totp_step_up", resource_type="session", resource_id=session.id, outcome="allow", ip_address=ip_address)
    return {"mfa_verified": True}
