"""Relational metadata. Key bytes and file plaintext are not columns."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from backend.timeutil import utcnow


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    username: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(32))
    totp_wrapped: Mapped[str | None] = mapped_column(Text, nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SessionToken(Base):
    __tablename__ = "sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    mfa_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    user_agent: Mapped[str] = mapped_column(String(300), default="")
    ip_address: Mapped[str] = mapped_column(String(64), default="")
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    risk_source: Mapped[str | None] = mapped_column(String(64), nullable=True)
    risk_calibrated: Mapped[bool] = mapped_column(Boolean, default=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class KekMeta(Base):
    __tablename__ = "kek_metadata"

    version: Mapped[int] = mapped_column(Integer, primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class UsedNonce(Base):
    __tablename__ = "kek_nonces"
    __table_args__ = (UniqueConstraint("kek_version", "nonce", name="uq_kek_nonce"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kek_version: Mapped[int] = mapped_column(Integer, index=True)
    nonce: Mapped[str] = mapped_column(String(32))


class StoredFile(Base):
    __tablename__ = "files"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    owner_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    filename: Mapped[str] = mapped_column(String(180))
    content_type: Mapped[str] = mapped_column(String(120))
    plaintext_bytes: Mapped[int] = mapped_column(Integer)
    ciphertext_bytes: Mapped[int] = mapped_column(Integer)
    storage_backend: Mapped[str] = mapped_column(String(40))
    storage_tier: Mapped[str] = mapped_column(String(32))
    object_key: Mapped[str] = mapped_column(String(80), unique=True)
    predicted_label: Mapped[str | None] = mapped_column(String(32), nullable=True)
    effective_sensitivity: Mapped[str] = mapped_column(String(32))
    sensitivity_source: Mapped[str] = mapped_column(String(40))
    probabilities_calibrated: Mapped[bool] = mapped_column(Boolean, default=False)
    max_probability: Mapped[float | None] = mapped_column(Float, nullable=True)
    uncertainty_entropy: Mapped[float | None] = mapped_column(Float, nullable=True)
    uncertainty_margin: Mapped[float | None] = mapped_column(Float, nullable=True)
    uncertain: Mapped[bool] = mapped_column(Boolean, default=True)
    review_flagged: Mapped[bool] = mapped_column(Boolean, default=False)
    human_label: Mapped[str | None] = mapped_column(String(32), nullable=True)
    human_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    needs_reprotect: Mapped[bool] = mapped_column(Boolean, default=False)
    policy_id: Mapped[str] = mapped_column(String(64))
    aes_bits: Mapped[int] = mapped_column(Integer)
    require_mfa: Mapped[bool] = mapped_column(Boolean, default=False)
    share_scope: Mapped[str] = mapped_column(String(16))
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    risk_source: Mapped[str | None] = mapped_column(String(64), nullable=True)
    explanation_json: Mapped[str] = mapped_column(Text)
    content_nonce: Mapped[str] = mapped_column(String(32))
    dek_id: Mapped[str] = mapped_column(String(36))
    encrypt_ms: Mapped[float] = mapped_column(Float)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class WrappedDek(Base):
    __tablename__ = "wrapped_deks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    file_id: Mapped[str] = mapped_column(ForeignKey("files.id"), unique=True, index=True)
    kek_version: Mapped[int] = mapped_column(Integer, index=True)
    algorithm: Mapped[str] = mapped_column(String(32))
    dek_bits: Mapped[int] = mapped_column(Integer)
    wrapped_dek: Mapped[str] = mapped_column(Text)
    wrap_nonce: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class FileGrant(Base):
    __tablename__ = "file_grants"
    __table_args__ = (UniqueConstraint("file_id", "grantee_id", name="uq_file_grantee"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    file_id: Mapped[str] = mapped_column(ForeignKey("files.id"), index=True)
    grantee_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    permission: Mapped[str] = mapped_column(String(16), default="read")
    granted_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    actor_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    action: Mapped[str] = mapped_column(String(64), index=True)
    resource_type: Mapped[str] = mapped_column(String(32))
    resource_id: Mapped[str] = mapped_column(String(64), default="")
    outcome: Mapped[str] = mapped_column(String(16))
    detail: Mapped[str] = mapped_column(String(500), default="")
    ip_address: Mapped[str] = mapped_column(String(64), default="")
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class Annotation(Base):
    __tablename__ = "annotations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    message_id: Mapped[str] = mapped_column(String(300), unique=True, index=True)
    subject: Mapped[str] = mapped_column(Text, default="")
    body_clean: Mapped[str] = mapped_column(Text)
    suggested_label: Mapped[str] = mapped_column(String(32))
    suggestion_source: Mapped[str] = mapped_column(String(32), default="rule_prototype")
    suggestion_reason: Mapped[str] = mapped_column(Text, default="")
    near_duplicate_of: Mapped[str] = mapped_column(String(300), default="")
    human_label: Mapped[str | None] = mapped_column(String(32), nullable=True)
    is_verified: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    verified_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class LoginEvent(Base):
    __tablename__ = "login_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    username_attempted: Mapped[str] = mapped_column(String(32), default="")
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    success: Mapped[bool] = mapped_column(Boolean, default=False)
    ip_address: Mapped[str] = mapped_column(String(64), default="")
    user_agent: Mapped[str] = mapped_column(String(300), default="")
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    risk_source: Mapped[str | None] = mapped_column(String(64), nullable=True)
    risk_calibrated: Mapped[bool] = mapped_column(Boolean, default=False)


class PolicyConfig(Base):
    __tablename__ = "policy_config"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    aes_128_cost: Mapped[float] = mapped_column(Float)
    aes_256_cost: Mapped[float] = mapped_column(Float)
    tier_standard_cost: Mapped[float] = mapped_column(Float)
    tier_internal_cost: Mapped[float] = mapped_column(Float)
    tier_confidential_cost: Mapped[float] = mapped_column(Float)
    tier_restricted_cost: Mapped[float] = mapped_column(Float)
    mfa_cost: Mapped[float] = mapped_column(Float)
    review_cost: Mapped[float] = mapped_column(Float)
    entropy_threshold: Mapped[float] = mapped_column(Float)
    max_proba_threshold: Mapped[float] = mapped_column(Float)
    margin_threshold: Mapped[float] = mapped_column(Float)
    risk_mfa_threshold: Mapped[float] = mapped_column(Float)
    risk_elevated_threshold: Mapped[float] = mapped_column(Float)
    cost_note: Mapped[str] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
