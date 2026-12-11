"""Audit rows. Details must stay free of keys, passwords, tokens, and file contents."""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.models import AuditLog
from backend.timeutil import utcnow


def add_audit(
    db: Session,
    *,
    actor_id: str | None,
    action: str,
    resource_type: str,
    resource_id: str = "",
    outcome: str,
    detail: str = "",
    ip_address: str = "",
    latency_ms: float | None = None,
    commit: bool = True,
) -> None:
    db.add(
        AuditLog(
            actor_id=actor_id,
            action=action[:64],
            resource_type=resource_type[:32],
            resource_id=(resource_id or "")[:64],
            outcome=outcome[:16],
            detail=(detail or "")[:500],
            ip_address=(ip_address or "")[:64],
            latency_ms=latency_ms,
            created_at=utcnow(),
        )
    )
    if commit:
        db.commit()
