"""Administrator aggregates computed from stored records."""

from __future__ import annotations

import csv
import math
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.models import Annotation, AuditLog, KekMeta, LoginEvent, StoredFile, User, WrappedDek
from backend.services.file_service import file_to_dict
from backend.services.policy_config import ensure_policy, policy_to_dict
from backend.timeutil import isoformat
from ml.login_risk import risk_model_status
from ml.sensitivity import sensitivity_model_status
from storage.runtime import get_router


def _counts(db: Session, column, predicate=None) -> dict:
    query = select(column, func.count()).group_by(column)
    if predicate is not None:
        query = query.where(predicate)
    return {str(key): int(value) for key, value in db.execute(query).all()}


def overview(db: Session) -> dict:
    return {
        "users": int(db.scalar(select(func.count()).select_from(User)) or 0),
        "files": int(db.scalar(select(func.count()).select_from(StoredFile)) or 0),
        "review_queue": int(
            db.scalar(select(func.count()).select_from(StoredFile).where(StoredFile.review_flagged.is_(True), StoredFile.human_verified.is_(False)))
            or 0
        ),
        "verified_annotations": int(db.scalar(select(func.count()).select_from(Annotation).where(Annotation.is_verified.is_(True))) or 0),
        "unverified_annotations": int(db.scalar(select(func.count()).select_from(Annotation).where(Annotation.is_verified.is_(False))) or 0),
        "audit_events": int(db.scalar(select(func.count()).select_from(AuditLog)) or 0),
        "login_events": int(db.scalar(select(func.count()).select_from(LoginEvent)) or 0),
        "active_kek_version": db.scalar(select(KekMeta.version).where(KekMeta.status == "active")),
        "storage_backends": _counts(db, StoredFile.storage_backend),
    }


def sensitivity(db: Session) -> dict:
    return {
        "files_by_effective_sensitivity": _counts(db, StoredFile.effective_sensitivity),
        "files_by_source": _counts(db, StoredFile.sensitivity_source),
        "files_flagged_for_review": int(
            db.scalar(select(func.count()).select_from(StoredFile).where(StoredFile.review_flagged.is_(True))) or 0
        ),
        "verified_annotations_by_label": _counts(db, Annotation.human_label, Annotation.is_verified.is_(True)),
        "suggestion_counts_are_not_ground_truth": _counts(db, Annotation.suggested_label),
        "model": sensitivity_model_status(),
    }


def risk(db: Session) -> dict:
    scores = [row for row in db.scalars(select(LoginEvent.risk_score).where(LoginEvent.risk_score.is_not(None))).all()]
    return {
        "login_events": int(db.scalar(select(func.count()).select_from(LoginEvent)) or 0),
        "successful_logins": int(db.scalar(select(func.count()).select_from(LoginEvent).where(LoginEvent.success.is_(True))) or 0),
        "mean_recorded_risk": None if not scores else float(sum(scores) / len(scores)),
        "by_source": _counts(db, LoginEvent.risk_source),
        "model": risk_model_status(),
        "note": "Login figures come from this application's login records. They are not a replay of the Zenodo dataset.",
    }


def review_queue(db: Session) -> list[dict]:
    rows = db.scalars(
        select(StoredFile)
        .where(StoredFile.review_flagged.is_(True), StoredFile.human_verified.is_(False))
        .order_by(StoredFile.created_at)
    ).all()
    return [file_to_dict(row) for row in rows]


def list_all_files(db: Session) -> list[dict]:
    return [file_to_dict(row) for row in db.scalars(select(StoredFile).order_by(StoredFile.created_at.desc())).all()]


def keys(db: Session) -> list[dict]:
    rows = []
    for meta in db.scalars(select(KekMeta).order_by(KekMeta.version)).all():
        rows.append(
            {
                "version": meta.version,
                "fingerprint": meta.fingerprint,
                "status": meta.status,
                "created_at": isoformat(meta.created_at),
                "retired_at": isoformat(meta.retired_at),
                "wrapped_dek_count": int(
                    db.scalar(select(func.count()).select_from(WrappedDek).where(WrappedDek.kek_version == meta.version)) or 0
                ),
            }
        )
    return rows


def storage(db: Session) -> dict:
    database = []
    for tier, backend, count, nbytes in db.execute(
        select(StoredFile.storage_tier, StoredFile.storage_backend, func.count(), func.sum(StoredFile.ciphertext_bytes)).group_by(
            StoredFile.storage_tier, StoredFile.storage_backend
        )
    ):
        database.append({"tier": tier, "backend": backend, "files": int(count), "ciphertext_bytes": int(nbytes or 0)})
    minio = {"reachable": False}
    router = get_router()
    if router.minio is not None:
        minio = router.minio.statistics()
    return {"database": database, "minio": minio, "fallback": "local_encrypted_fallback"}


def audit(db: Session, limit: int) -> list[dict]:
    rows = db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit)).all()
    return [
        {
            "id": row.id,
            "actor_id": row.actor_id,
            "action": row.action,
            "resource_type": row.resource_type,
            "resource_id": row.resource_id,
            "outcome": row.outcome,
            "detail": row.detail,
            "ip_address": row.ip_address,
            "latency_ms": row.latency_ms,
            "created_at": isoformat(row.created_at),
        }
        for row in rows
    ]


def _summary(values: list[float]) -> dict | None:
    if not values:
        return None
    ordered = sorted(values)

    def percentile(fraction: float) -> float:
        if len(ordered) == 1:
            return float(ordered[0])
        position = (len(ordered) - 1) * fraction
        low = math.floor(position)
        high = math.ceil(position)
        if low == high:
            return float(ordered[low])
        weight = position - low
        return float(ordered[low] * (1 - weight) + ordered[high] * weight)

    return {"n": len(ordered), "mean": float(sum(ordered) / len(ordered)), "p50": percentile(0.5), "p95": percentile(0.95)}


def performance(db: Session) -> dict:
    encrypt = [float(value) for value in db.scalars(select(StoredFile.encrypt_ms)).all() if value is not None]
    decrypt = [
        float(value)
        for value in db.scalars(select(AuditLog.latency_ms).where(AuditLog.action == "decrypt", AuditLog.outcome == "allow", AuditLog.latency_ms.is_not(None))).all()
    ]
    path = Path(get_settings().results_dir) / "benchmark_summary.csv"
    benchmark = None
    if path.is_file():
        with path.open(encoding="utf-8", newline="") as handle:
            benchmark = list(csv.DictReader(handle))
    return {
        "encryption_ms": _summary(encrypt),
        "authorized_decryption_ms": _summary(decrypt),
        "by_policy": _counts(db, StoredFile.policy_id),
        "benchmark_summary": benchmark,
        "note": "Encryption and decryption summaries are computed from files and audit events stored by this application. An absent benchmark file means the benchmark has not been run.",
    }


def policy(db: Session) -> dict:
    return policy_to_dict(ensure_policy(db))


def update_policy(db: Session, payload: dict) -> dict:
    row = ensure_policy(db)
    for field in (
        "aes_128_cost",
        "aes_256_cost",
        "tier_standard_cost",
        "tier_internal_cost",
        "tier_confidential_cost",
        "tier_restricted_cost",
        "mfa_cost",
        "review_cost",
        "entropy_threshold",
        "max_proba_threshold",
        "margin_threshold",
        "risk_mfa_threshold",
        "risk_elevated_threshold",
    ):
        setattr(row, field, float(payload[field]))
    row.cost_note = (
        "Operational cost estimates used to rank policies that already meet the mandatory floors. "
        "They are not measurements of encryption time."
    )
    from backend.timeutil import utcnow

    row.updated_at = utcnow()
    db.commit()
    return policy_to_dict(row)
