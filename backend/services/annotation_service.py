"""Import and human verification for sensitivity annotations.

A suggested label is never copied into the verified label unless the caller
explicitly accepts rows that already have both human_label and is_verified.
"""

from __future__ import annotations

import uuid

import pandas as pd
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.errors import AppError
from backend.models import Annotation
from backend.timeutil import isoformat, utcnow
from ml.sensitivity_model import parse_verified
from ml.sensitivity_rules import apply_rules
from security.policy import SENSITIVITY_LEVELS


def _text(value) -> str:
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return ""
    return str(value)


TRAINING_COLUMNS = (
    "message_id",
    "subject",
    "body_clean",
    "human_label",
    "is_verified",
    "near_duplicate_of",
    "suggested_label",
)
_UNVERIFIED_STATUS = {"unverified", "needs review", "suggested", "provisional"}
_VERIFIED_STATUS = {"verified", "human_verified", "human-verified"}


def normalize_annotation_frame(frame: pd.DataFrame) -> pd.DataFrame:
    """Map an Enron annotation export onto the columns the importer already stores.

    email_id and cleaned_text are aliases. Provisional suggested_label values are
    left unchanged, including values that are not one of the four classes.
    """

    renamed = frame.copy()
    if "message_id" not in renamed.columns and "email_id" in renamed.columns:
        renamed = renamed.rename(columns={"email_id": "message_id"})
    if "body_clean" not in renamed.columns and "cleaned_text" in renamed.columns:
        renamed = renamed.rename(columns={"cleaned_text": "body_clean"})
    return renamed


def _verified_label(record: dict, *, accept_verified: bool) -> tuple[str | None, bool]:
    human = _text(record.get("human_label")).strip().lower()
    if human not in SENSITIVITY_LEVELS or not accept_verified:
        return None, False
    status = _text(record.get("label_status")).strip().lower()
    if status in _UNVERIFIED_STATUS:
        return None, False
    if not (parse_verified(record.get("is_verified")) or status in _VERIFIED_STATUS):
        return None, False
    return human, True


def import_frame(db: Session, frame: pd.DataFrame, *, accept_verified: bool, actor_id: str | None) -> dict:
    frame = normalize_annotation_frame(frame)
    if "message_id" not in frame.columns:
        raise AppError("annotation CSV must include message_id or email_id")
    if "body_clean" not in frame.columns and "body" not in frame.columns:
        raise AppError("annotation CSV must include body_clean or cleaned_text")
    inserted = 0
    updated = 0
    verified_accepted = 0
    provisional_preserved = 0
    skipped = 0
    for record in frame.to_dict(orient="records"):
        message_id = _text(record.get("message_id")).strip()
        body = _text(record.get("body_clean") or record.get("body"))
        subject = _text(record.get("subject"))
        if not message_id or not (body or subject):
            skipped += 1
            continue
        suggested = _text(record.get("suggested_label")).strip()
        if suggested:
            provisional_preserved += 1
            source = _text(record.get("suggestion_source")).strip() or "provisional_csv"
            reason = _text(record.get("suggestion_reason")).strip()
            if not reason:
                status = _text(record.get("label_status")).strip()
                status_note = f" label_status={status}." if status else ""
                reason = (
                    "Provisional label from the annotation file."
                    + status_note
                    + " Not a verified class and not ground truth."
                )
        else:
            suggested, hits = apply_rules(f"{subject}\n{body}")
            source = "rule_prototype"
            reason = "no listed phrase matched; prototype suggestion is public" if not hits else "matched phrases: " + ", ".join(hits)
        human, verified = _verified_label(record, accept_verified=accept_verified)
        if verified:
            verified_accepted += 1
        existing = db.scalars(select(Annotation).where(Annotation.message_id == message_id)).first()
        if existing is None:
            db.add(
                Annotation(
                    id=str(uuid.uuid4()),
                    message_id=message_id[:300],
                    subject=subject,
                    body_clean=body,
                    suggested_label=suggested[:32],
                    suggestion_source=source[:32],
                    suggestion_reason=reason,
                    near_duplicate_of=_text(record.get("near_duplicate_of"))[:300],
                    human_label=human,
                    is_verified=verified,
                    verified_by=actor_id if verified else None,
                    verified_at=utcnow() if verified else None,
                )
            )
            inserted += 1
        else:
            existing.subject = subject or existing.subject
            existing.body_clean = body or existing.body_clean
            existing.suggested_label = suggested[:32]
            existing.suggestion_source = source[:32]
            existing.suggestion_reason = reason
            if verified:
                existing.human_label = human
                existing.is_verified = True
                existing.verified_by = actor_id
                existing.verified_at = utcnow()
            updated += 1
    db.commit()
    return {
        "inserted": inserted,
        "updated": updated,
        "skipped": skipped,
        "verified_accepted": verified_accepted,
        "provisional_labels_preserved": provisional_preserved,
        "accept_verified": accept_verified,
        "note": "suggested_label is stored only as a provisional suggestion. It is not copied into human_label.",
    }


def annotation_to_dict(row: Annotation) -> dict:
    return {
        "id": row.id,
        "message_id": row.message_id,
        "subject": row.subject,
        "body_clean": row.body_clean,
        "suggested_label": row.suggested_label,
        "suggestion_source": row.suggestion_source,
        "suggestion_reason": row.suggestion_reason,
        "suggestion_is_ground_truth": False,
        "near_duplicate_of": row.near_duplicate_of,
        "human_label": row.human_label,
        "is_verified": row.is_verified,
        "verified_by": row.verified_by,
        "verified_at": isoformat(row.verified_at),
    }


def list_annotations(db: Session, *, verified: str, limit: int, offset: int) -> dict:
    query = select(Annotation).order_by(Annotation.message_id)
    count = select(func.count()).select_from(Annotation)
    if verified == "true":
        query = query.where(Annotation.is_verified.is_(True))
        count = count.where(Annotation.is_verified.is_(True))
    elif verified == "false":
        query = query.where(Annotation.is_verified.is_(False))
        count = count.where(Annotation.is_verified.is_(False))
    total = int(db.scalar(count) or 0)
    rows = db.scalars(query.offset(offset).limit(limit)).all()
    return {"items": [annotation_to_dict(row) for row in rows], "limit": limit, "offset": offset, "total": total}


def verified_training_frame(db: Session) -> pd.DataFrame:
    """Rows whose human label was explicitly verified. Provisional labels are omitted."""

    rows = db.scalars(select(Annotation).where(Annotation.is_verified.is_(True)).order_by(Annotation.message_id)).all()
    records = []
    for row in rows:
        if row.human_label not in SENSITIVITY_LEVELS:
            continue
        records.append(
            {
                "message_id": row.message_id,
                "subject": row.subject,
                "body_clean": row.body_clean,
                "human_label": row.human_label,
                "is_verified": True,
                "near_duplicate_of": row.near_duplicate_of or "",
                "suggested_label": row.suggested_label,
            }
        )
    return pd.DataFrame(records, columns=list(TRAINING_COLUMNS))


def verify_annotation(db: Session, annotation_id: str, human_label: str, confirm: bool, actor_id: str) -> dict:
    if not confirm:
        raise AppError("Set confirm to true to record a human-verified label. Suggestions are not verified automatically.")
    if human_label not in SENSITIVITY_LEVELS:
        raise AppError("label must be public, internal, confidential, or restricted")
    row = db.get(Annotation, annotation_id)
    if row is None:
        raise AppError("annotation not found", 404)
    row.human_label = human_label
    row.is_verified = True
    row.verified_by = actor_id
    row.verified_at = utcnow()
    db.commit()
    return annotation_to_dict(row)


def annotation_stats(db: Session) -> dict:
    total = int(db.scalar(select(func.count()).select_from(Annotation)) or 0)
    verified = int(db.scalar(select(func.count()).select_from(Annotation).where(Annotation.is_verified.is_(True))) or 0)

    def counts(column, predicate=None):
        query = select(column, func.count()).group_by(column)
        if predicate is not None:
            query = query.where(predicate)
        return {str(label): int(count) for label, count in db.execute(query).all() if label}

    return {
        "total": total,
        "verified": verified,
        "unverified": total - verified,
        "verified_by_human_label": counts(Annotation.human_label, Annotation.is_verified.is_(True)),
        "suggested_by_label": counts(Annotation.suggested_label),
        "suggestion_note": "suggested_by_label counts prototype suggestions. They are not ground truth.",
    }
