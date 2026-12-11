"""Upload, policy, encryption, and authorized decryption."""

from __future__ import annotations

import base64
import json
import re
import time
import uuid
from pathlib import Path

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.errors import AppError
from backend.models import FileGrant, SessionToken, StoredFile, User, WrappedDek
from backend.services.audit import add_audit
from backend.services.keys import file_aad, unwrap_plaintext, wrap_aad, wrap_plaintext
from backend.services.policy_config import ensure_policy, thresholds_from, weights_from
from backend.timeutil import isoformat, utcnow
from ml.sensitivity import predict_sensitivity
from ml.text_clean import extract_upload_text
from security.authorization import can_decrypt, can_manage_grants, can_verify_file, can_view_metadata
from security.crypto import CryptoError, decrypt_aes_gcm, encrypt_aes_gcm, generate_key
from security.policy import SECURITY_REQUIREMENTS, SENSITIVITY_LEVELS, optimize
from storage.local_store import StorageError
from storage.runtime import get_router

_FILENAME = re.compile(r"[^A-Za-z0-9._ -]")


def safe_filename(name: str) -> str:
    base = Path(name or "upload.bin").name
    cleaned = _FILENAME.sub("_", base).strip("._ ")[:180]
    return cleaned or "upload.bin"


def file_to_dict(row: StoredFile) -> dict:
    return {
        "id": row.id,
        "owner_id": row.owner_id,
        "filename": row.filename,
        "content_type": row.content_type,
        "plaintext_bytes": row.plaintext_bytes,
        "ciphertext_bytes": row.ciphertext_bytes,
        "storage_backend": row.storage_backend,
        "storage_tier": row.storage_tier,
        "object_key": row.object_key,
        "predicted_label": row.predicted_label,
        "effective_sensitivity": row.effective_sensitivity,
        "sensitivity_source": row.sensitivity_source,
        "probabilities_calibrated": row.probabilities_calibrated,
        "max_probability": row.max_probability,
        "uncertainty_entropy": row.uncertainty_entropy,
        "uncertainty_margin": row.uncertainty_margin,
        "uncertain": row.uncertain,
        "review_flagged": row.review_flagged,
        "human_label": row.human_label,
        "human_verified": row.human_verified,
        "needs_reprotect": row.needs_reprotect,
        "policy_id": row.policy_id,
        "aes_bits": row.aes_bits,
        "require_mfa": row.require_mfa,
        "share_scope": row.share_scope,
        "risk_score": row.risk_score,
        "risk_source": row.risk_source,
        "encrypt_ms": row.encrypt_ms,
        "created_at": isoformat(row.created_at),
        "explanation": json.loads(row.explanation_json),
    }


def _grantee_ids(db: Session, file_id: str) -> set[str]:
    return set(db.scalars(select(FileGrant.grantee_id).where(FileGrant.file_id == file_id)))


def _load_visible(db: Session, user: User, file_id: str) -> StoredFile:
    row = db.get(StoredFile, file_id)
    if row is None or not can_view_metadata(user.id, user.role, row.owner_id, _grantee_ids(db, row.id)):
        raise AppError("file not found", 404)
    return row


def _record_phrase_floor(estimate: dict, decision) -> None:
    if estimate.get("model_label") and estimate.get("model_label") != estimate.get("label"):
        decision.explanation["model_label"] = estimate["model_label"]
        decision.explanation["phrase_floor"] = estimate.get("phrase_floor")
        decision.explanation.setdefault("notes", []).append(estimate.get("detail") or "")


def _decision_for(db: Session, estimate: dict, risk_score, risk_source: str, risk_calibrated: bool, security_requirement: str):
    config = ensure_policy(db)
    return optimize(
        predicted_label=estimate["label"],
        sensitivity_source=estimate["source"],
        uncertain=bool(estimate["uncertain"]),
        uncertainty_detail={
            "reasons": estimate["reasons"],
            "entropy": estimate["entropy"],
            "normalized_entropy": estimate["normalized_entropy"],
            "margin": estimate["margin"],
            "max_probability": estimate["max_probability"],
            "probabilities": estimate["probabilities"],
            "probabilities_calibrated": estimate["probabilities_calibrated"],
            "rule_hits": estimate.get("rule_hits", []),
            "detail": estimate.get("detail"),
        },
        risk_score=risk_score,
        risk_source=risk_source,
        risk_is_calibrated=risk_calibrated,
        security_requirement=security_requirement,
        weights=weights_from(config),
        thresholds=thresholds_from(config),
        uncertainty_aware=True,
    )


def preview_text(db: Session, text: str, risk_score, risk_source: str, risk_calibrated: bool, security_requirement: str) -> dict:
    if security_requirement not in SECURITY_REQUIREMENTS:
        raise AppError("unknown security requirement")
    config = ensure_policy(db)
    estimate = predict_sensitivity(text[:200_000], thresholds_from(config))
    decision = _decision_for(db, estimate, risk_score, risk_source, risk_calibrated, security_requirement)
    _record_phrase_floor(estimate, decision)
    return {
        "preview": True,
        "text_preview": text[:280],
        "prediction": {
            "label": estimate["label"],
            "source": estimate["source"],
            "uncertain": estimate["uncertain"],
            "probabilities": estimate["probabilities"],
            "probabilities_calibrated": estimate["probabilities_calibrated"],
            "reasons": estimate["reasons"],
            "detail": estimate.get("detail"),
            "ground_truth": False,
        },
        "decision": decision.explanation,
    }


def _store_ciphertext(db: Session, user: User, session: SessionToken, *, name: str, content_type: str, data: bytes, decision, estimate: dict, ip_address: str, file_id: str | None = None) -> StoredFile:
    file_id = file_id or str(uuid.uuid4())
    dek_id = str(uuid.uuid4())
    started = time.perf_counter()
    dek = generate_key(decision.aes_bits)
    backend = ""
    object_key = ""
    try:
        nonce, ciphertext = encrypt_aes_gcm(dek, data, file_aad(file_id, user.id, decision.policy_id))
        wrapped = wrap_plaintext(db, dek, wrap_aad(dek_id, file_id))
        encrypt_ms = (time.perf_counter() - started) * 1000
        try:
            backend, object_key = get_router().put(decision.tier, file_id, ciphertext)
        except Exception as exc:
            db.rollback()
            raise AppError("ciphertext storage failed", 502) from exc
        row = db.get(StoredFile, file_id)
        created = row is None
        if created:
            row = StoredFile(id=file_id, owner_id=user.id, created_at=utcnow())
            db.add(row)
        row.filename = name
        row.content_type = content_type or "application/octet-stream"
        row.plaintext_bytes = len(data)
        row.ciphertext_bytes = len(ciphertext)
        row.storage_backend = backend
        row.storage_tier = decision.tier
        row.object_key = object_key
        row.predicted_label = decision.predicted_label
        row.effective_sensitivity = decision.effective_sensitivity
        row.sensitivity_source = decision.sensitivity_source
        row.probabilities_calibrated = bool(estimate.get("probabilities_calibrated"))
        row.max_probability = estimate.get("max_probability")
        row.uncertainty_entropy = estimate.get("normalized_entropy")
        row.uncertainty_margin = estimate.get("margin")
        row.uncertain = decision.uncertain
        row.review_flagged = decision.review_required and not bool(getattr(row, "human_verified", False))
        row.policy_id = decision.policy_id
        row.aes_bits = decision.aes_bits
        row.require_mfa = decision.require_mfa
        row.share_scope = decision.share_scope
        row.risk_score = session.risk_score
        row.risk_source = session.risk_source
        row.explanation_json = json.dumps(decision.explanation)
        row.content_nonce = base64.b64encode(nonce).decode("ascii")
        row.dek_id = dek_id
        row.encrypt_ms = encrypt_ms
        db.flush()
        previous = db.scalars(select(WrappedDek).where(WrappedDek.file_id == file_id)).first()
        if previous is not None:
            db.delete(previous)
            db.flush()
        db.add(
            WrappedDek(
                id=dek_id,
                file_id=file_id,
                kek_version=wrapped["kek_version"],
                algorithm="AES-256-GCM",
                dek_bits=decision.aes_bits,
                wrapped_dek=wrapped["ciphertext"],
                wrap_nonce=wrapped["nonce"],
                created_at=utcnow(),
            )
        )
        add_audit(
            db,
            actor_id=user.id,
            action="protect" if created else "reprotect",
            resource_type="file",
            resource_id=file_id,
            outcome="allow",
            detail=f"policy={decision.policy_id}; backend={backend}",
            ip_address=ip_address,
            latency_ms=encrypt_ms,
        )
        return row
    except Exception:
        if object_key:
            get_router().delete(backend, object_key)
        db.rollback()
        raise
    finally:
        del dek


def protect_upload(db: Session, user: User, session: SessionToken, *, filename: str, content_type: str, data: bytes, security_requirement: str, ip_address: str) -> dict:
    settings = get_settings()
    if security_requirement not in SECURITY_REQUIREMENTS:
        raise AppError("unknown security requirement")
    if not data:
        raise AppError("empty uploads are rejected")
    if len(data) > settings.max_upload_bytes:
        raise AppError("upload exceeds the configured size limit", 413)
    name = safe_filename(filename)
    extracted = extract_upload_text(name, content_type or "", data, max_bytes=settings.max_upload_bytes)
    classify = None if extracted.text is None else f"filename: {name}\n\n{extracted.text}"[:200_000]
    config = ensure_policy(db)
    estimate = predict_sensitivity(
        classify,
        thresholds_from(config),
        unread_reason=extracted.message or None,
    )
    if estimate["source"] != "ml" and estimate["label"] is not None:
        estimate["detail"] = (
            "The sensitivity classifier is not loaded, so this is not a model prediction. "
            + str(estimate.get("detail") or "")
        ).strip()
    decision = _decision_for(db, estimate, session.risk_score, session.risk_source or "unavailable", bool(session.risk_calibrated), security_requirement)
    _record_phrase_floor(estimate, decision)
    if extracted.text is not None and len(extracted.text) > 200_000:
        decision.explanation.setdefault("notes", []).append("classification used the first 200000 characters; the full file was encrypted")
    decision.explanation["content_kind"] = extracted.kind
    decision.explanation["extraction"] = {
        "kind": extracted.kind,
        "message": extracted.message,
        "extracted": extracted.text is not None,
    }
    row = _store_ciphertext(db, user, session, name=name, content_type=content_type or "application/octet-stream", data=data, decision=decision, estimate=estimate, ip_address=ip_address)
    return file_to_dict(row)


def list_my_files(db: Session, user: User) -> list[dict]:
    grant_ids = set(db.scalars(select(FileGrant.file_id).where(FileGrant.grantee_id == user.id)))
    condition = StoredFile.owner_id == user.id
    if grant_ids:
        condition = or_(condition, StoredFile.id.in_(grant_ids))
    rows = db.scalars(select(StoredFile).where(condition).order_by(StoredFile.created_at.desc())).all()
    return [file_to_dict(row) for row in rows]


def get_file(db: Session, user: User, file_id: str) -> dict:
    return file_to_dict(_load_visible(db, user, file_id))


def download_file(db: Session, user: User, session: SessionToken, file_id: str, ip_address: str) -> tuple[bytes, str, str]:
    row = db.get(StoredFile, file_id)
    if row is None or not can_view_metadata(user.id, user.role, row.owner_id, _grantee_ids(db, row.id)):
        add_audit(db, actor_id=user.id, action="decrypt", resource_type="file", resource_id=file_id, outcome="deny", detail="not visible", ip_address=ip_address)
        raise AppError("file not found", 404)
    allowed, reason = can_decrypt(user.id, row.owner_id, _grantee_ids(db, row.id), require_mfa=row.require_mfa, mfa_verified=session.mfa_verified)
    if not allowed:
        add_audit(db, actor_id=user.id, action="decrypt", resource_type="file", resource_id=file_id, outcome="deny", detail=reason, ip_address=ip_address)
        raise AppError(reason, 403)
    wrapped = db.scalars(select(WrappedDek).where(WrappedDek.file_id == row.id)).one()
    started = time.perf_counter()
    try:
        dek = unwrap_plaintext(db, {"kek_version": wrapped.kek_version, "nonce": wrapped.wrap_nonce, "ciphertext": wrapped.wrapped_dek}, wrap_aad(wrapped.id, row.id))
        try:
            blob = get_router().get(row.storage_backend, row.object_key)
            plaintext = decrypt_aes_gcm(
                dek,
                base64.b64decode(row.content_nonce.encode("ascii")),
                blob,
                file_aad(row.id, row.owner_id, row.policy_id),
            )
        finally:
            del dek
    except (CryptoError, StorageError) as exc:
        add_audit(db, actor_id=user.id, action="decrypt", resource_type="file", resource_id=file_id, outcome="deny", detail="ciphertext authentication failed", ip_address=ip_address)
        raise AppError("ciphertext failed authentication", 400) from exc
    elapsed = (time.perf_counter() - started) * 1000
    add_audit(db, actor_id=user.id, action="decrypt", resource_type="file", resource_id=file_id, outcome="allow", detail="authorized decryption", ip_address=ip_address, latency_ms=elapsed)
    return plaintext, row.filename, row.content_type


def add_grant(db: Session, user: User, file_id: str, grantee_username: str, ip_address: str) -> dict:
    row = _load_visible(db, user, file_id)
    if not can_manage_grants(user.id, row.owner_id):
        add_audit(db, actor_id=user.id, action="grant", resource_type="file", resource_id=file_id, outcome="deny", detail="only the owner can grant access", ip_address=ip_address)
        raise AppError("only the owner can grant access", 403)
    if row.share_scope == "owner":
        add_audit(db, actor_id=user.id, action="grant", resource_type="file", resource_id=file_id, outcome="deny", detail="policy forbids sharing", ip_address=ip_address)
        raise AppError("this policy does not permit sharing", 400)
    grantee = db.scalars(select(User).where(User.username == grantee_username)).first()
    if grantee is None:
        raise AppError("grantee not found", 404)
    if grantee.id == user.id:
        raise AppError("the owner already has access", 400)
    if db.scalars(select(FileGrant).where(FileGrant.file_id == row.id, FileGrant.grantee_id == grantee.id)).first():
        return file_to_dict(row)
    db.add(FileGrant(id=str(uuid.uuid4()), file_id=row.id, grantee_id=grantee.id, permission="read", granted_by=user.id, created_at=utcnow()))
    add_audit(db, actor_id=user.id, action="grant", resource_type="file", resource_id=row.id, outcome="allow", detail=f"granted read to {grantee.id}", ip_address=ip_address)
    return file_to_dict(row)


def remove_grant(db: Session, user: User, file_id: str, grantee_username: str, ip_address: str) -> dict:
    row = _load_visible(db, user, file_id)
    if not can_manage_grants(user.id, row.owner_id):
        raise AppError("only the owner can change grants", 403)
    grantee = db.scalars(select(User).where(User.username == grantee_username)).first()
    if grantee is None:
        raise AppError("grantee not found", 404)
    grant = db.scalars(select(FileGrant).where(FileGrant.file_id == row.id, FileGrant.grantee_id == grantee.id)).first()
    if grant is not None:
        db.delete(grant)
    add_audit(db, actor_id=user.id, action="revoke_grant", resource_type="file", resource_id=row.id, outcome="allow", ip_address=ip_address)
    return file_to_dict(row)


def verify_label(db: Session, user: User, file_id: str, human_label: str, confirm: bool, ip_address: str) -> dict:
    if not confirm:
        raise AppError("Set confirm to true to record a human-verified label. Suggestions are not verified automatically.")
    if human_label not in SENSITIVITY_LEVELS:
        raise AppError("label must be public, internal, confidential, or restricted")
    row = _load_visible(db, user, file_id)
    if not can_verify_file(user.id, user.role, row.owner_id):
        raise AppError("not allowed to verify this file", 403)
    row.human_label = human_label
    row.human_verified = True
    row.review_flagged = False
    row.needs_reprotect = human_label != row.effective_sensitivity
    add_audit(db, actor_id=user.id, action="verify_label", resource_type="file", resource_id=row.id, outcome="allow", detail=f"human_label={human_label}", ip_address=ip_address)
    return file_to_dict(row)


def reprotect(db: Session, user: User, session: SessionToken, file_id: str, ip_address: str) -> dict:
    row = _load_visible(db, user, file_id)
    allowed, reason = can_decrypt(user.id, row.owner_id, _grantee_ids(db, row.id), require_mfa=row.require_mfa, mfa_verified=session.mfa_verified)
    if not allowed:
        add_audit(db, actor_id=user.id, action="reprotect", resource_type="file", resource_id=file_id, outcome="deny", detail=reason, ip_address=ip_address)
        raise AppError(reason, 403)
    if not row.human_verified or row.human_label not in SENSITIVITY_LEVELS:
        raise AppError("reprotection uses a human-verified label")
    plaintext, _, _ = download_file(db, user, session, file_id, ip_address)
    estimate = {
        "label": row.human_label,
        "source": "human_verified",
        "uncertain": False,
        "reasons": ["human-verified label; uncertainty upgrade is not applied"],
        "entropy": None,
        "normalized_entropy": None,
        "margin": None,
        "max_probability": None,
        "probabilities": None,
        "probabilities_calibrated": False,
        "rule_hits": [],
        "detail": "human verified",
    }
    decision = _decision_for(db, estimate, session.risk_score, session.risk_source or "unavailable", bool(session.risk_calibrated), "auto")
    old_backend, old_key = row.storage_backend, row.object_key
    updated = _store_ciphertext(
        db,
        user,
        session,
        name=row.filename,
        content_type=row.content_type,
        data=plaintext,
        decision=decision,
        estimate=estimate,
        ip_address=ip_address,
        file_id=row.id,
    )
    updated.human_label = row.human_label
    updated.human_verified = True
    updated.review_flagged = False
    updated.needs_reprotect = False
    updated.sensitivity_source = "human_verified"
    db.commit()
    if old_key and old_key != updated.object_key:
        get_router().delete(old_backend, old_key)
    return file_to_dict(updated)
