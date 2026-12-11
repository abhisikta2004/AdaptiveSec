"""KEK lifecycle and authenticated DEK wrapping. Plaintext keys are not stored in SQLite."""

from __future__ import annotations

import base64
import json
import os

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.errors import AppError
from backend.models import KekMeta, UsedNonce, User, WrappedDek
from backend.timeutil import utcnow
from security.crypto import decrypt_aes_gcm, encrypt_aes_gcm
from security.keys import fingerprint, read_kek_file, write_kek_file

COST_NOTE = (
    "Operational cost estimates used to rank policies that already meet the mandatory floors. "
    "They are not measurements of encryption time."
)


def file_aad(file_id: str, owner_id: str, policy_id: str) -> bytes:
    return f"adaptivesec-file|{file_id}|{owner_id}|{policy_id}".encode()


def wrap_aad(dek_id: str, file_id: str) -> bytes:
    return f"adaptivesec-dek|{dek_id}|{file_id}".encode()


def totp_aad(user_id: str) -> bytes:
    return f"adaptivesec-totp|{user_id}".encode()


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"))


def ensure_active_kek(db: Session) -> KekMeta:
    active = db.scalars(select(KekMeta).where(KekMeta.status == "active")).one_or_none()
    if active is not None:
        return active
    existing = db.scalars(select(KekMeta).order_by(KekMeta.version)).first()
    if existing is not None and existing.status == "staging":
        return existing
    version = 1
    path_key = os.urandom(32)
    try:
        digest = write_kek_file(version, path_key)
    except Exception:
        from security.keys import kek_path

        path = kek_path(version)
        if not path.is_file():
            raise
        path_key = path.read_bytes()
        digest = fingerprint(path_key)
    row = KekMeta(version=version, fingerprint=digest, status="active", created_at=utcnow())
    db.add(row)
    db.commit()
    del path_key
    return row


def _load_kek(db: Session, version: int) -> bytes:
    meta = db.get(KekMeta, version)
    if meta is None:
        raise AppError("key version is not available", 500)
    return read_kek_file(version, meta.fingerprint)


def _reserve_nonce(db: Session, version: int, nonce: str) -> bool:
    found = db.scalars(select(UsedNonce).where(UsedNonce.kek_version == version, UsedNonce.nonce == nonce)).first()
    if found is not None:
        return False
    db.add(UsedNonce(kek_version=version, nonce=nonce))
    db.flush()
    return True


def wrap_plaintext(db: Session, plaintext: bytes, aad: bytes) -> dict:
    meta = ensure_active_kek(db)
    kek = _load_kek(db, meta.version)
    try:
        for _ in range(5):
            nonce, ciphertext = encrypt_aes_gcm(kek, plaintext, aad)
            nonce_text = _b64(nonce)
            if _reserve_nonce(db, meta.version, nonce_text):
                return {"kek_version": meta.version, "nonce": nonce_text, "ciphertext": _b64(ciphertext)}
    finally:
        del kek
    raise AppError("could not allocate a unique wrap nonce", 500)


def unwrap_plaintext(db: Session, wrapped: dict, aad: bytes) -> bytes:
    kek = _load_kek(db, int(wrapped["kek_version"]))
    try:
        return decrypt_aes_gcm(kek, _unb64(wrapped["nonce"]), _unb64(wrapped["ciphertext"]), aad)
    finally:
        del kek


def rotate_keks(db: Session) -> dict:
    staging = db.scalars(select(KekMeta).where(KekMeta.status == "staging")).one_or_none()
    if staging is None:
        current_max = db.scalar(select(KekMeta.version).order_by(KekMeta.version.desc())) or 0
        version = int(current_max) + 1
        key = os.urandom(32)
        digest = write_kek_file(version, key)
        del key
        staging = KekMeta(version=version, fingerprint=digest, status="staging", created_at=utcnow())
        db.add(staging)
        db.flush()
    new_key = _load_kek(db, staging.version)
    rewrapped = 0
    try:
        pending = list(db.scalars(select(WrappedDek).where(WrappedDek.kek_version != staging.version)))
        for row in pending:
            old_key = _load_kek(db, row.kek_version)
            dek = b""
            try:
                dek = decrypt_aes_gcm(old_key, _unb64(row.wrap_nonce), _unb64(row.wrapped_dek), wrap_aad(row.id, row.file_id))
            finally:
                del old_key
            try:
                for _ in range(5):
                    nonce, ciphertext = encrypt_aes_gcm(new_key, dek, wrap_aad(row.id, row.file_id))
                    nonce_text = _b64(nonce)
                    if _reserve_nonce(db, staging.version, nonce_text):
                        row.wrap_nonce = nonce_text
                        row.wrapped_dek = _b64(ciphertext)
                        row.kek_version = staging.version
                        row.rotated_at = utcnow()
                        rewrapped += 1
                        break
                else:
                    raise AppError("could not allocate a unique wrap nonce during rotation", 500)
            finally:
                del dek
        totp_count = 0
        users = list(db.scalars(select(User).where(User.totp_wrapped.is_not(None))))
        for user in users:
            if not user.totp_wrapped:
                continue
            payload = json.loads(user.totp_wrapped)
            if int(payload.get("kek_version", -1)) == staging.version:
                continue
            secret = unwrap_plaintext(db, payload, totp_aad(user.id))
            try:
                reserved = False
                for _attempt in range(5):
                    nonce, ciphertext = encrypt_aes_gcm(new_key, secret, totp_aad(user.id))
                    nonce_text = _b64(nonce)
                    if _reserve_nonce(db, staging.version, nonce_text):
                        user.totp_wrapped = json.dumps(
                            {"kek_version": staging.version, "nonce": nonce_text, "ciphertext": _b64(ciphertext)}
                        )
                        reserved = True
                        totp_count += 1
                        break
                if not reserved:
                    raise AppError("could not allocate a unique wrap nonce during rotation", 500)
            finally:
                del secret
    finally:
        del new_key
    now = utcnow()
    for meta in db.scalars(select(KekMeta).where(KekMeta.status == "active")):
        if meta.version != staging.version:
            meta.status = "retired"
            meta.retired_at = now
    staging.status = "active"
    db.commit()
    return {"active_version": staging.version, "rewrapped_deks": rewrapped, "rewrapped_totp": totp_count}
