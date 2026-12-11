"""Argon2id password hashing via argon2-cffi."""

from __future__ import annotations

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHash, VerificationError, VerifyMismatchError

from backend.config import get_settings


def build_hasher() -> PasswordHasher:
    settings = get_settings()
    return PasswordHasher(
        time_cost=settings.argon2_time_cost,
        memory_cost=settings.argon2_memory_cost,
        parallelism=settings.argon2_parallelism,
        hash_len=32,
        salt_len=16,
    )


def hash_password(password: str) -> str:
    if len(password) < 12:
        raise ValueError("password must be at least 12 characters")
    return build_hasher().hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return build_hasher().verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHash):
        return False
