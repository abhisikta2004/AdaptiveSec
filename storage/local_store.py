"""Ciphertext object storage. Plaintext is never written here."""

from __future__ import annotations

import io
import os
import re
from pathlib import Path

TIERS = ("standard", "internal", "confidential", "restricted")
KEY_RE = re.compile(r"^(standard|internal|confidential|restricted)/[0-9a-fA-F-]{36}\.bin$")


class StorageError(Exception):
    pass


def validate_object_key(object_key: str) -> str:
    if not KEY_RE.fullmatch(object_key or ""):
        raise StorageError("invalid object key")
    return object_key


class LocalEncryptedFallback:
    """Local ciphertext fallback used when MinIO is disabled or unreachable."""

    name = "local_encrypted_fallback"

    def __init__(self, root: Path):
        self.root = root

    def put(self, tier: str, file_id: str, data: bytes) -> str:
        if tier not in TIERS:
            raise StorageError("unknown storage tier")
        object_key = f"{tier}/{file_id}.bin"
        validate_object_key(object_key)
        path = self.root / object_key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        os.chmod(path, 0o600)
        return object_key

    def get(self, object_key: str) -> bytes:
        validate_object_key(object_key)
        path = (self.root / object_key).resolve()
        path.relative_to(self.root.resolve())
        if not path.is_file():
            raise StorageError("ciphertext object is missing from the local fallback")
        return path.read_bytes()

    def delete(self, object_key: str) -> None:
        validate_object_key(object_key)
        path = (self.root / object_key).resolve()
        path.relative_to(self.root.resolve())
        if path.is_file():
            path.unlink()
