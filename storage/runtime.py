"""Select MinIO when it answers, otherwise the local ciphertext fallback."""

from __future__ import annotations

import logging

from pathlib import Path

from backend.config import get_settings
from storage.local_store import LocalEncryptedFallback, StorageError
from storage.minio_store import MinioCipherStore

logger = logging.getLogger("adaptivesec.storage")

_router: "StorageRouter | None" = None


class StorageRouter:
    def __init__(self, local: LocalEncryptedFallback, minio: MinioCipherStore | None):
        self.local = local
        self.minio = minio

    def put(self, tier: str, file_id: str, data: bytes) -> tuple[str, str]:
        if self.minio is not None:
            try:
                if self.minio.healthy():
                    return "minio", self.minio.put(tier, file_id, data)
            except Exception:
                logger.warning("MinIO write failed; ciphertext will use the local encrypted fallback")
        return "local_encrypted_fallback", self.local.put(tier, file_id, data)

    def get(self, backend: str, object_key: str) -> bytes:
        if backend == "minio":
            if self.minio is None:
                raise StorageError("object is stored in MinIO, which is not configured")
            return self.minio.get(object_key)
        if backend == "local_encrypted_fallback":
            return self.local.get(object_key)
        raise StorageError("unknown storage backend")

    def delete(self, backend: str, object_key: str) -> None:
        try:
            if backend == "minio" and self.minio is not None:
                self.minio.delete(object_key)
            elif backend == "local_encrypted_fallback":
                self.local.delete(object_key)
        except Exception:
            logger.warning("could not delete ciphertext object %s", object_key)


def build_router() -> StorageRouter:
    settings = get_settings()
    local = LocalEncryptedFallback(root=Path(settings.local_storage_dir))
    minio = None
    if settings.minio_enabled:
        minio = MinioCipherStore(
            endpoint=settings.minio_endpoint,
            access_key=settings.minio_access_key,
            secret_key=settings.minio_secret_key,
            bucket=settings.minio_bucket,
            secure=settings.minio_secure,
        )
    return StorageRouter(local, minio)


def get_router() -> StorageRouter:
    global _router
    if _router is None:
        _router = build_router()
    return _router


def reset_router() -> None:
    global _router
    _router = None
