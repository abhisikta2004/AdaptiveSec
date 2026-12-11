"""Filesystem storage for key-encryption keys. The database stores fingerprints only."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from backend.config import get_settings

KEK_BYTES = 32


class KeystoreError(Exception):
    pass


def kek_path(version: int) -> Path:
    return Path(get_settings().kek_dir) / f"kek_v{version}.bin"


def fingerprint(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()


def write_kek_file(version: int, key: bytes) -> str:
    if len(key) != KEK_BYTES:
        raise KeystoreError("KEK must be 32 bytes")
    path = kek_path(version)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raise KeystoreError(f"KEK file already exists for version {version}")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, key)
    finally:
        os.close(fd)
    os.chmod(path, 0o600)
    return fingerprint(key)


def read_kek_file(version: int, expected_fingerprint: str) -> bytes:
    path = kek_path(version)
    if not path.is_file():
        raise KeystoreError(f"KEK file for version {version} is missing")
    key = path.read_bytes()
    digest = fingerprint(key)
    if digest != expected_fingerprint:
        raise KeystoreError("KEK fingerprint mismatch")
    if len(key) != KEK_BYTES:
        raise KeystoreError("KEK file has an unexpected length")
    return key
