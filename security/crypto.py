"""AES-GCM through the cryptography library. No custom primitives."""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class CryptoError(Exception):
    """Raised when AES-GCM authentication fails or the inputs are unusable."""


def generate_key(bits: int) -> bytes:
    if bits not in (128, 256):
        raise ValueError("only AES-128-GCM and AES-256-GCM keys are supported")
    return os.urandom(bits // 8)


def encrypt_aes_gcm(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """Return a fresh 96-bit nonce and ciphertext that includes the authentication tag.

    The caller must store the nonce and must not reuse it with the same key.
    A file data-encryption key is used for one encryption. Key-encryption-key
    wraps allocate a nonce and record it before the wrapped key is stored.
    """

    if len(key) not in (16, 32):
        raise ValueError("AES-GCM key must be 16 or 32 bytes")
    if not isinstance(plaintext, bytes) or not isinstance(aad, bytes):
        raise TypeError("plaintext and aad must be bytes")
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def decrypt_aes_gcm(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    if len(key) not in (16, 32):
        raise CryptoError("AES-GCM key must be 16 or 32 bytes")
    if len(nonce) != 12:
        raise CryptoError("nonce must be 12 bytes")
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise CryptoError("authentication tag verification failed") from exc
