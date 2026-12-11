"""Text cleaning and extraction shared by preprocessing and upload."""

from __future__ import annotations

import re
from email import message_from_bytes
from email import policy as email_policy


def clean_text(text: str) -> str:
    text = text.replace("\x00", " ")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip().lower()


def extract_body(message) -> str:
    if message.is_multipart():
        parts: list[str] = []
        for part in message.walk():
            if part.get_content_type() != "text/plain":
                continue
            try:
                content = part.get_content()
                if isinstance(content, str):
                    parts.append(content)
                    continue
            except Exception:
                pass
            payload = part.get_payload(decode=True) or b""
            if isinstance(payload, bytes):
                parts.append(payload.decode("utf-8", errors="replace"))
        return "\n".join(parts)
    try:
        content = message.get_content()
        if isinstance(content, str):
            return content
    except Exception:
        pass
    payload = message.get_payload(decode=True)
    if isinstance(payload, bytes):
        return payload.decode("utf-8", errors="replace")
    if isinstance(payload, str):
        return payload
    return ""


def parse_email_bytes(raw: bytes) -> tuple[str, str] | None:
    try:
        message = message_from_bytes(raw, policy=email_policy.default)
    except Exception:
        return None
    subject = str(message.get("subject") or "")
    body = extract_body(message)
    if not subject.strip() and not body.strip():
        return None
    return subject, body


def looks_like_text(text: str) -> bool:
    sample = text[:2000]
    if not sample:
        return False
    printable = sum(character.isprintable() or character.isspace() for character in sample)
    return printable / len(sample) >= 0.85


def extract_upload_text(filename: str, content_type: str, data: bytes, *, max_bytes: int = 20_000_000):
    """Return text for classification, or no text when the bytes must not be classified."""

    from ml.document_text import extract_upload_text as extract_document

    return extract_document(filename, content_type, data, max_bytes=max_bytes)
