"""Extract selectable text from uploads. Packages are parsed, never executed."""

from __future__ import annotations

import zipfile
from io import BytesIO
from pathlib import Path

from ml.text_clean import clean_text, looks_like_text, parse_email_bytes

MAX_EXTRACT_CHARS = 200_000
MAX_PDF_PAGES = 300
MAX_DOCX_MEMBER_BYTES = 32 * 1024 * 1024
MAX_DOCX_TOTAL_BYTES = 64 * 1024 * 1024

_DOCX_TYPES = {
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
}
_PDF_TYPES = {"application/pdf"}
_TEXT_TYPES = {"text/plain", "text/csv"}
_EMAIL_TYPES = {"message/rfc822"}
_OCTET = {"", "application/octet-stream", "binary/octet-stream"}


class Extraction:
    def __init__(self, text: str | None, kind: str, message: str):
        self.text = text
        self.kind = kind
        self.message = message

    def __iter__(self):
        yield self.text
        yield self.kind
        yield self.message


def _media_type(content_type: str) -> str:
    return content_type.split(";", 1)[0].strip().lower()


def _suffix(filename: str, content_type: str) -> str:
    suffix = Path(filename).suffix.lower()
    if suffix:
        return suffix
    return {
        "text/plain": ".txt",
        "text/csv": ".csv",
        "application/pdf": ".pdf",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
        "message/rfc822": ".eml",
    }.get(_media_type(content_type), "")


def _type_matches(suffix: str, content_type: str) -> bool:
    media = _media_type(content_type)
    if media in _OCTET:
        return True
    expected = {
        ".txt": _TEXT_TYPES | {"application/csv"},
        ".csv": _TEXT_TYPES | {"application/csv"},
        ".pdf": _PDF_TYPES,
        ".docx": _DOCX_TYPES,
        ".eml": _EMAIL_TYPES,
    }.get(suffix)
    return expected is None or media in expected


def _plain_text(data: bytes, label: str) -> Extraction:
    if b"\x00" in data:
        return Extraction(None, "binary", f"This {label} file contains binary data and was not decoded as text.")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return Extraction(None, "binary", f"This {label} file is not valid UTF-8, so it was not decoded.")
    if not text.strip():
        return Extraction(None, "empty", f"This {label} file has no text.")
    if not looks_like_text(text):
        return Extraction(None, "binary", f"This {label} file does not look like text, so it was not classified.")
    return Extraction(text, "csv" if label == "CSV" else "text", "")


def _docx_text(data: bytes) -> Extraction:
    if not data.startswith(b"PK"):
        return Extraction(None, "corrupted", "This .docx file is not a Word package and was not classified.")
    try:
        archive = zipfile.ZipFile(BytesIO(data))
    except zipfile.BadZipFile:
        return Extraction(None, "corrupted", "This .docx file is corrupted and was not classified.")
    with archive:
        names = set(archive.namelist())
        if "word/document.xml" not in names:
            return Extraction(None, "corrupted", "This .docx file does not contain a Word document and was not classified.")
        total = 0
        for info in archive.infolist():
            if info.file_size < 0 or info.file_size > MAX_DOCX_MEMBER_BYTES:
                return Extraction(None, "rejected", "This .docx file contains an entry that is too large to extract safely.")
            total += info.file_size
            if total > MAX_DOCX_TOTAL_BYTES:
                return Extraction(None, "rejected", "This .docx file expands beyond the extraction limit.")
    try:
        from docx import Document
        from docx.opc.exceptions import PackageNotFoundError
    except ImportError:
        return Extraction(None, "unavailable", "Word text extraction is not available because python-docx is not installed.")
    try:
        document = Document(BytesIO(data))
    except (PackageNotFoundError, zipfile.BadZipFile, ValueError, KeyError):
        return Extraction(None, "corrupted", "This .docx file is corrupted and was not classified.")
    chunks: list[str] = []

    def add(value: str) -> None:
        cleaned = value.strip()
        if cleaned:
            chunks.append(cleaned)

    for paragraph in document.paragraphs:
        add(paragraph.text)
    for table in document.tables:
        try:
            rows = table.rows
        except Exception:
            continue
        for row in rows:
            try:
                cells = [cell.text.strip() for cell in row.cells if cell.text.strip()]
            except Exception:
                continue
            if cells:
                chunks.append(" | ".join(cells))
    for section in document.sections:
        for part in (section.header, section.footer):
            try:
                paragraphs = () if part is None else part.paragraphs
            except Exception:
                continue
            for paragraph in paragraphs:
                add(paragraph.text)
    text = "\n".join(chunks).strip()
    if not text:
        return Extraction(None, "empty", "This Word document contains no extractable text.")
    return Extraction(text[:MAX_EXTRACT_CHARS], "docx", "")


def _pdf_text(data: bytes) -> Extraction:
    if not data.startswith(b"%PDF"):
        return Extraction(None, "corrupted", "This file is not a PDF and was not classified.")
    try:
        from pypdf import PdfReader
    except ImportError:
        return Extraction(None, "unavailable", "PDF text extraction is not available because pypdf is not installed.")
    try:
        reader = PdfReader(BytesIO(data), strict=False)
    except Exception:
        return Extraction(None, "corrupted", "This PDF is corrupted and was not classified.")
    if getattr(reader, "is_encrypted", False):
        return Extraction(None, "rejected", "This PDF is encrypted, so its selectable text was not extracted.")
    chunks: list[str] = []
    try:
        for index, page in enumerate(reader.pages):
            if index >= MAX_PDF_PAGES:
                break
            chunks.append(page.extract_text() or "")
            if sum(len(chunk) for chunk in chunks) >= MAX_EXTRACT_CHARS:
                break
    except Exception:
        return Extraction(None, "corrupted", "This PDF's text could not be extracted.")
    text = "\n".join(chunks).strip()
    if not text:
        return Extraction(None, "empty", "This PDF has no selectable text.")
    return Extraction(text[:MAX_EXTRACT_CHARS], "pdf", "")


def extract_upload_text(filename: str, content_type: str, data: bytes, *, max_bytes: int = 20_000_000) -> Extraction:
    """Return extracted text, or no text when the file must not be classified."""

    if len(data) > max_bytes:
        return Extraction(None, "rejected", f"The file exceeds the {max_bytes} byte extraction limit.")
    suffix = _suffix(filename, content_type)
    if suffix and not _type_matches(suffix, content_type):
        return Extraction(
            None,
            "rejected",
            "The file extension does not match its declared type, so it was not classified.",
        )
    if suffix == ".docx":
        result = _docx_text(data)
    elif suffix == ".pdf":
        result = _pdf_text(data)
    elif suffix == ".csv":
        result = _plain_text(data, "CSV")
    elif suffix == ".txt":
        result = _plain_text(data, "text")
    elif suffix == ".eml":
        parsed = parse_email_bytes(data)
        if parsed is None:
            return Extraction(None, "corrupted", "This email file could not be read and was not classified.")
        subject, body = parsed
        text = f"subject: {subject}\n\n{body}".strip()
        if not text or text == "subject:":
            return Extraction(None, "empty", "This email file has no text.")
        result = Extraction(text[:MAX_EXTRACT_CHARS], "email", "")
    elif suffix in {".doc", ".docm", ".ppt", ".pptx", ".xls", ".xlsx"}:
        return Extraction(
            None,
            "unsupported",
            "This Office format is not supported. Text extraction accepts .txt, .csv, .pdf with selectable text, and .docx.",
        )
    else:
        return Extraction(
            None,
            "unsupported",
            "This file type is not supported for text extraction. Supported types are .txt, .csv, .pdf, and .docx.",
        )
    if result.text:
        cleaned = clean_text(result.text)
        if not cleaned:
            return Extraction(None, "empty", result.message or "This file has no extractable text.")
    return result
