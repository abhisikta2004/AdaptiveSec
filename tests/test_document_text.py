import io
import zipfile

import pytest
from docx import Document

from ml.document_text import extract_upload_text
from ml.sensitivity import predict_sensitivity
from security.policy import CostWeights, Thresholds, optimize


def _docx(*paragraphs: str) -> bytes:
    document = Document()
    for paragraph in paragraphs:
        document.add_paragraph(paragraph)
    buffer = io.BytesIO()
    document.save(buffer)
    return buffer.getvalue()


def _pdf(text: str) -> bytes:
    stream = f"BT /F1 18 Tf 50 100 Td ({text}) Tj ET\n".encode("ascii")
    chunks = [b"%PDF-1.4\n"]
    offsets = [0]

    def add(body: bytes) -> None:
        offsets.append(sum(len(chunk) for chunk in chunks))
        chunks.append(f"{len(offsets) - 1} 0 obj\n".encode() + body + b"\nendobj\n")

    add(b"<< /Type /Catalog /Pages 2 0 R >>")
    add(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
    add(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 144] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>")
    add(f"<< /Length {len(stream)} >>\nstream\n".encode() + stream + b"endstream")
    add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    xref_at = sum(len(chunk) for chunk in chunks)
    xref = [b"xref\n0 6\n", b"0000000000 65535 f \n"]
    xref.extend(f"{offset:010d} 00000 n \n".encode() for offset in offsets[1:])
    chunks.extend(xref)
    chunks.append(f"trailer << /Size 6 /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF\n".encode())
    return b"".join(chunks)


def _decision(estimate: dict):
    return optimize(
        predicted_label=estimate["label"],
        sensitivity_source=estimate["source"],
        uncertain=bool(estimate["uncertain"]),
        uncertainty_detail={"reasons": estimate["reasons"], "detail": estimate.get("detail")},
        risk_score=0.1,
        risk_source="test",
        risk_is_calibrated=False,
        security_requirement="auto",
        weights=CostWeights(),
        thresholds=Thresholds(),
        uncertainty_aware=True,
    )


@pytest.fixture
def no_model(monkeypatch, tmp_path):
    monkeypatch.setenv("MODELS_DIR", str(tmp_path / "models"))
    from backend.config import get_settings
    from ml.sensitivity import clear_model_cache

    get_settings.cache_clear()
    clear_model_cache()
    yield
    get_settings.cache_clear()
    clear_model_cache()


def test_docx_text_is_extracted_before_policy_selection(no_model):
    payload = _docx("Confidential salary review for the finance team.")
    extracted = extract_upload_text(
        "report.docx",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        payload,
    )
    assert extracted.kind == "docx"
    assert "Confidential salary review" in extracted.text
    estimate = predict_sensitivity(extracted.text, Thresholds())
    assert estimate["source"] == "rule_prototype"
    assert estimate["label"] == "confidential"
    assert "not a model prediction" not in (estimate.get("detail") or "")
    decision = _decision(estimate)
    assert decision.predicted_label == "confidential"
    assert decision.sensitivity_source == "rule_prototype"


def test_docx_upload_uses_extracted_text(client, settings_env):
    assert client.post("/api/auth/register", json={"username": "ada", "password": "employee-pass-1"}).status_code == 200
    token = client.post("/api/auth/login", json={"username": "ada", "password": "employee-pass-1"}).json()["token"]
    payload = _docx("Confidential salary review for the finance team.")
    response = client.post(
        "/api/files",
        headers={"Authorization": f"Bearer {token}"},
        files={"upload": ("report.docx", payload, "application/vnd.openxmlformats-officedocument.wordprocessingml.document")},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["explanation"]["extraction"]["extracted"] is True
    assert body["explanation"]["content_kind"] == "docx"
    assert body["sensitivity_source"] == "rule_prototype"
    assert body["predicted_label"] == "confidential"
    assert "could not be read as text" not in response.text


def test_malformed_docx_is_not_classified():
    extracted = extract_upload_text("report.docx", "", b"this is not a word package")
    assert extracted.text is None
    assert extracted.kind == "corrupted"
    assert "not a Word package" in extracted.message
    estimate = predict_sensitivity(None, Thresholds(), unread_reason=extracted.message)
    decision = _decision(estimate)
    assert estimate["label"] is None
    assert estimate["source"] == "unreadable_content"
    assert decision.effective_sensitivity == "confidential"
    assert decision.predicted_label is None


def test_empty_docx_uses_the_confidential_floor():
    extracted = extract_upload_text("blank.docx", "", _docx())
    assert extracted.text is None
    assert extracted.kind == "empty"
    estimate = predict_sensitivity(None, Thresholds(), unread_reason=extracted.message)
    decision = _decision(estimate)
    assert decision.effective_sensitivity == "confidential"
    assert decision.predicted_label is None


def test_docx_macro_payload_is_not_extracted():
    original = io.BytesIO(_docx("Visible confidential salary note"))
    rewritten = io.BytesIO()
    with zipfile.ZipFile(original) as source, zipfile.ZipFile(rewritten, "w") as target:
        for item in source.infolist():
            target.writestr(item, source.read(item.filename))
        target.writestr("word/vbaProject.bin", b"MACRO_PAYLOAD_SHOULD_NOT_APPEAR")
    extracted = extract_upload_text("note.docx", "", rewritten.getvalue())
    assert extracted.text is not None
    assert "MACRO_PAYLOAD_SHOULD_NOT_APPEAR" not in extracted.text
    assert "salary" in extracted.text.lower()


def test_text_and_csv_are_extracted_without_latin1_fallback():
    text = extract_upload_text("notes.txt", "text/plain", "holiday newsletter".encode())
    assert text.text == "holiday newsletter"
    table = extract_upload_text("people.csv", "text/csv", "name,note\nsalary,confidential\n".encode())
    assert "salary" in table.text
    binary = extract_upload_text("notes.txt", "text/plain", bytes(range(128, 180)))
    assert binary.text is None
    assert binary.kind == "binary"
    assert "UTF-8" in binary.message


def test_pdf_selectable_text_is_extracted_and_empty_pdf_is_not(no_model):
    extracted = extract_upload_text("memo.pdf", "application/pdf", _pdf("Confidential salary review"))
    assert extracted.kind == "pdf"
    assert "Confidential salary review" in extracted.text
    estimate = predict_sensitivity(extracted.text, Thresholds())
    assert estimate["source"] == "rule_prototype"
    assert estimate["label"] == "confidential"
    blank = extract_upload_text("scan.pdf", "application/pdf", _pdf(""))
    assert blank.text is None
    assert blank.kind == "empty"


def test_unsupported_and_oversized_files_are_rejected_as_text():
    image = extract_upload_text("photo.png", "image/png", b"\x89PNG\r\n")
    assert image.text is None
    assert image.kind == "unsupported"
    huge = extract_upload_text("notes.txt", "text/plain", b"a" * 50, max_bytes=20)
    assert huge.text is None
    assert huge.kind == "rejected"
    mismatch = extract_upload_text("notes.txt", "application/pdf", b"%PDF-1.4 not really used")
    assert mismatch.text is None
    assert mismatch.kind == "rejected"
