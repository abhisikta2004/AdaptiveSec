"""Dataset annotation routes."""

from __future__ import annotations

import io

import pandas as pd
from fastapi import APIRouter, Depends, File, Form, UploadFile
from fastapi.responses import Response

from backend.database import get_db
from backend.deps import get_context
from backend.errors import AppError
from backend.schemas import LabelIn
from backend.services.annotation_service import (
    annotation_stats,
    import_frame,
    list_annotations,
    verified_training_frame,
    verify_annotation,
)
from sqlalchemy.orm import Session

router = APIRouter()


@router.get("/annotations")
def annotations(verified: str = "all", limit: int = 25, offset: int = 0, context=Depends(get_context), db: Session = Depends(get_db)):
    _user, _session = context
    limit = max(1, min(limit, 100))
    offset = max(0, offset)
    if verified not in {"all", "true", "false"}:
        raise AppError("verified must be all, true, or false")
    return list_annotations(db, verified=verified, limit=limit, offset=offset)


@router.get("/annotations/stats")
def stats(context=Depends(get_context), db: Session = Depends(get_db)):
    _user, _session = context
    return annotation_stats(db)


@router.get("/annotations/export")
def export_verified(context=Depends(get_context), db: Session = Depends(get_db)):
    _user, _session = context
    frame = verified_training_frame(db)
    content = frame.to_csv(index=False)
    return Response(
        content=content,
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="sensitivity_verified.csv"'},
    )


@router.post("/annotations/import")
async def import_csv(
    upload: UploadFile = File(...),
    accept_verified: bool = Form(False),
    context=Depends(get_context),
    db: Session = Depends(get_db),
):
    user, _session = context
    data = await upload.read()
    if len(data) > 64 * 1024 * 1024:
        raise AppError("annotation import exceeds 64 MB; use scripts/import_annotations.py", 413)
    frame = pd.read_csv(io.BytesIO(data))
    return import_frame(db, frame, accept_verified=accept_verified, actor_id=user.id)


@router.post("/annotations/{annotation_id}/verify")
def verify(annotation_id: str, payload: LabelIn, context=Depends(get_context), db: Session = Depends(get_db)):
    user, _session = context
    return verify_annotation(db, annotation_id, payload.human_label, payload.confirm, user.id)
