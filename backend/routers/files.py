"""File protection routes. Authorization is enforced here, not only in the dashboard."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from fastapi.responses import Response
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.deps import client_ip, get_context
from backend.schemas import GrantIn, LabelIn, PredictIn
from backend.services.file_service import (
    add_grant,
    download_file,
    get_file,
    list_my_files,
    preview_text,
    protect_upload,
    remove_grant,
    reprotect,
    safe_filename,
    verify_label,
)

router = APIRouter()


@router.post("/predict/sensitivity")
def predict(payload: PredictIn, context=Depends(get_context), db: Session = Depends(get_db)):
    _user, session = context
    return preview_text(
        db,
        payload.text,
        session.risk_score,
        session.risk_source or "unavailable",
        bool(session.risk_calibrated),
        payload.security_requirement,
    )


@router.post("/files")
async def upload_file(
    request: Request,
    upload: UploadFile = File(...),
    security_requirement: str = Form("auto"),
    context=Depends(get_context),
    db: Session = Depends(get_db),
):
    user, session = context
    data = await upload.read()
    return protect_upload(
        db,
        user,
        session,
        filename=upload.filename or "upload.bin",
        content_type=upload.content_type or "application/octet-stream",
        data=data,
        security_requirement=security_requirement,
        ip_address=client_ip(request),
    )


@router.get("/files")
def files(context=Depends(get_context), db: Session = Depends(get_db)):
    user, _session = context
    return {"files": list_my_files(db, user)}


@router.get("/files/{file_id}")
def file_detail(file_id: str, context=Depends(get_context), db: Session = Depends(get_db)):
    user, _session = context
    return get_file(db, user, file_id)


@router.get("/files/{file_id}/download")
def download(file_id: str, request: Request, context=Depends(get_context), db: Session = Depends(get_db)):
    user, session = context
    payload, filename, content_type = download_file(db, user, session, file_id, client_ip(request))
    return Response(
        content=payload,
        media_type=content_type or "application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{safe_filename(filename)}"'},
    )


@router.post("/files/{file_id}/grants")
def grant(file_id: str, payload: GrantIn, request: Request, context=Depends(get_context), db: Session = Depends(get_db)):
    user, _session = context
    return add_grant(db, user, file_id, payload.username, client_ip(request))


@router.delete("/files/{file_id}/grants/{username}")
def revoke(file_id: str, username: str, request: Request, context=Depends(get_context), db: Session = Depends(get_db)):
    user, _session = context
    return remove_grant(db, user, file_id, username, client_ip(request))


@router.post("/files/{file_id}/label")
def label(file_id: str, payload: LabelIn, request: Request, context=Depends(get_context), db: Session = Depends(get_db)):
    user, _session = context
    return verify_label(db, user, file_id, payload.human_label, payload.confirm, client_ip(request))


@router.post("/files/{file_id}/reprotect")
def reprotect_route(file_id: str, request: Request, context=Depends(get_context), db: Session = Depends(get_db)):
    user, session = context
    return reprotect(db, user, session, file_id, client_ip(request))
