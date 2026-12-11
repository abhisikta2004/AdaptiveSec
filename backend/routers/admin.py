"""Security-administrator routes. Role checks happen before any data is returned."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.deps import client_ip, require_admin
from backend.schemas import LabelIn, PolicyIn
from backend.services.admin_service import (
    audit,
    keys,
    list_all_files,
    overview,
    performance,
    policy,
    review_queue,
    risk,
    sensitivity,
    storage,
    update_policy,
)
from backend.services.audit import add_audit
from backend.services.file_service import verify_label
from backend.services.keys import rotate_keks

router = APIRouter()


@router.get("/admin/overview")
def overview_route(context=Depends(require_admin), db: Session = Depends(get_db)):
    return overview(db)


@router.get("/admin/sensitivity")
def sensitivity_route(context=Depends(require_admin), db: Session = Depends(get_db)):
    return sensitivity(db)


@router.get("/admin/risk")
def risk_route(context=Depends(require_admin), db: Session = Depends(get_db)):
    return risk(db)


@router.get("/admin/review")
def review_route(context=Depends(require_admin), db: Session = Depends(get_db)):
    return {"files": review_queue(db)}


@router.post("/admin/review/{file_id}")
def review_verify(file_id: str, payload: LabelIn, request: Request, context=Depends(require_admin), db: Session = Depends(get_db)):
    user, _session = context
    return verify_label(db, user, file_id, payload.human_label, payload.confirm, client_ip(request))


@router.get("/admin/policy")
def policy_route(context=Depends(require_admin), db: Session = Depends(get_db)):
    return policy(db)


@router.put("/admin/policy")
def policy_update(payload: PolicyIn, context=Depends(require_admin), db: Session = Depends(get_db)):
    return update_policy(db, payload.model_dump())


@router.get("/admin/keys")
def keys_route(context=Depends(require_admin), db: Session = Depends(get_db)):
    return {"keys": keys(db)}


@router.post("/admin/keys/rotate")
def rotate_route(request: Request, context=Depends(require_admin), db: Session = Depends(get_db)):
    user, _session = context
    result = rotate_keks(db)
    add_audit(
        db,
        actor_id=user.id,
        action="rotate_kek",
        resource_type="kek",
        resource_id=str(result["active_version"]),
        outcome="allow",
        detail=f"rewrapped_deks={result['rewrapped_deks']}; rewrapped_totp={result['rewrapped_totp']}",
        ip_address=client_ip(request),
    )
    return result


@router.get("/admin/storage")
def storage_route(context=Depends(require_admin), db: Session = Depends(get_db)):
    return storage(db)


@router.get("/admin/audit")
def audit_route(limit: int = 200, context=Depends(require_admin), db: Session = Depends(get_db)):
    return {"events": audit(db, max(1, min(limit, 1000)))}


@router.get("/admin/performance")
def performance_route(context=Depends(require_admin), db: Session = Depends(get_db)):
    return performance(db)


@router.get("/admin/files")
def files_route(context=Depends(require_admin), db: Session = Depends(get_db)):
    return {"files": list_all_files(db)}
