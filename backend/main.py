"""FastAPI application factory."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from backend.bootstrap import initialize
from backend.errors import AppError
from backend.routers import admin, annotations, auth, files
from ml.login_risk import risk_model_status
from ml.sensitivity import sensitivity_model_status
from storage.runtime import get_router


@asynccontextmanager
async def lifespan(_app: FastAPI):
    import logging

    log = logging.getLogger("adaptivesec.models")
    log.setLevel(logging.INFO)
    if not log.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
        log.addHandler(handler)
    log.propagate = False
    initialize()
    log = logging.getLogger("adaptivesec.models")
    log.info("sensitivity model status: %s", sensitivity_model_status())
    log.info("risk model status: %s", risk_model_status())
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="AdaptiveSec",
        version="0.1.0",
        summary="Uncertainty-aware adaptive encryption research service",
        lifespan=lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://127.0.0.1:8000", "http://localhost:8000"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def disable_dashboard_cache(request, call_next):
        response = await call_next(request)
        if request.url.path == "/" or request.url.path.startswith("/static"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(AppError)
    async def handle_app_error(_request, exc: AppError):
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})

    @app.get("/api/health")
    def health():
        router = get_router()
        minio_reachable = False
        if router.minio is not None:
            minio_reachable = router.minio.healthy()
        sensitivity = sensitivity_model_status()
        risk = risk_model_status()
        if not sensitivity.get("loaded"):
            from sqlalchemy import func, select

            from backend.database import session_scope
            from backend.models import Annotation

            with session_scope() as db:
                verified = int(db.scalar(select(func.count()).select_from(Annotation).where(Annotation.is_verified.is_(True))) or 0)
            sensitivity = dict(sensitivity)
            sensitivity["verified_annotations"] = verified
            sensitivity["reason"] = (
                f"{sensitivity['reason']} Verified annotations in the database: {verified}. "
                "Suggested labels are not used as training labels."
            )
        return {
            "status": "ok",
            "minio_enabled": router.minio is not None,
            "minio_reachable": minio_reachable,
            "sensitivity_model": sensitivity,
            "risk_model": risk,
            "local_fallback": "local_encrypted_fallback",
        }

    dashboard = Path(__file__).resolve().parents[1] / "dashboard" / "static"

    @app.get("/")
    def dashboard_page():
        return FileResponse(dashboard / "index.html", headers={"Cache-Control": "no-store"})

    app.mount("/static", StaticFiles(directory=dashboard), name="dashboard")
    app.include_router(auth.router, prefix="/api")
    app.include_router(files.router, prefix="/api")
    app.include_router(annotations.router, prefix="/api")
    app.include_router(admin.router, prefix="/api")
    return app
