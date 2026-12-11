import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("MINIO_ENABLED", "false")


@pytest.fixture
def settings_env(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{(tmp_path / 'app.db').as_posix()}")
    monkeypatch.setenv("KEK_DIR", str(tmp_path / "secrets"))
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("LOCAL_STORAGE_DIR", str(tmp_path / "cipher"))
    monkeypatch.setenv("MODELS_DIR", str(tmp_path / "models"))
    monkeypatch.setenv("RESULTS_DIR", str(tmp_path / "results"))
    monkeypatch.setenv("DATASETS_DIR", str(tmp_path / "datasets"))
    monkeypatch.setenv("MINIO_ENABLED", "false")
    monkeypatch.setenv("ARGON2_MEMORY_COST", "8192")
    monkeypatch.setenv("ARGON2_TIME_COST", "1")
    monkeypatch.setenv("ADAPTIVESEC_ADMIN_PASSWORD", "")
    monkeypatch.setenv("ADAPTIVESEC_EMPLOYEE_PASSWORD", "")
    from backend.config import get_settings
    from backend.database import reset_database_state
    from ml.login_risk import clear_risk_cache
    from ml.sensitivity import clear_model_cache
    from storage.runtime import reset_router

    reset_database_state()
    get_settings.cache_clear()
    reset_router()
    clear_model_cache()
    clear_risk_cache()
    yield tmp_path
    reset_database_state()
    get_settings.cache_clear()
    reset_router()
    clear_model_cache()
    clear_risk_cache()


@pytest.fixture
def client(settings_env):
    from fastapi.testclient import TestClient

    from backend.main import create_app

    with TestClient(create_app()) as test_client:
        yield test_client
