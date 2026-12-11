"""Create tables, the first KEK, and the default cost configuration."""

from __future__ import annotations

from pathlib import Path

from backend.config import get_settings
from backend.database import get_engine, session_scope
from backend.models import Base
from backend.services.keys import ensure_active_kek
from backend.services.policy_config import ensure_policy


def initialize() -> None:
    settings = get_settings()
    for directory in (
        settings.data_dir,
        settings.kek_dir,
        settings.local_storage_dir,
        settings.models_dir,
        settings.results_dir,
        settings.datasets_dir,
        str(Path(settings.results_dir) / "figures"),
    ):
        Path(directory).mkdir(parents=True, exist_ok=True)
    Base.metadata.create_all(get_engine())
    with session_scope() as db:
        ensure_active_kek(db)
        ensure_policy(db)
