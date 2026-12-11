"""Environment configuration. A settings object reads the environment when it is created."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import AliasChoices, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[1]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    database_url: str = f"sqlite:///{(ROOT / 'data' / 'adaptivesec.db').as_posix()}"
    kek_dir: str = str(ROOT / "secrets")
    data_dir: str = str(ROOT / "data")
    local_storage_dir: str = str(ROOT / "data" / "ciphertext")
    models_dir: str = str(ROOT / "models")
    results_dir: str = str(ROOT / "results")
    datasets_dir: str = str(ROOT / "datasets")

    minio_enabled: bool = True
    minio_endpoint: str = "127.0.0.1:9000"
    minio_access_key: str = "adaptivesec"
    minio_secret_key: str = "adaptivesec-secret-change-me"
    minio_secure: bool = False
    minio_bucket: str = "adaptivesec"

    session_hours: int = 12
    max_upload_bytes: int = 20_000_000
    argon2_time_cost: int = 2
    argon2_memory_cost: int = 19456
    argon2_parallelism: int = 1
    allow_admin_registration: bool = False

    uncertainty_entropy_threshold: float = 0.55
    uncertainty_max_proba_threshold: float = 0.55
    uncertainty_margin_threshold: float = 0.15
    risk_mfa_threshold: float = 0.70
    risk_elevated_threshold: float = 0.85
    login_lockout_threshold: int = 8
    login_lockout_minutes: int = 15

    admin_username: str = Field(
        default="admin",
        validation_alias=AliasChoices("admin_username", "ADAPTIVESEC_ADMIN_USERNAME"),
    )
    admin_password: str = Field(
        default="",
        validation_alias=AliasChoices("admin_password", "ADAPTIVESEC_ADMIN_PASSWORD"),
    )
    employee_username: str = Field(
        default="employee",
        validation_alias=AliasChoices("employee_username", "ADAPTIVESEC_EMPLOYEE_USERNAME"),
    )
    employee_password: str = Field(
        default="",
        validation_alias=AliasChoices("employee_password", "ADAPTIVESEC_EMPLOYEE_PASSWORD"),
    )

    @model_validator(mode="after")
    def resolve_project_paths(self) -> "Settings":
        for name in ("kek_dir", "data_dir", "local_storage_dir", "models_dir", "results_dir", "datasets_dir"):
            path = Path(getattr(self, name)).expanduser()
            if not path.is_absolute():
                path = ROOT / path
            object.__setattr__(self, name, str(path.resolve()))
        url = self.database_url
        prefix = "sqlite:///"
        if url.startswith(prefix):
            location = url[len(prefix) :]
            if location and not location.startswith("/"):
                absolute = (ROOT / location).resolve().as_posix()
                object.__setattr__(self, "database_url", f"sqlite:///{absolute}")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
