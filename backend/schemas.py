"""API request bodies."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class RegisterIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    username: str = Field(pattern=r"^[A-Za-z0-9_.-]{3,32}$")
    password: str = Field(min_length=12, max_length=128)


class LoginIn(BaseModel):
    username: str
    password: str
    otp: str | None = None


class OtpIn(BaseModel):
    otp: str = Field(min_length=6, max_length=8)


class GrantIn(BaseModel):
    username: str = Field(pattern=r"^[A-Za-z0-9_.-]{3,32}$")


class LabelIn(BaseModel):
    human_label: str
    confirm: bool = False


class PredictIn(BaseModel):
    text: str = Field(min_length=1, max_length=200_000)
    security_requirement: str = "auto"


class PolicyIn(BaseModel):
    aes_128_cost: float = Field(gt=0)
    aes_256_cost: float = Field(gt=0)
    tier_standard_cost: float = Field(gt=0)
    tier_internal_cost: float = Field(gt=0)
    tier_confidential_cost: float = Field(gt=0)
    tier_restricted_cost: float = Field(gt=0)
    mfa_cost: float = Field(gt=0)
    review_cost: float = Field(gt=0)
    entropy_threshold: float = Field(gt=0, lt=1)
    max_proba_threshold: float = Field(gt=0, lt=1)
    margin_threshold: float = Field(gt=0, lt=1)
    risk_mfa_threshold: float = Field(gt=0, lt=1)
    risk_elevated_threshold: float = Field(gt=0, lt=1)
