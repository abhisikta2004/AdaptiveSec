"""Persisted optimizer weights. Floors stay in code and cannot be disabled here."""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.models import PolicyConfig
from backend.services.keys import COST_NOTE
from backend.timeutil import utcnow
from security.policy import CostWeights, Thresholds


def ensure_policy(db: Session) -> PolicyConfig:
    row = db.get(PolicyConfig, 1)
    if row is not None:
        return row
    settings = get_settings()
    row = PolicyConfig(
        id=1,
        aes_128_cost=1.0,
        aes_256_cost=1.35,
        tier_standard_cost=1.0,
        tier_internal_cost=1.6,
        tier_confidential_cost=2.4,
        tier_restricted_cost=3.5,
        mfa_cost=0.8,
        review_cost=2.0,
        entropy_threshold=settings.uncertainty_entropy_threshold,
        max_proba_threshold=settings.uncertainty_max_proba_threshold,
        margin_threshold=settings.uncertainty_margin_threshold,
        risk_mfa_threshold=settings.risk_mfa_threshold,
        risk_elevated_threshold=settings.risk_elevated_threshold,
        cost_note=COST_NOTE,
        updated_at=utcnow(),
    )
    db.add(row)
    db.commit()
    return row


def weights_from(row: PolicyConfig) -> CostWeights:
    return CostWeights(
        aes_128=row.aes_128_cost,
        aes_256=row.aes_256_cost,
        tier_standard=row.tier_standard_cost,
        tier_internal=row.tier_internal_cost,
        tier_confidential=row.tier_confidential_cost,
        tier_restricted=row.tier_restricted_cost,
        mfa=row.mfa_cost,
        review=row.review_cost,
    )


def thresholds_from(row: PolicyConfig) -> Thresholds:
    return Thresholds(
        entropy=row.entropy_threshold,
        max_proba=row.max_proba_threshold,
        margin=row.margin_threshold,
        risk_mfa=row.risk_mfa_threshold,
        risk_elevated=row.risk_elevated_threshold,
    )


def policy_to_dict(row: PolicyConfig) -> dict:
    return {
        "aes_128_cost": row.aes_128_cost,
        "aes_256_cost": row.aes_256_cost,
        "tier_standard_cost": row.tier_standard_cost,
        "tier_internal_cost": row.tier_internal_cost,
        "tier_confidential_cost": row.tier_confidential_cost,
        "tier_restricted_cost": row.tier_restricted_cost,
        "mfa_cost": row.mfa_cost,
        "review_cost": row.review_cost,
        "entropy_threshold": row.entropy_threshold,
        "max_proba_threshold": row.max_proba_threshold,
        "margin_threshold": row.margin_threshold,
        "risk_mfa_threshold": row.risk_mfa_threshold,
        "risk_elevated_threshold": row.risk_elevated_threshold,
        "cost_note": row.cost_note,
        "updated_at": utcnow().isoformat() if row.updated_at is None else row.updated_at.isoformat(),
        "floors_are_mandatory": True,
        "floor_summary": [
            "public: at least AES-128-GCM and the standard tier",
            "internal: at least AES-128-GCM and the internal tier",
            "confidential: at least AES-256-GCM and the confidential tier; named grants only",
            "restricted: AES-256-GCM, restricted tier, MFA, owner only",
            "elevated authentication risk raises the floor to confidential and can require MFA",
            "an uncertain estimate is raised one level and flagged for review on the live path",
        ],
    }
