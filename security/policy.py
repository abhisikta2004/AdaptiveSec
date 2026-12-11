"""Constrained lowest-cost policy selection.

Cost weights are operational estimates used only to rank policies that already
satisfy the mandatory floors. They are not measurements of encryption time.
"""

from __future__ import annotations

from dataclasses import dataclass, field

SENSITIVITY_LEVELS = ("public", "internal", "confidential", "restricted")
TIERS = ("standard", "internal", "confidential", "restricted")
TIER_FOR_RANK = {0: "standard", 1: "internal", 2: "confidential", 3: "restricted"}
SHARE_WIDTH = {"owner": 0, "named": 1, "internal": 2}
SECURITY_REQUIREMENTS = ("auto", "confidential_handling", "restricted_handling")


def sensitivity_rank(label: str | None) -> int | None:
    if label is None:
        return None
    if label not in SENSITIVITY_LEVELS:
        raise ValueError(f"unknown sensitivity label: {label}")
    return SENSITIVITY_LEVELS.index(label)


def tier_rank(tier: str) -> int:
    if tier not in TIERS:
        raise ValueError(f"unknown tier: {tier}")
    return TIERS.index(tier)


@dataclass(frozen=True)
class Thresholds:
    entropy: float = 0.55
    max_proba: float = 0.55
    margin: float = 0.15
    risk_mfa: float = 0.70
    risk_elevated: float = 0.85


@dataclass(frozen=True)
class CostWeights:
    aes_128: float = 1.0
    aes_256: float = 1.35
    tier_standard: float = 1.0
    tier_internal: float = 1.6
    tier_confidential: float = 2.4
    tier_restricted: float = 3.5
    mfa: float = 0.8
    review: float = 2.0

    def tier_cost(self, tier: str) -> float:
        return {
            "standard": self.tier_standard,
            "internal": self.tier_internal,
            "confidential": self.tier_confidential,
            "restricted": self.tier_restricted,
        }[tier]


@dataclass(frozen=True)
class PolicySpec:
    policy_id: str
    aes_bits: int
    tier: str
    require_mfa: bool
    share_scope: str
    description: str


CANDIDATES: tuple[PolicySpec, ...] = (
    PolicySpec("p_standard_128", 128, "standard", False, "internal", "AES-128-GCM, standard tier, employee sharing"),
    PolicySpec("p_internal_128", 128, "internal", False, "internal", "AES-128-GCM, internal tier, employee sharing"),
    PolicySpec("p_internal_256", 256, "internal", False, "internal", "AES-256-GCM, internal tier, employee sharing"),
    PolicySpec("p_confidential_256", 256, "confidential", False, "named", "AES-256-GCM, confidential tier, named grants"),
    PolicySpec(
        "p_confidential_256_mfa",
        256,
        "confidential",
        True,
        "named",
        "AES-256-GCM, confidential tier, MFA, named grants",
    ),
    PolicySpec("p_restricted_256_mfa", 256, "restricted", True, "owner", "AES-256-GCM, restricted tier, MFA, owner only"),
)

STATIC_POLICY = PolicySpec(
    "static_aes256_confidential",
    256,
    "confidential",
    False,
    "named",
    "Fixed AES-256-GCM and confidential tier. The sensitivity estimate is ignored.",
)


@dataclass
class Floors:
    min_rank: int
    min_tier: str
    min_aes: int
    require_mfa: bool
    max_share: str
    reasons: list[str] = field(default_factory=list)


def share_floor(rank: int) -> str:
    if rank >= 3:
        return "owner"
    if rank >= 2:
        return "named"
    return "internal"


def mandatory_floors(
    sensitivity: str,
    risk_score: float | None,
    security_requirement: str,
    thresholds: Thresholds,
) -> Floors:
    if sensitivity not in SENSITIVITY_LEVELS:
        raise ValueError(sensitivity)
    if security_requirement not in SECURITY_REQUIREMENTS:
        raise ValueError(security_requirement)
    rank = sensitivity_rank(sensitivity)
    assert rank is not None
    reasons: list[str] = [f"base sensitivity {sensitivity}"]
    if security_requirement == "confidential_handling" and rank < 2:
        rank = 2
        reasons.append("caller security requirement confidential_handling")
    elif security_requirement == "restricted_handling" and rank < 3:
        rank = 3
        reasons.append("caller security requirement restricted_handling")
    if risk_score is None:
        if rank < 1:
            rank = 1
            reasons.append("authentication risk was not available; floor raised to internal")
    elif risk_score >= thresholds.risk_elevated and rank < 2:
        rank = 2
        reasons.append(
            f"authentication risk {risk_score:.3f} is at or above the elevated threshold {thresholds.risk_elevated:.2f}"
        )
    require_mfa = False
    if rank >= 3:
        require_mfa = True
        reasons.append("restricted protection requires MFA before decryption")
    if risk_score is not None and risk_score >= thresholds.risk_mfa:
        if not require_mfa:
            reasons.append(
                f"authentication risk {risk_score:.3f} is at or above the MFA threshold {thresholds.risk_mfa:.2f}"
            )
        require_mfa = True
    return Floors(
        min_rank=rank,
        min_tier=TIER_FOR_RANK[rank],
        min_aes=256 if rank >= 2 else 128,
        require_mfa=require_mfa,
        max_share=share_floor(rank),
        reasons=reasons,
    )


def _rejection(spec: PolicySpec, floors: Floors) -> str | None:
    if spec.aes_bits < floors.min_aes:
        return f"AES-{spec.aes_bits} is below the AES-{floors.min_aes} floor"
    if tier_rank(spec.tier) < tier_rank(floors.min_tier):
        return f"tier {spec.tier} is below the {floors.min_tier} floor"
    if floors.require_mfa and not spec.require_mfa:
        return "MFA is mandatory and this policy does not require it"
    if SHARE_WIDTH[spec.share_scope] > SHARE_WIDTH[floors.max_share]:
        return f"share scope {spec.share_scope} is wider than {floors.max_share}"
    return None


def policy_cost(spec: PolicySpec, weights: CostWeights, review_required: bool) -> float:
    cost = weights.aes_128 if spec.aes_bits == 128 else weights.aes_256
    cost += weights.tier_cost(spec.tier)
    if spec.require_mfa:
        cost += weights.mfa
    if review_required:
        cost += weights.review
    return float(cost)


def policy_meets(aes_bits: int, tier: str, require_mfa: bool, share_scope: str, floors: Floors) -> bool:
    spec = PolicySpec("check", aes_bits, tier, require_mfa, share_scope, "")
    return _rejection(spec, floors) is None


@dataclass
class PolicyDecision:
    policy_id: str
    aes_bits: int
    tier: str
    require_mfa: bool
    share_scope: str
    review_required: bool
    effective_sensitivity: str
    predicted_label: str | None
    sensitivity_source: str
    uncertain: bool
    estimated_cost: float
    explanation: dict


def upgrade_label(label: str) -> str:
    rank = sensitivity_rank(label)
    assert rank is not None
    return SENSITIVITY_LEVELS[min(rank + 1, len(SENSITIVITY_LEVELS) - 1)]


def optimize(
    *,
    predicted_label: str | None,
    sensitivity_source: str,
    uncertain: bool,
    uncertainty_detail: dict,
    risk_score: float | None,
    risk_source: str,
    risk_is_calibrated: bool,
    security_requirement: str,
    weights: CostWeights,
    thresholds: Thresholds,
    uncertainty_aware: bool,
) -> PolicyDecision:
    notes: list[str] = []
    if predicted_label is None:
        base = "confidential"
        notes.append(
            "No class was predicted. Unreadable content uses a confidential protection floor. "
            "That floor is a handling rule, not a classification."
        )
    else:
        base = predicted_label
    if uncertainty_aware and uncertain:
        review = True
        if predicted_label is None:
            effective = base
            notes.append("The document is flagged for review. The unreadable-content floor is already confidential.")
        else:
            effective = upgrade_label(base)
            notes.append(
                f"Uncertainty handling raised protection from {base} to {effective} and flagged the document for review."
            )
    else:
        review = False
        effective = base
        if uncertain:
            notes.append("The estimate is uncertain, and this decision path does not apply the uncertainty upgrade.")
    floors = mandatory_floors(effective, risk_score, security_requirement, thresholds)
    ranked: list[dict] = []
    feasible: list[tuple[float, PolicySpec]] = []
    for spec in CANDIDATES:
        reason = _rejection(spec, floors)
        cost = policy_cost(spec, weights, review)
        ranked.append(
            {
                "policy_id": spec.policy_id,
                "aes_bits": spec.aes_bits,
                "tier": spec.tier,
                "require_mfa": spec.require_mfa,
                "share_scope": spec.share_scope,
                "estimated_cost": round(cost, 4),
                "feasible": reason is None,
                "reject_reason": reason,
            }
        )
        if reason is None:
            feasible.append((cost, spec))
    if not feasible:
        raise RuntimeError("no policy satisfies the mandatory floors")
    feasible.sort(key=lambda item: (item[0], tier_rank(item[1].tier), item[1].aes_bits, item[1].policy_id))
    selected_cost, selected = feasible[0]
    explanation = {
        "optimizer": "constrained_lowest_cost",
        "uncertainty_aware": uncertainty_aware,
        "predicted_label": predicted_label,
        "sensitivity_source": sensitivity_source,
        "uncertain": uncertain,
        "uncertainty": uncertainty_detail,
        "effective_sensitivity": effective,
        "review_required": review,
        "risk_score": None if risk_score is None else float(risk_score),
        "risk_source": risk_source,
        "risk_is_calibrated": bool(risk_is_calibrated),
        "security_requirement": security_requirement,
        "floors": {
            "min_tier": floors.min_tier,
            "min_aes": floors.min_aes,
            "require_mfa": floors.require_mfa,
            "max_share": floors.max_share,
            "reasons": floors.reasons,
        },
        "cost_note": (
            "Costs are operational estimates used to rank policies that already meet the floors. "
            "They are not measurements of encryption time."
        ),
        "notes": notes,
        "candidates": ranked,
        "selected_policy_id": selected.policy_id,
        "selection_reason": "lowest estimated cost among policies that satisfy every mandatory floor",
    }
    return PolicyDecision(
        policy_id=selected.policy_id,
        aes_bits=selected.aes_bits,
        tier=selected.tier,
        require_mfa=selected.require_mfa,
        share_scope=selected.share_scope,
        review_required=review,
        effective_sensitivity=effective,
        predicted_label=predicted_label,
        sensitivity_source=sensitivity_source,
        uncertain=uncertain,
        estimated_cost=float(selected_cost),
        explanation=explanation,
    )


def static_decision(
    *,
    predicted_label: str | None,
    sensitivity_source: str,
    uncertain: bool,
    uncertainty_detail: dict,
) -> PolicyDecision:
    spec = STATIC_POLICY
    return PolicyDecision(
        policy_id=spec.policy_id,
        aes_bits=spec.aes_bits,
        tier=spec.tier,
        require_mfa=spec.require_mfa,
        share_scope=spec.share_scope,
        review_required=False,
        effective_sensitivity="confidential",
        predicted_label=predicted_label,
        sensitivity_source=sensitivity_source,
        uncertain=uncertain,
        estimated_cost=policy_cost(spec, CostWeights(), False),
        explanation={
            "optimizer": "static_fixed_policy",
            "uncertainty_aware": False,
            "applied": "Fixed AES-256-GCM and confidential tier. The sensitivity estimate is recorded and is not used.",
            "predicted_label": predicted_label,
            "sensitivity_source": sensitivity_source,
            "uncertain": uncertain,
            "uncertainty": uncertainty_detail,
            "review_required": False,
            "candidates": [],
            "selected_policy_id": spec.policy_id,
            "cost_note": "The static baseline does not consult the cost optimizer.",
        },
    )
