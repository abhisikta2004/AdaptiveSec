from security.policy import CostWeights, Thresholds, mandatory_floors, optimize, policy_meets


def test_public_low_risk_selects_lowest_cost_standard_policy():
    decision = optimize(
        predicted_label="public",
        sensitivity_source="ml",
        uncertain=False,
        uncertainty_detail={},
        risk_score=0.1,
        risk_source="test",
        risk_is_calibrated=True,
        security_requirement="auto",
        weights=CostWeights(),
        thresholds=Thresholds(),
        uncertainty_aware=True,
    )
    assert decision.policy_id == "p_standard_128"
    assert decision.review_required is False
    assert decision.explanation["selection_reason"].startswith("lowest estimated cost")


def test_uncertainty_upgrades_and_flags_review():
    decision = optimize(
        predicted_label="public",
        sensitivity_source="rule_prototype",
        uncertain=True,
        uncertainty_detail={"reasons": ["prototype"]},
        risk_score=0.1,
        risk_source="rule_prototype",
        risk_is_calibrated=False,
        security_requirement="auto",
        weights=CostWeights(),
        thresholds=Thresholds(),
        uncertainty_aware=True,
    )
    assert decision.effective_sensitivity == "internal"
    assert decision.review_required is True
    assert decision.policy_id == "p_internal_128"


def test_uncertainty_can_be_disabled_for_the_baseline():
    decision = optimize(
        predicted_label="public",
        sensitivity_source="rule_prototype",
        uncertain=True,
        uncertainty_detail={},
        risk_score=0.1,
        risk_source="rule_prototype",
        risk_is_calibrated=False,
        security_requirement="auto",
        weights=CostWeights(),
        thresholds=Thresholds(),
        uncertainty_aware=False,
    )
    assert decision.effective_sensitivity == "public"
    assert decision.review_required is False


def test_restricted_policy_is_forced():
    decision = optimize(
        predicted_label="restricted",
        sensitivity_source="ml",
        uncertain=False,
        uncertainty_detail={},
        risk_score=0.1,
        risk_source="test",
        risk_is_calibrated=True,
        security_requirement="auto",
        weights=CostWeights(),
        thresholds=Thresholds(),
        uncertainty_aware=True,
    )
    assert decision.policy_id == "p_restricted_256_mfa"
    assert decision.require_mfa is True
    assert decision.share_scope == "owner"


def test_cost_change_can_change_the_selected_feasible_policy():
    weights = CostWeights(aes_128=10, aes_256=0.1, tier_internal=0.1, tier_standard=0.1)
    decision = optimize(
        predicted_label="internal",
        sensitivity_source="ml",
        uncertain=False,
        uncertainty_detail={},
        risk_score=0.1,
        risk_source="test",
        risk_is_calibrated=True,
        security_requirement="auto",
        weights=weights,
        thresholds=Thresholds(),
        uncertainty_aware=True,
    )
    assert decision.aes_bits == 256
    floors = mandatory_floors("confidential", 0.1, "auto", Thresholds())
    assert policy_meets(128, "internal", False, "internal", floors) is False
    assert policy_meets(256, "confidential", False, "named", floors) is True


def test_high_risk_requires_mfa():
    decision = optimize(
        predicted_label="public",
        sensitivity_source="ml",
        uncertain=False,
        uncertainty_detail={},
        risk_score=0.93,
        risk_source="test",
        risk_is_calibrated=True,
        security_requirement="auto",
        weights=CostWeights(),
        thresholds=Thresholds(),
        uncertainty_aware=True,
    )
    assert decision.require_mfa is True
    assert decision.tier in {"confidential", "restricted"}
