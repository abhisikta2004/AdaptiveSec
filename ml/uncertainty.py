"""Uncertainty from a class distribution. Missing distributions are uncertain."""

from __future__ import annotations

import math

from security.policy import Thresholds


def distribution_stats(probabilities: dict[str, float] | None) -> dict[str, float | None]:
    if not probabilities:
        return {"entropy": None, "normalized_entropy": None, "margin": None, "max_probability": None}
    values = [max(0.0, float(value)) for value in probabilities.values()]
    total = sum(values)
    if total <= 0 or len(values) == 0:
        return {"entropy": None, "normalized_entropy": None, "margin": None, "max_probability": None}
    probs = [value / total for value in values]
    entropy = 0.0
    for prob in probs:
        if prob > 0:
            entropy -= prob * math.log(prob)
    normalized = entropy / math.log(len(probs)) if len(probs) > 1 else 0.0
    ordered = sorted(probs, reverse=True)
    margin = ordered[0] - (ordered[1] if len(ordered) > 1 else 0.0)
    return {
        "entropy": float(entropy),
        "normalized_entropy": float(normalized),
        "margin": float(margin),
        "max_probability": float(ordered[0]),
    }


def assess_uncertainty(
    probabilities: dict[str, float] | None,
    *,
    calibrated: bool,
    thresholds: Thresholds,
    force_reason: str | None = None,
) -> dict:
    stats = distribution_stats(probabilities)
    reasons: list[str] = []
    uncertain = False
    if force_reason:
        uncertain = True
        reasons.append(force_reason)
    elif not probabilities:
        uncertain = True
        reasons.append("no probability distribution is available")
    else:
        if not calibrated:
            reasons.append("probabilities are not calibrated")
        normalized = stats["normalized_entropy"]
        maximum = stats["max_probability"]
        margin = stats["margin"]
        if normalized is not None and normalized >= thresholds.entropy:
            uncertain = True
            reasons.append(f"normalized entropy {normalized:.3f} >= {thresholds.entropy:.2f}")
        if maximum is not None and maximum < thresholds.max_proba:
            uncertain = True
            reasons.append(f"max probability {maximum:.3f} < {thresholds.max_proba:.2f}")
        if margin is not None and margin < thresholds.margin:
            uncertain = True
            reasons.append(f"top-two margin {margin:.3f} < {thresholds.margin:.2f}")
        if not any(reason.startswith("normalized") or reason.startswith("max") or reason.startswith("top-two") for reason in reasons):
            reasons.append("the distribution is inside the configured uncertainty thresholds")
    return {
        "uncertain": uncertain,
        "probabilities_calibrated": bool(calibrated) and probabilities is not None and force_reason is None,
        "reasons": reasons,
        **stats,
    }
