"""Prototype keyword rules. Hits are suggestions, never verified labels."""

from __future__ import annotations

import re

from ml.uncertainty import assess_uncertainty
from security.policy import SENSITIVITY_LEVELS, Thresholds

RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "restricted",
        (
            "social security",
            "ssn",
            "password",
            "passphrase",
            "private key",
            "secret key",
            "bank account",
            "routing number",
            "credit card",
            "wire transfer",
            "seed phrase",
        ),
    ),
    (
        "confidential",
        (
            "salary",
            "compensation",
            "acquisition",
            "merger",
            "attorney",
            "privileged",
            "confidential",
            "board minutes",
            "non-public",
        ),
    ),
    (
        "internal",
        (
            "standup",
            "sprint backlog",
            "project plan",
            "staff only",
            "internal only",
            "internal use only",
            "internal communication",
            "internal circulation",
        ),
    ),
)


def _contains(text: str, phrase: str) -> bool:
    # A trailing s matches simple plurals such as password/passwords.
    return re.search(rf"(?<!\w){re.escape(phrase)}s?(?!\w)", text) is not None


def apply_rules(text: str) -> tuple[str, list[str]]:
    lowered = text.lower()
    for label, phrases in RULES:
        hits = [phrase for phrase in phrases if _contains(lowered, phrase)]
        if hits:
            return label, hits
    return "public", []


def rule_estimate(text: str, thresholds: Thresholds) -> dict:
    label, hits = apply_rules(text)
    if label not in SENSITIVITY_LEVELS:
        raise RuntimeError("rule prototype returned an unknown label")
    uncertainty = assess_uncertainty(
        None,
        calibrated=False,
        thresholds=thresholds,
        force_reason="rule prototype has no probability distribution and is not a verified classifier",
    )
    reason = "no listed phrase matched; prototype suggestion is public" if not hits else "matched phrases: " + ", ".join(hits)
    return {
        "label": label,
        "source": "rule_prototype",
        "probabilities": None,
        "rule_hits": hits,
        "detail": reason,
        **uncertainty,
    }
