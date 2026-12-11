from ml.sensitivity import _apply_uncertain_phrase_floor
from ml.sensitivity_rules import apply_rules

SAMPLES = {
    "public": "PUBLIC ANNOUNCEMENT. This information is approved for public release and may be freely shared.",
    "internal": "INTERNAL USE ONLY. This is an internal communication intended only for employees. This document is for internal circulation only.",
    "confidential": "This confidential document contains employee salary information, compensation details, and payroll records.",
    "restricted": "This restricted security document contains production server passwords, private encryption keys, and administrator credentials.",
}


def _uncertain(label: str) -> dict:
    return {
        "label": label,
        "source": "ml",
        "uncertain": True,
        "probabilities": {"public": 0.47, "internal": 0.16, "confidential": 0.34, "restricted": 0.03},
        "reasons": ["max probability 0.470 < 0.55"],
        "rule_hits": [],
        "detail": "",
    }


def test_explicit_demo_files_match_their_stated_class():
    for label, text in SAMPLES.items():
        ruled, hits = apply_rules(text)
        assert ruled == label, (label, ruled, hits)
        raised = _apply_uncertain_phrase_floor(_uncertain("public"), text)
        assert raised["label"] == label
        if label == "public":
            assert "phrase_floor" not in raised
        else:
            assert raised["model_label"] == "public"
            assert raised["source"] == "ml"
            assert raised["probabilities"]["public"] == 0.47


def test_a_confident_vote_is_not_replaced_by_a_phrase():
    estimate = _uncertain("public")
    estimate["uncertain"] = False
    assert _apply_uncertain_phrase_floor(estimate, SAMPLES["restricted"])["label"] == "public"


def test_a_phrase_cannot_lower_the_classifier_vote():
    assert _apply_uncertain_phrase_floor(_uncertain("confidential"), SAMPLES["public"])["label"] == "confidential"
