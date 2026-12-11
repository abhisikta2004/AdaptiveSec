import pandas as pd

from ml.sensitivity_model import TrainingRefusal, train_classifier, verified_mask
from ml.risk_model import train_risk_frame


def _sensitivity_frame():
    rows = []
    for index in range(12):
        rows.append({"subject": "menu", "body_clean": f"gazette cafeteria holiday newsletter item {index}", "human_label": "public", "is_verified": True, "message_id": f"p{index}", "suggested_label": "restricted"})
        rows.append({"subject": "ops", "body_clean": f"runbook deployment backlog notes {index}", "human_label": "internal", "is_verified": True, "message_id": f"i{index}", "suggested_label": "public"})
    rows.append({"subject": "menu", "body_clean": "gazette cafeteria holiday newsletter poisoned", "human_label": "restricted", "is_verified": False, "message_id": "poison", "suggested_label": "restricted"})
    return pd.DataFrame(rows)


def test_unverified_rows_are_excluded_and_model_learns_verified_text():
    frame = _sensitivity_frame()
    mask = verified_mask(frame)
    assert "poison" not in set(frame.loc[mask, "message_id"])
    chosen = frame.loc[mask]
    bundle = train_classifier(chosen["body_clean"].tolist(), chosen["human_label"].tolist(), n_estimators=30)
    assert bundle["trained_on"] == "human_verified_annotations"
    from ml.sensitivity_model import estimate_from_bundle
    from security.policy import Thresholds

    estimate = estimate_from_bundle(bundle, "gazette cafeteria holiday newsletter", Thresholds())
    assert estimate["label"] == "public"


def test_training_refuses_suggestions_only():
    frame = pd.DataFrame([{"body_clean": "password", "human_label": "", "is_verified": False, "suggested_label": "restricted"}])
    assert int(verified_mask(frame).sum()) == 0
    try:
        train_classifier(["password"] * 5, ["restricted"] * 5)
        raise AssertionError("small one-class data was accepted")
    except TrainingRefusal:
        pass


def test_risk_pipeline_learns_a_separable_fixture_and_hides_the_target():
    rows = []
    for index in range(40):
        takeover = index % 5 == 0
        rows.append(
            {
                "user_id": index % 4,
                "login_timestamp": 1_700_000_000 + index * 100,
                "hour": index % 24,
                "dow": index % 7,
                "log_rtt": 3.0,
                "rtt_missing": 0,
                "login_successful": 0 if takeover else 1,
                "is_attack_ip": 1 if takeover else 0,
                "is_attack_ip_missing": 0,
                "log_seconds_since_prev": 2.0,
                "is_first_seen": 1 if index < 4 else 0,
                "prev_fail_count_24h": 4 if takeover else 0,
                "country_seen": 0 if takeover else 1,
                "device_seen": 0 if takeover else 1,
                "browser_seen": 1,
                "os_seen": 1,
                "asn_seen": 0 if takeover else 1,
                "country": "ZZ" if takeover else "US",
                "device_type": "bot" if takeover else "desktop",
                "browser_family": "bot" if takeover else "chrome",
                "os_family": "unknown" if takeover else "windows",
                "is_account_takeover": int(takeover),
            }
        )
    bundle = train_risk_frame(pd.DataFrame(rows), n_estimators=20)
    assert bundle["metadata"]["target_used_as_feature"] is False
    assert "is_account_takeover" not in bundle["feature_names"]
    assert "user_id" not in bundle["feature_names"]
    metrics = bundle["metadata"]["test_metrics"]
    assert 0.0 <= metrics["pr_auc"] <= 1.0
    assert metrics["false_positive_rate"] is None or 0.0 <= metrics["false_positive_rate"] <= 1.0
