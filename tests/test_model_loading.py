import json

from ml.login_risk import clear_risk_cache, risk_model_status
from ml.sensitivity import clear_model_cache, sensitivity_model_status


def test_missing_models_stay_unloaded(settings_env):
    clear_model_cache()
    clear_risk_cache()
    sensitivity = sensitivity_model_status()
    risk = risk_model_status()
    assert sensitivity["loaded"] is False
    assert sensitivity["inference_checked"] is False
    assert "human-verified" in sensitivity["reason"]
    assert risk["loaded"] is False
    assert "Is Account Takeover" in risk["reason"]


def test_risk_status_is_true_only_after_a_real_inference(settings_env):
    import pandas as pd

    from backend.config import get_settings
    from ml.risk_model import save_risk_bundle, train_risk_frame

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
    bundle = train_risk_frame(pd.DataFrame(rows), n_estimators=15)
    save_risk_bundle(get_settings().models_dir, bundle)
    clear_risk_cache()
    status = risk_model_status()
    assert status["loaded"] is True
    assert status["inference_checked"] is True
    assert 0.0 <= status["probe_score"] <= 1.0


def test_broken_sensitivity_artifact_is_not_reported_as_loaded(settings_env):
    from pathlib import Path

    from backend.config import get_settings

    directory = Path(get_settings().models_dir)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "sensitivity.json").write_text(json.dumps({"trained_on": "human_verified_annotations"}), encoding="utf-8")
    (directory / "sensitivity.joblib").write_bytes(b"not a joblib model")
    clear_model_cache()
    status = sensitivity_model_status()
    assert status["loaded"] is False
    assert status["inference_checked"] is False


def test_relative_model_path_is_resolved_from_the_project_root(monkeypatch):
    from backend.config import ROOT, get_settings

    monkeypatch.setenv("MODELS_DIR", "./models")
    get_settings.cache_clear()
    try:
        assert get_settings().models_dir == str((ROOT / "models").resolve())
    finally:
        get_settings.cache_clear()
