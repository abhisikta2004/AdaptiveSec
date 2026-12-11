"""Score a local login from past events only."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import joblib

from backend.config import get_settings
from ml.rba import RAW_WARNING, empty_state, features_from_state, update_state
from ml.risk_model import RISK_TRAINING, score_feature_dict

logger = logging.getLogger("adaptivesec.models")

_cache: dict = {}


def clear_risk_cache() -> None:
    _cache.clear()


def risk_model_status() -> dict:
    load_risk_bundle()
    return dict(_cache.get("status", {"loaded": False, "reason": "no risk model has been trained"}))


def load_risk_bundle() -> dict | None:
    directory = Path(get_settings().models_dir)
    model_path = directory / "risk.joblib"
    meta_path = directory / "risk.json"
    stamp = None
    if model_path.exists() and meta_path.exists():
        stamp = (model_path.stat().st_mtime_ns, meta_path.stat().st_mtime_ns)
    if _cache.get("stamp") == stamp and "bundle" in _cache:
        return _cache["bundle"]
    if not model_path.exists() or not meta_path.exists():
        reason = f"no risk model at {model_path}. Training requires the RBA file and the Is Account Takeover column."
        logger.info(reason)
        _cache.update(stamp=stamp, bundle=None, status={"loaded": False, "reason": reason, "path": str(model_path), "inference_checked": False})
        return None
    try:
        metadata = json.loads(meta_path.read_text(encoding="utf-8"))
        if metadata.get("trained_on") != RISK_TRAINING:
            reason = "risk model metadata is not rba_is_account_takeover, so it was not loaded"
            logger.error("%s (%s)", reason, meta_path)
            _cache.update(stamp=stamp, bundle=None, status={"loaded": False, "reason": reason, "path": str(model_path), "inference_checked": False})
            return None
        stored = joblib.load(model_path)
        bundle = {**stored, "metadata": metadata, "trained_on": RISK_TRAINING}
        probe_score = _probe_risk(bundle)
    except Exception as exc:
        reason = f"risk model at {model_path} failed to load or to run a test inference: {exc}"
        logger.exception(reason)
        _cache.update(stamp=stamp, bundle=None, status={"loaded": False, "reason": reason, "path": str(model_path), "inference_checked": False})
        return None
    logger.info("risk model loaded from %s; probe score %.4f", model_path, probe_score)
    _cache.update(
        stamp=stamp,
        bundle=bundle,
        status={
            "loaded": True,
            "reason": "loaded RBA account-takeover model and completed a test inference",
            "path": str(model_path),
            "probabilities_calibrated": metadata.get("probabilities_calibrated"),
            "test_metrics": metadata.get("test_metrics"),
            "dataset_warning": metadata.get("dataset_warning", RAW_WARNING),
            "n_rows": metadata.get("n_rows"),
            "inference_checked": True,
            "probe_score": probe_score,
        },
    )
    return bundle


def _probe_risk(bundle: dict) -> float:
    features = features_from_state(
        empty_state(),
        {
            "login_timestamp": 1_580_000_000.0,
            "rtt": 20.0,
            "login_successful": True,
            "is_attack_ip": False,
            "country": "US",
            "asn": "0",
            "device_type": "desktop",
            "browser_family": "chrome",
            "os_family": "macos",
        },
    )
    score = float(
        score_feature_dict(
            bundle,
            features,
            {"country": "US", "device_type": "desktop", "browser_family": "chrome", "os_family": "macos"},
        )
    )
    if not 0.0 <= score <= 1.0:
        raise RuntimeError(f"test inference score {score} is outside 0 to 1")
    return score


def parse_user_agent(user_agent: str) -> tuple[str, str, str]:
    text = (user_agent or "").lower()
    if "ipad" in text or "tablet" in text:
        device = "tablet"
    elif "mobile" in text or "iphone" in text or "android" in text:
        device = "mobile"
    elif not text:
        device = "unknown"
    else:
        device = "desktop"
    if "edg/" in text or "edge" in text:
        browser = "edge"
    elif "chrome" in text or "crios" in text:
        browser = "chrome"
    elif "firefox" in text:
        browser = "firefox"
    elif "safari" in text:
        browser = "safari"
    else:
        browser = "unknown"
    if "windows" in text:
        operating_system = "windows"
    elif "android" in text:
        operating_system = "android"
    elif "iphone" in text or "ipad" in text:
        operating_system = "ios"
    elif "mac os" in text or "macintosh" in text:
        operating_system = "macos"
    elif "linux" in text:
        operating_system = "linux"
    else:
        operating_system = "unknown"
    return device, browser, operating_system


def _row_from_event(timestamp: float, success: bool, user_agent: str) -> dict:
    device, browser, operating_system = parse_user_agent(user_agent)
    return {
        "login_timestamp": float(timestamp),
        "rtt": None,
        "login_successful": bool(success),
        "is_attack_ip": None,
        "country": "",
        "asn": "",
        "device_type": device,
        "browser_family": browser,
        "os_family": operating_system,
    }


def score_local_login(past: list[dict], *, timestamp: float, success: bool, user_agent: str) -> dict:
    """Score one login. `past` must be earlier events; this function also ignores non-earlier rows."""

    state = empty_state()
    history = [event for event in past if float(event["timestamp"]) < float(timestamp)]
    history.sort(key=lambda event: float(event["timestamp"]))
    for event in history:
        row = _row_from_event(float(event["timestamp"]), bool(event["success"]), event.get("user_agent", ""))
        update_state(state, row)
    current = _row_from_event(timestamp, success, user_agent)
    features = features_from_state(state, current)
    categories = {
        "country": "",
        "device_type": current["device_type"],
        "browser_family": current["browser_family"],
        "os_family": current["os_family"],
    }
    bundle = load_risk_bundle()
    if bundle is None:
        score = 0.2
        reasons = ["rule prototype baseline; this score is not a calibrated probability"]
        if features["prev_fail_count_24h"] >= 3:
            score += 0.45
            reasons.append("three or more failed logins in the preceding 24 hours")
        if features["is_first_seen"] == 0 and features["device_seen"] == 0:
            score += 0.25
            reasons.append("device type was not present in earlier logins")
        return {
            "score": min(score, 0.99),
            "source": "rule_prototype",
            "calibrated": False,
            "reasons": reasons,
            "warning": "No RBA model is loaded. This heuristic is a prototype.",
        }
    score = score_feature_dict(bundle, features, categories)
    return {
        "score": float(score),
        "source": "xgboost_rba",
        "calibrated": bool(bundle["metadata"].get("probabilities_calibrated")),
        "reasons": ["score from the saved XGBoost model using only earlier login records"],
        "warning": (
            "This model was trained on the synthesized RBA dataset. Local application logins are out of domain. "
            + RAW_WARNING
        ),
    }
