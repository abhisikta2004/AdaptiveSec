"""Load the verified sensitivity model, or say that it is unavailable."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import joblib

from backend.config import get_settings
from ml.sensitivity_model import VERIFIED_TRAINING, estimate_from_bundle
from ml.sensitivity_rules import apply_rules, rule_estimate
from security.policy import SENSITIVITY_LEVELS, Thresholds, sensitivity_rank

logger = logging.getLogger("adaptivesec.models")

_cache: dict = {}


def clear_model_cache() -> None:
    _cache.clear()


def sensitivity_model_status() -> dict:
    _load()
    return dict(_cache.get("status", {"loaded": False, "reason": "not checked"}))


def _load() -> dict | None:
    settings = get_settings()
    directory = Path(settings.models_dir)
    model_path = directory / "sensitivity.joblib"
    meta_path = directory / "sensitivity.json"
    stamp = None
    if model_path.exists() and meta_path.exists():
        stamp = (model_path.stat().st_mtime_ns, meta_path.stat().st_mtime_ns)
    if _cache.get("stamp") == stamp and "bundle" in _cache:
        return _cache["bundle"]
    if not model_path.exists() or not meta_path.exists():
        reason = (
            f"no sensitivity model at {model_path}. "
            "Training requires human-verified annotations. Suggested labels are not ground truth."
        )
        logger.info(reason)
        _remember(stamp, None, {"loaded": False, "reason": reason, "path": str(model_path), "inference_checked": False})
        return None
    try:
        metadata = json.loads(meta_path.read_text(encoding="utf-8"))
        if metadata.get("trained_on") != VERIFIED_TRAINING:
            reason = "model metadata is not human_verified_annotations, so it was not loaded"
            logger.error("%s (%s)", reason, meta_path)
            _remember(stamp, None, {"loaded": False, "reason": reason, "path": str(model_path), "inference_checked": False})
            return None
        stored = joblib.load(model_path)
        bundle = {
            "vectorizer": stored["vectorizer"],
            "classifier": stored["classifier"],
            "trained_on": VERIFIED_TRAINING,
            "probabilities_calibrated": bool(metadata.get("probabilities_calibrated")),
            "probability_source": metadata.get("probability_source", ""),
            "metadata": metadata,
        }
        probe = _probe_sensitivity(bundle)
    except Exception as exc:
        reason = f"sensitivity model at {model_path} failed to load or to run a test inference: {exc}"
        logger.exception(reason)
        _remember(stamp, None, {"loaded": False, "reason": reason, "path": str(model_path), "inference_checked": False})
        return None
    status = {
        "loaded": True,
        "reason": "loaded human-verified sensitivity model and completed a test inference",
        "path": str(model_path),
        "n_rows": metadata.get("n_rows"),
        "inference_checked": True,
        "probe_label": probe["label"],
        "probe_probabilities": probe["probabilities"],
    }
    logger.info("sensitivity model loaded from %s", model_path)
    _remember(stamp, bundle, status)
    return bundle


def _remember(stamp, bundle, status: dict) -> None:
    _cache.clear()
    _cache["stamp"] = stamp
    _cache["bundle"] = bundle
    _cache["status"] = status


def _probe_sensitivity(bundle: dict) -> dict:
    estimate = estimate_from_bundle(bundle, "holiday newsletter for visitors", Thresholds())
    label = estimate.get("label")
    probabilities = estimate.get("probabilities")
    if label not in SENSITIVITY_LEVELS:
        raise RuntimeError(f"test inference returned label {label!r}")
    if not isinstance(probabilities, dict) or not probabilities:
        raise RuntimeError("test inference did not return class probabilities")
    total = sum(float(value) for value in probabilities.values())
    if not 0.5 <= total <= 1.5:
        raise RuntimeError(f"class probabilities sum to {total}, not about 1")
    return estimate


def predict_sensitivity(text: str | None, thresholds: Thresholds, *, unread_reason: str | None = None) -> dict:
    if text is None:
        from ml.uncertainty import assess_uncertainty

        reason = unread_reason or "content could not be read as text"
        uncertainty = assess_uncertainty(
            None,
            calibrated=False,
            thresholds=thresholds,
            force_reason=reason,
        )
        return {
            "label": None,
            "source": "unreadable_content",
            "probabilities": None,
            "rule_hits": [],
            "detail": "no sensitivity class was predicted",
            **uncertainty,
        }
    bundle = _load()
    if bundle is None:
        return rule_estimate(text, thresholds)
    return _apply_uncertain_phrase_floor(estimate_from_bundle(bundle, text, thresholds), text)


def _apply_uncertain_phrase_floor(estimate: dict, text: str) -> dict:
    """Raise an uncertain classifier vote when the text states a higher class.

    The model probabilities stay as measured. A confident vote is not replaced.
    """

    if not estimate.get("uncertain") or estimate.get("label") not in SENSITIVITY_LEVELS:
        return estimate
    rule_label, hits = apply_rules(text)
    if not hits or sensitivity_rank(rule_label) <= sensitivity_rank(estimate["label"]):
        return estimate
    model_label = estimate["label"]
    raised = dict(estimate)
    raised["model_label"] = model_label
    raised["label"] = rule_label
    raised["rule_hits"] = hits
    raised["phrase_floor"] = rule_label
    note = (
        f"The classifier vote is uncertain ({model_label}). "
        f"Explicit phrases raised the class to {rule_label}: {', '.join(hits)}. "
        "The phrase floor is a handling rule, not a change to the model probabilities."
    )
    raised["detail"] = note
    raised["reasons"] = [*list(estimate.get("reasons") or []), note]
    return raised
