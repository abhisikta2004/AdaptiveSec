"""XGBoost account-takeover model with a chronological split and optional calibration."""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.isotonic import IsotonicRegression
from sklearn.metrics import average_precision_score, confusion_matrix, f1_score, precision_recall_fscore_support, roc_auc_score
from xgboost import XGBClassifier

from ml.rba import MODEL_FEATURES, RAW_WARNING, TARGET
from ml.sensitivity_model import TrainingRefusal

RISK_TRAINING = "rba_is_account_takeover"


def _maps_from_frame(frame: pd.DataFrame) -> dict[str, dict[str, int]]:
    maps: dict[str, dict[str, int]] = {}
    for column in ("country", "device_type", "browser_family", "os_family"):
        values = sorted({str(value) for value in frame[column].fillna("unknown").tolist() if str(value) not in {"", "nan"}})
        maps[column] = {value: index + 1 for index, value in enumerate(values)}
    return maps


def _apply_maps(frame: pd.DataFrame, maps: dict[str, dict[str, int]]) -> pd.DataFrame:
    encoded = frame.copy()
    encoded["country_code"] = encoded["country"].map(lambda value: maps["country"].get(str(value), 0)).astype(float)
    encoded["device_code"] = encoded["device_type"].map(lambda value: maps["device_type"].get(str(value), 0)).astype(float)
    encoded["browser_code"] = encoded["browser_family"].map(lambda value: maps["browser_family"].get(str(value), 0)).astype(float)
    encoded["os_code"] = encoded["os_family"].map(lambda value: maps["os_family"].get(str(value), 0)).astype(float)
    return encoded


def _metrics(y_true, probabilities, threshold: float) -> dict:
    predictions = (probabilities >= threshold).astype(int)
    precision, recall, f1, _ = precision_recall_fscore_support(y_true, predictions, average="binary", zero_division=0)
    matrix = confusion_matrix(y_true, predictions, labels=[0, 1])
    tn, fp, fn, tp = (int(value) for value in matrix.ravel())
    negative = tn + fp
    pr_auc = float(average_precision_score(y_true, probabilities)) if len(set(y_true)) > 1 else None
    roc = float(roc_auc_score(y_true, probabilities)) if len(set(y_true)) > 1 else None
    return {
        "threshold": float(threshold),
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "pr_auc": pr_auc,
        "roc_auc": roc,
        "false_positive_rate": None if negative == 0 else float(fp / negative),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
    }


def _choose_threshold(y_true, probabilities) -> float:
    best_threshold = 0.5
    best_f1 = -1.0
    for step in range(5, 96):
        threshold = step / 100
        score = f1_score(y_true, (probabilities >= threshold).astype(int), zero_division=0)
        if score > best_f1:
            best_f1 = float(score)
            best_threshold = threshold
    return best_threshold


def train_risk_frame(frame: pd.DataFrame, *, n_estimators: int = 200, n_jobs: int = 1, random_state: int = 42) -> dict:
    required = set(MODEL_FEATURES) - {"country_code", "device_code", "browser_code", "os_code"}
    required |= {"country", "device_type", "browser_family", "os_family", "login_timestamp", TARGET}
    missing = sorted(required - set(frame.columns))
    if missing:
        raise TrainingRefusal(f"feature table is missing columns: {missing}")
    if TARGET not in frame.columns:
        raise TrainingRefusal("Is Account Takeover target is missing; no substitute target was selected")
    ordered = frame.sort_values("login_timestamp", kind="mergesort").reset_index(drop=True)
    if len(ordered) < 30:
        raise TrainingRefusal("at least 30 feature rows are required")
    positives = int(ordered[TARGET].sum())
    if positives < 2 or positives > len(ordered) - 2:
        raise TrainingRefusal("both classes must be present before a model is saved")
    train_end = max(1, int(len(ordered) * 0.70))
    calib_end = max(train_end + 1, int(len(ordered) * 0.80))
    if calib_end >= len(ordered):
        calib_end = len(ordered) - 1
    train = ordered.iloc[:train_end]
    calib = ordered.iloc[train_end:calib_end]
    test = ordered.iloc[calib_end:]
    if train.empty or test.empty:
        raise TrainingRefusal("the chronological split left an empty train or test slice")
    if int(train[TARGET].sum()) < 1 or int(train[TARGET].sum()) == len(train):
        raise TrainingRefusal("the chronological training slice contains only one class; the model was not saved")
    maps = _maps_from_frame(train)
    train_x = _apply_maps(train, maps)[MODEL_FEATURES].to_numpy(dtype=np.float32)
    calib_x = _apply_maps(calib, maps)[MODEL_FEATURES].to_numpy(dtype=np.float32)
    test_x = _apply_maps(test, maps)[MODEL_FEATURES].to_numpy(dtype=np.float32)
    y_train = train[TARGET].to_numpy(dtype=int)
    y_calib = calib[TARGET].to_numpy(dtype=int)
    y_test = test[TARGET].to_numpy(dtype=int)
    if set(MODEL_FEATURES) & {TARGET, "user_id", "ip"}:
        raise TrainingRefusal("target or identifier leaked into the model features")
    negatives = int((y_train == 0).sum())
    positives = max(int((y_train == 1).sum()), 1)
    scale = negatives / positives
    classifier = XGBClassifier(
        n_estimators=n_estimators,
        max_depth=4,
        learning_rate=0.08,
        subsample=0.8,
        colsample_bytree=0.8,
        reg_lambda=1.0,
        objective="binary:logistic",
        eval_metric="aucpr",
        scale_pos_weight=scale,
        random_state=random_state,
        n_jobs=n_jobs,
        tree_method="hist",
        verbosity=0,
    )
    classifier.fit(train_x, y_train)
    calibrator = None
    calibration_note = "isotonic calibration skipped because the calibration slice does not contain both classes"
    raw_calib = classifier.predict_proba(calib_x)[:, 1] if len(calib_x) else np.array([])
    if len(y_calib) and len(set(y_calib.tolist())) > 1 and int(y_calib.sum()) >= 2:
        calibrator = IsotonicRegression(out_of_bounds="clip")
        calibrator.fit(raw_calib, y_calib)
        calibration_note = "isotonic calibration was fit on the chronological calibration slice and evaluated on the later test slice"
        calib_probabilities = calibrator.predict(raw_calib)
    else:
        calib_probabilities = raw_calib
    threshold = _choose_threshold(y_calib, calib_probabilities) if len(y_calib) else 0.5
    raw_test = classifier.predict_proba(test_x)[:, 1]
    test_probabilities = calibrator.predict(raw_test) if calibrator is not None else raw_test
    metrics = _metrics(y_test, test_probabilities, threshold) if len(y_test) else {}
    return {
        "classifier": classifier,
        "calibrator": calibrator,
        "category_maps": maps,
        "feature_names": list(MODEL_FEATURES),
        "threshold": threshold,
        "trained_on": RISK_TRAINING,
        "metadata": {
            "trained_on": RISK_TRAINING,
            "target": TARGET,
            "target_used_as_feature": False,
            "user_id_used_as_feature": False,
            "ip_used_as_feature": False,
            "feature_names": list(MODEL_FEATURES),
            "n_rows": int(len(ordered)),
            "n_train": int(len(train)),
            "n_calibration": int(len(calib)),
            "n_test": int(len(test)),
            "scale_pos_weight": scale,
            "split": "chronological_70_10_20",
            "calibration_note": calibration_note,
            "probabilities_calibrated": calibrator is not None,
            "test_metrics": metrics,
            "dataset_warning": RAW_WARNING,
        },
    }


def save_risk_bundle(directory: Path, bundle: dict) -> None:
    if bundle.get("trained_on") != RISK_TRAINING:
        raise TrainingRefusal("refusing to save a risk model that was not trained on the account-takeover target")
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "classifier": bundle["classifier"],
            "calibrator": bundle["calibrator"],
            "category_maps": bundle["category_maps"],
            "feature_names": bundle["feature_names"],
            "threshold": bundle["threshold"],
        },
        directory / "risk.joblib",
    )
    (directory / "risk.json").write_text(json.dumps(bundle["metadata"], indent=2), encoding="utf-8")


def score_feature_dict(bundle: dict, features: dict, categories: dict[str, str]) -> float:
    maps = bundle["category_maps"]
    row = dict(features)
    row["country_code"] = maps["country"].get(str(categories.get("country", "")), 0)
    row["device_code"] = maps["device_type"].get(str(categories.get("device_type", "unknown")), 0)
    row["browser_code"] = maps["browser_family"].get(str(categories.get("browser_family", "unknown")), 0)
    row["os_code"] = maps["os_family"].get(str(categories.get("os_family", "unknown")), 0)
    matrix = np.array([[float(row[name]) for name in bundle["feature_names"]]], dtype=np.float32)
    raw = float(bundle["classifier"].predict_proba(matrix)[0, 1])
    if bundle.get("calibrator") is not None:
        return float(bundle["calibrator"].predict([raw])[0])
    return raw
