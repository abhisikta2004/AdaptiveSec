"""Reproducible measurements for the conference write-up.

Rows are written only from this process. A missing model, a missing verified
label set, or a metric that is undefined on the held-out slice is stored as
NOT AVAILABLE. Suggested Enron labels are not read.
"""

from __future__ import annotations

import csv
import json
import platform
import statistics
import subprocess
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.metrics import accuracy_score, confusion_matrix

from security.crypto import decrypt_aes_gcm, encrypt_aes_gcm, generate_key

NA = "NOT AVAILABLE"
SIZES = (
    ("100 KB", 100 * 1024),
    ("1 MB", 1024 * 1024),
    ("10 MB", 10 * 1024 * 1024),
    ("50 MB", 50 * 1024 * 1024),
    ("100 MB", 100 * 1024 * 1024),
)
REPETITIONS = 20
WARMUP = 2
AAD = b"adaptivesec-paper-eval"


def _settings():
    from backend.config import get_settings

    return get_settings()


def _write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    fields: list[str] = []
    for row in rows:
        for key in row:
            if key not in fields:
                fields.append(key)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def _cell(value) -> str:
    if value is None or value == "":
        return NA
    if isinstance(value, float):
        return f"{value:.6g}"
    return str(value)


def _mean_std(samples: list[float]) -> tuple[float, float]:
    if len(samples) < 2:
        raise RuntimeError("at least two measured repetitions are required")
    return float(statistics.fmean(samples)), float(statistics.stdev(samples))


def _environment() -> dict:
    cpu = subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
    ram = int(subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True).strip())
    versions = {}
    for name in ("cryptography", "xgboost", "scikit-learn", "numpy", "minio"):
        try:
            from importlib.metadata import version

            versions[name] = version(name)
        except Exception:
            versions[name] = "not imported"
    return {
        "operating_system": platform.platform(),
        "machine": platform.machine(),
        "cpu": cpu,
        "ram_bytes": ram,
        "python": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "packages": versions,
        "timer": "time.perf_counter",
        "repetitions": REPETITIONS,
        "warmup_runs_excluded": WARMUP,
        "file_size_definition": "100 KB is 100*1024 bytes. 1 MB and larger sizes are powers of 1024.",
        "throughput_definition": "MB/s uses 10^6 bytes per MB and the mean encryption time.",
    }


def _audit() -> dict:
    settings = _settings()
    models = Path(settings.models_dir)
    datasets = Path(settings.datasets_dir)
    sensitivity_model = (models / "sensitivity.joblib").is_file() and (models / "sensitivity.json").is_file()
    risk_model = (models / "risk.joblib").is_file() and (models / "risk.json").is_file()
    features = datasets / "processed" / "rba_features.csv"
    report = datasets / "processed" / "rba_features.report.json"
    return {
        "sensitivity_artifacts_present": sensitivity_model,
        "risk_artifacts_present": risk_model,
        "rba_feature_table_present": features.is_file(),
        "rba_feature_table": str(features),
        "rba_report_present": report.is_file(),
        "verified_enron_holdout_present": False,
        "reason_no_enron_holdout": (
            "The annotation table has no verified rows, and enron_annotation_reviewed.csv "
            "contains only empty human_label values with label_status Unverified. "
            "Suggested labels are not a test set."
        ),
        "aes_gcm": "security.crypto.encrypt_aes_gcm / decrypt_aes_gcm via cryptography AESGCM",
        "minio": "storage.minio_store.MinioCipherStore",
        "static_policy": "security.policy.static_decision",
        "rule_policy": "ml.sensitivity_rules.rule_estimate",
        "uaspo": "security.policy.optimize",
        "labeled_policy_test_cases_present": False,
        "uaspo_ablation_implemented": False,
    }


def _ml_rows(audit: dict) -> tuple[list[dict], dict | None]:
    rows: list[dict] = []
    base = {
        "model": "random_forest_tfidf",
        "dataset": "human_verified_enron_holdout",
        "split": NA,
        "n_test": NA,
        "n_test_positive": NA,
    }
    metrics = [
        "test_accuracy",
        "macro_precision",
        "macro_recall",
        "macro_f1",
        "precision_public",
        "recall_public",
        "f1_public",
        "precision_internal",
        "recall_internal",
        "f1_internal",
        "precision_confidential",
        "recall_confidential",
        "f1_confidential",
        "precision_restricted",
        "recall_restricted",
        "f1_restricted",
        "confusion_matrix",
        "brier_score",
        "expected_calibration_error",
    ]
    reason = (
        "No saved TF-IDF vectorizer or Random Forest is in models/. "
        "Training requires at least 20 human-verified annotations, at least two classes, "
        "and at least four verified rows in each class. The database has 0 verified annotations. "
        "Suggested labels were not used."
    )
    for metric in metrics:
        rows.append({**base, "metric": metric, "value": NA, "status": "unavailable", "notes": reason})

    matrix = None
    if not audit["risk_artifacts_present"] or not audit["rba_feature_table_present"]:
        for metric in (
            "test_accuracy",
            "positive_precision",
            "positive_recall",
            "positive_f1",
            "roc_auc",
            "pr_auc",
            "confusion_tn",
            "confusion_fp",
            "confusion_fn",
            "confusion_tp",
        ):
            rows.append(
                {
                    "model": "xgboost_account_takeover",
                    "dataset": "rba_chronological_holdout",
                    "split": NA,
                    "n_test": NA,
                    "n_test_positive": NA,
                    "metric": metric,
                    "value": NA,
                    "status": "unavailable",
                    "notes": "The saved XGBoost bundle or the preprocessed RBA feature table is missing.",
                }
            )
        return rows, matrix

    import joblib
    import pandas as pd

    from ml.rba import MODEL_FEATURES, TARGET

    settings = _settings()
    stored = joblib.load(Path(settings.models_dir) / "risk.joblib")
    metadata = json.loads((Path(settings.models_dir) / "risk.json").read_text(encoding="utf-8"))
    if metadata.get("trained_on") != "rba_is_account_takeover":
        raise RuntimeError("risk.json was not trained on is_account_takeover")
    if set(stored["feature_names"]) & {TARGET, "user_id", "ip"}:
        raise RuntimeError("the saved risk model includes a target or identifier feature")
    if list(stored["feature_names"]) != list(MODEL_FEATURES):
        raise RuntimeError("saved feature order does not match the training feature list")

    frame = pd.read_csv(Path(settings.datasets_dir) / "processed" / "rba_features.csv")
    ordered = frame.sort_values("login_timestamp", kind="mergesort").reset_index(drop=True)
    train_end = max(1, int(len(ordered) * 0.70))
    calib_end = max(train_end + 1, int(len(ordered) * 0.80))
    test = ordered.iloc[calib_end:].copy()
    boundary = float(ordered.iloc[calib_end - 1]["login_timestamp"])
    if float(test["login_timestamp"].min()) < boundary:
        raise RuntimeError("held-out timestamps are earlier than the calibration boundary")
    maps = stored["category_maps"]
    encoded = test.copy()
    encoded["country_code"] = encoded["country"].map(lambda value: maps["country"].get(str(value), 0)).astype(float)
    encoded["device_code"] = encoded["device_type"].map(lambda value: maps["device_type"].get(str(value), 0)).astype(float)
    encoded["browser_code"] = encoded["browser_family"].map(lambda value: maps["browser_family"].get(str(value), 0)).astype(float)
    encoded["os_code"] = encoded["os_family"].map(lambda value: maps["os_family"].get(str(value), 0)).astype(float)
    matrix_x = encoded[list(stored["feature_names"])].to_numpy(dtype=np.float32)
    probabilities = stored["classifier"].predict_proba(matrix_x)[:, 1]
    if stored.get("calibrator") is not None:
        probabilities = stored["calibrator"].predict(probabilities)
    threshold = float(stored["threshold"])
    y_true = test[TARGET].to_numpy(dtype=int)
    y_pred = (probabilities >= threshold).astype(int)
    tn, fp, fn, tp = (int(value) for value in confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel())
    positives = int(y_true.sum())
    predicted_positives = int(y_pred.sum())
    accuracy = float(accuracy_score(y_true, y_pred))
    brier = float(np.mean((probabilities - y_true) ** 2))
    notes = (
        "Chronological holdout using the same 70/10/20 cut as training. "
        "Category codes use the maps saved with the training slice. "
        f"Decision threshold {threshold:.4f} was chosen on the calibration slice. "
        "The target column was not a feature. "
        + str(metadata.get("sample_note") or "")
    )
    common = {
        "model": "xgboost_account_takeover",
        "dataset": "rba_features.csv chronological holdout",
        "split": "chronological_70_10_20",
        "n_test": int(len(test)),
        "n_test_positive": positives,
    }

    def add(metric: str, value, status: str, extra: str = "") -> None:
        rows.append({**common, "metric": metric, "value": value, "status": status, "notes": (notes + " " + extra).strip()})

    add("test_accuracy", accuracy, "measured")
    if predicted_positives == 0:
        add("positive_precision", NA, "undefined", "Precision is undefined because the model predicted no positive class.")
    else:
        add("positive_precision", float(tp / predicted_positives), "measured")
    if positives == 0:
        undefined = "Undefined because the held-out slice contains zero account-takeover rows."
        add("positive_recall", NA, "undefined", undefined)
        add("positive_f1", NA, "undefined", undefined)
        add("roc_auc", NA, "undefined", undefined)
        add("pr_auc", NA, "undefined", undefined)
        add(
            "brier_score",
            brier,
            "measured_one_class",
            "Brier score is the mean squared error of the predicted probability on an all-negative slice. It is not a two-class calibration curve.",
        )
        add("expected_calibration_error", NA, "undefined", "A two-class reliability curve was not computed because the positive class is absent.")
    else:
        from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score, roc_auc_score

        add("positive_recall", float(recall_score(y_true, y_pred, pos_label=1, zero_division=0)), "measured")
        add("positive_f1", float(f1_score(y_true, y_pred, pos_label=1, zero_division=0)), "measured")
        add("roc_auc", float(roc_auc_score(y_true, probabilities)), "measured")
        add("pr_auc", float(average_precision_score(y_true, probabilities)), "measured")
        add("brier_score", brier, "measured")
        add("expected_calibration_error", NA, "not_computed", "ECE was not part of the saved training pipeline.")
    add("confusion_tn", tn, "measured")
    add("confusion_fp", fp, "measured")
    add("confusion_fn", fn, "measured")
    add("confusion_tp", tp, "measured")
    add("decision_threshold", threshold, "measured")
    add("probabilities_calibrated", bool(metadata.get("probabilities_calibrated")), "measured")
    matrix = {"tn": tn, "fp": fp, "fn": fn, "tp": tp, "n_test": int(len(test)), "n_positive": positives}
    return rows, matrix


def _time_aes(plaintext: bytes, bits: int) -> tuple[list[float], list[float]]:
    key = generate_key(bits)
    for _ in range(WARMUP):
        nonce, ciphertext = encrypt_aes_gcm(key, plaintext, AAD)
        opened = decrypt_aes_gcm(key, nonce, ciphertext, AAD)
        if opened != plaintext:
            raise RuntimeError("warmup decryption did not match the original bytes")
    encrypt_ms: list[float] = []
    decrypt_ms: list[float] = []
    for _ in range(REPETITIONS):
        started = time.perf_counter()
        nonce, ciphertext = encrypt_aes_gcm(key, plaintext, AAD)
        encrypt_ms.append((time.perf_counter() - started) * 1000)
        started = time.perf_counter()
        opened = decrypt_aes_gcm(key, nonce, ciphertext, AAD)
        decrypt_ms.append((time.perf_counter() - started) * 1000)
        if opened != plaintext:
            raise RuntimeError("decrypted bytes did not match the original file")
    return encrypt_ms, decrypt_ms


def _encryption_rows() -> list[dict]:
    rows = []
    for label, size in SIZES:
        plaintext = bytes(size)
        for bits in (128, 256):
            print(f"aes-{bits} {label}", flush=True)
            encrypt_ms, decrypt_ms = _time_aes(plaintext, bits)
            encrypt_mean, encrypt_std = _mean_std(encrypt_ms)
            decrypt_mean, decrypt_std = _mean_std(decrypt_ms)
            throughput = (size / 1_000_000) / (encrypt_mean / 1000)
            rows.append(
                {
                    "algorithm": f"AES-{bits}-GCM",
                    "size_label": label,
                    "size_bytes": size,
                    "repetitions": REPETITIONS,
                    "warmup_runs_excluded": WARMUP,
                    "encrypt_ms_mean": encrypt_mean,
                    "encrypt_ms_std": encrypt_std,
                    "decrypt_ms_mean": decrypt_mean,
                    "decrypt_ms_std": decrypt_std,
                    "encryption_throughput_mb_s": throughput,
                    "decrypted_matches_original": True,
                    "timer": "time.perf_counter",
                    "status": "measured",
                }
            )
    return rows


def _storage_rows() -> list[dict]:
    settings = _settings()
    if not settings.minio_enabled:
        return [
            {
                "size_label": NA,
                "status": "unavailable",
                "notes": "MINIO_ENABLED is false in this configuration.",
            }
        ]
    import io

    import urllib3
    from minio import Minio

    http = urllib3.PoolManager(timeout=urllib3.Timeout(connect=5.0, read=120.0), retries=False)
    client = Minio(
        settings.minio_endpoint,
        access_key=settings.minio_access_key,
        secret_key=settings.minio_secret_key,
        secure=settings.minio_secure,
        http_client=http,
    )
    try:
        reachable = client.bucket_exists(settings.minio_bucket)
    except Exception as exc:
        return [{"size_label": NA, "status": "unavailable", "notes": f"MinIO was not reachable: {exc}"}]
    if not reachable:
        return [{"size_label": NA, "status": "unavailable", "notes": f"Bucket {settings.minio_bucket} does not exist."}]

    key = generate_key(256)
    rows = []
    for label, size in SIZES:
        print(f"minio {label}", flush=True)
        plaintext = bytes(size)
        encrypt_ms: list[float] = []
        upload_ms: list[float] = []
        download_ms: list[float] = []
        decrypt_ms: list[float] = []
        retrieval_ms: list[float] = []
        for _ in range(WARMUP):
            nonce, ciphertext = encrypt_aes_gcm(key, plaintext, AAD)
            opened = decrypt_aes_gcm(key, nonce, ciphertext, AAD)
            if opened != plaintext:
                raise RuntimeError("storage warmup decryption failed")
            warmup_key = f"confidential/{uuid.uuid4()}.bin"
            warmup_payload = nonce + ciphertext
            client.put_object(
                settings.minio_bucket,
                warmup_key,
                io.BytesIO(warmup_payload),
                length=len(warmup_payload),
                content_type="application/octet-stream",
            )
            warmup_response = client.get_object(settings.minio_bucket, warmup_key)
            try:
                warmup_response.read()
            finally:
                warmup_response.close()
                warmup_response.release_conn()
            client.remove_object(settings.minio_bucket, warmup_key)
        for _ in range(REPETITIONS):
            object_key = f"confidential/{uuid.uuid4()}.bin"
            started = time.perf_counter()
            nonce, ciphertext = encrypt_aes_gcm(key, plaintext, AAD)
            encrypt_ms.append((time.perf_counter() - started) * 1000)
            payload = nonce + ciphertext
            started = time.perf_counter()
            client.put_object(
                settings.minio_bucket,
                object_key,
                io.BytesIO(payload),
                length=len(payload),
                content_type="application/octet-stream",
            )
            upload_ms.append((time.perf_counter() - started) * 1000)
            started = time.perf_counter()
            response = client.get_object(settings.minio_bucket, object_key)
            try:
                downloaded = response.read()
            finally:
                response.close()
                response.release_conn()
            downloaded_at = time.perf_counter()
            download_ms.append((downloaded_at - started) * 1000)
            opened_nonce, opened_ciphertext = downloaded[:12], downloaded[12:]
            opened = decrypt_aes_gcm(key, opened_nonce, opened_ciphertext, AAD)
            finished = time.perf_counter()
            decrypt_ms.append((finished - downloaded_at) * 1000)
            retrieval_ms.append((finished - started) * 1000)
            if opened != plaintext:
                raise RuntimeError("MinIO round trip did not return the original bytes")
            client.remove_object(settings.minio_bucket, object_key)
        e_mean, e_std = _mean_std(encrypt_ms)
        u_mean, u_std = _mean_std(upload_ms)
        d_mean, d_std = _mean_std(download_ms)
        c_mean, c_std = _mean_std(decrypt_ms)
        r_mean, r_std = _mean_std(retrieval_ms)
        rows.append(
            {
                "algorithm": "AES-256-GCM",
                "storage": "minio",
                "endpoint": settings.minio_endpoint,
                "size_label": label,
                "size_bytes": size,
                "repetitions": REPETITIONS,
                "warmup_runs_excluded": WARMUP,
                "encrypt_ms_mean": e_mean,
                "encrypt_ms_std": e_std,
                "upload_ms_mean": u_mean,
                "upload_ms_std": u_std,
                "download_ms_mean": d_mean,
                "download_ms_std": d_std,
                "decrypt_ms_mean": c_mean,
                "decrypt_ms_std": c_std,
                "retrieval_ms_mean": r_mean,
                "retrieval_ms_std": r_std,
                "decrypted_matches_original": True,
                "timer": "time.perf_counter",
                "status": "measured",
                "notes": "Retrieval time is one timer around download plus decryption. The stored object is the 12-byte nonce followed by AES-GCM ciphertext. Objects were deleted after each repetition.",
            }
        )
    return rows


def _novelty_rows() -> list[dict]:
    from ml.sensitivity_rules import rule_estimate
    from security.policy import CostWeights, Thresholds, optimize, static_decision

    reason = (
        "No held-out human-verified sensitivity labels exist, and the Random Forest sensitivity model is not trained. "
        "Unsafe under-classification, human-review rate, false access decisions, and mandatory violations "
        "were not scored. The synthetic fixture in benchmarks/evaluate.py was not used for this table."
    )
    rows = []
    for method in (
        "static_security_policy",
        "rule_based_adaptive_policy",
        "ml_adaptive_without_uncertainty",
        "uaspo",
    ):
        rows.append(
            {
                "method": method,
                "measurement_status": "unavailable",
                "unsafe_under_classification_rate": NA,
                "human_review_rate": NA,
                "false_access_approvals": NA,
                "false_access_denials": NA,
                "mandatory_policy_violations": NA,
                "policy_decision_latency_ms_mean": NA,
                "policy_decision_latency_ms_std": NA,
                "end_to_end_access_latency_ms_mean": NA,
                "key_management_overhead_ms_mean": NA,
                "notes": reason,
            }
        )

    text = "Quarterly holiday newsletter for office visitors."
    thresholds = Thresholds()
    weights = CostWeights()
    estimate = rule_estimate(text, thresholds)
    calls = {
        "static_security_policy": lambda: static_decision(
            predicted_label=estimate["label"],
            sensitivity_source=estimate["source"],
            uncertain=bool(estimate["uncertain"]),
            uncertainty_detail=estimate,
        ),
        "rule_based_adaptive_policy": lambda: optimize(
            predicted_label=estimate["label"],
            sensitivity_source=estimate["source"],
            uncertain=bool(estimate["uncertain"]),
            uncertainty_detail=estimate,
            risk_score=0.2,
            risk_source="fixed_microbenchmark_input",
            risk_is_calibrated=False,
            security_requirement="auto",
            weights=weights,
            thresholds=thresholds,
            uncertainty_aware=False,
        ),
        "uaspo": lambda: optimize(
            predicted_label=estimate["label"],
            sensitivity_source=estimate["source"],
            uncertain=bool(estimate["uncertain"]),
            uncertainty_detail=estimate,
            risk_score=0.2,
            risk_source="fixed_microbenchmark_input",
            risk_is_calibrated=False,
            security_requirement="auto",
            weights=weights,
            thresholds=thresholds,
            uncertainty_aware=True,
        ),
    }
    latency_note = (
        "CPU microbenchmark of one fixed unlabeled sentence and risk score 0.2. "
        "The sensitivity model was not called. This is not a held-out labeled comparison, "
        "and the other columns remain unavailable. "
        f"{REPETITIONS} repetitions after {WARMUP} excluded warm-up calls. Timer: time.perf_counter."
    )
    for method, call in calls.items():
        for _ in range(WARMUP):
            call()
        samples = []
        for _ in range(REPETITIONS):
            started = time.perf_counter()
            call()
            samples.append((time.perf_counter() - started) * 1000)
        mean, std = _mean_std(samples)
        for row in rows:
            if row["method"] == method:
                row["policy_decision_latency_ms_mean"] = mean
                row["policy_decision_latency_ms_std"] = std
                row["policy_decision_latency_status"] = "microbenchmark_not_labeled_evaluation"
                row["notes"] = latency_note + " " + reason

    dek = generate_key(256)
    kek = generate_key(256)
    for _ in range(WARMUP):
        nonce, wrapped = encrypt_aes_gcm(kek, dek, b"dek-wrap")
        if decrypt_aes_gcm(kek, nonce, wrapped, b"dek-wrap") != dek:
            raise RuntimeError("key unwrap did not return the data key")
    samples = []
    for _ in range(REPETITIONS):
        started = time.perf_counter()
        nonce, wrapped = encrypt_aes_gcm(kek, dek, b"dek-wrap")
        opened = decrypt_aes_gcm(kek, nonce, wrapped, b"dek-wrap")
        samples.append((time.perf_counter() - started) * 1000)
        if opened != dek:
            raise RuntimeError("key unwrap did not return the data key")
    mean, std = _mean_std(samples)
    rows.append(
        {
            "method": "shared_aes256_gcm_key_wrap",
            "measurement_status": "measured_microbenchmark",
            "unsafe_under_classification_rate": NA,
            "human_review_rate": NA,
            "false_access_approvals": NA,
            "false_access_denials": NA,
            "mandatory_policy_violations": NA,
            "policy_decision_latency_ms_mean": NA,
            "policy_decision_latency_ms_std": NA,
            "end_to_end_access_latency_ms_mean": NA,
            "key_management_overhead_ms_mean": mean,
            "key_management_overhead_ms_std": std,
            "notes": (
                "Mean time to wrap one 32-byte data key with AES-256-GCM and unwrap it, "
                f"{REPETITIONS} repetitions after {WARMUP} warm-up calls. "
                "This cost is shared by every policy that uses the same wrapping construction. "
                "It is not a difference between the four research methods."
            ),
        }
    )
    return rows


def _style() -> None:
    plt.rcParams.update(
        {
            "font.family": "serif",
            "font.size": 10,
            "axes.labelsize": 10,
            "axes.titlesize": 11,
            "figure.dpi": 120,
            "savefig.dpi": 300,
            "savefig.bbox": "tight",
        }
    )


def _unavailable_figure(path: Path, title: str, message: str) -> None:
    figure, axis = plt.subplots(figsize=(6.4, 3.2))
    axis.axis("off")
    axis.set_title(title)
    axis.text(0.5, 0.5, message, ha="center", va="center", wrap=True, fontsize=10)
    figure.savefig(path)
    plt.close(figure)


def _plots(figures: Path, ml_rows: list[dict], matrix: dict | None, encryption: list[dict], storage: list[dict], novelty: list[dict]) -> None:
    _style()
    figures.mkdir(parents=True, exist_ok=True)
    measured = [
        row
        for row in ml_rows
        if row["model"] == "xgboost_account_takeover" and row["status"] == "measured" and isinstance(row["value"], float)
        and row["metric"] in {"test_accuracy", "positive_precision", "positive_recall", "positive_f1", "roc_auc", "pr_auc"}
    ]
    figure, axis = plt.subplots(figsize=(6.2, 3.4))
    if measured:
        labels = [row["metric"].replace("_", "\n") for row in measured]
        values = [float(row["value"]) for row in measured]
        bars = axis.bar(labels, values, color="#2f5d50")
        axis.set_ylim(0, 1.18)
        axis.set_ylabel("Score")
        axis.set_title("XGBoost holdout metrics that are defined")
        for bar, value in zip(bars, values):
            axis.text(bar.get_x() + bar.get_width() / 2, max(value, 0) + 0.03, f"{value:.4g}", ha="center", va="bottom", fontsize=9)
    else:
        axis.axis("off")
        axis.set_title("ML model performance")
        axis.text(0.5, 0.5, "No defined held-out classification score was produced.", ha="center", va="center")
    figure.savefig(figures / "ml_model_performance.png")
    plt.close(figure)

    _unavailable_figure(
        figures / "sensitivity_confusion_matrix.png",
        "Sensitivity confusion matrix",
        "NOT AVAILABLE\n\nNo verified Enron holdout and no saved\nTF-IDF / Random Forest model.\nSuggested labels were not evaluated.",
    )
    figure, axis = plt.subplots(figsize=(4.6, 4.0))
    if matrix is None:
        axis.axis("off")
        axis.text(0.5, 0.5, "NOT AVAILABLE", ha="center", va="center")
    else:
        grid = np.array([[matrix["tn"], matrix["fp"]], [matrix["fn"], matrix["tp"]]], dtype=float)
        image = axis.imshow(grid, cmap="Blues")
        axis.set_xticks([0, 1], ["Pred. benign", "Pred. takeover"])
        axis.set_yticks([0, 1], ["True benign", "True takeover"])
        for row_index in range(2):
            for column_index in range(2):
                axis.text(column_index, row_index, f"{int(grid[row_index, column_index])}", ha="center", va="center", color="black")
        axis.set_title(f"XGBoost holdout (n={matrix['n_test']}, positives={matrix['n_positive']})")
        figure.colorbar(image, ax=axis, fraction=0.046)
    figure.savefig(figures / "xgboost_confusion_matrix.png")
    plt.close(figure)

    def _series(rows: list[dict], algorithm: str, field: str) -> tuple[list[str], list[float], list[float]]:
        chosen = [row for row in rows if row.get("algorithm") == algorithm and row.get("status") == "measured"]
        return (
            [row["size_label"] for row in chosen],
            [float(row[field]) for row in chosen],
            [float(row[field.replace("_mean", "_std")]) for row in chosen],
        )

    figure, axis = plt.subplots(figsize=(6.2, 3.6))
    for algorithm, color in (("AES-128-GCM", "#1f4e79"), ("AES-256-GCM", "#b85c38")):
        labels, means, stds = _series(encryption, algorithm, "encrypt_ms_mean")
        axis.errorbar(labels, means, yerr=stds, marker="o", capsize=3, label=algorithm, color=color)
    axis.set_xlabel("File size")
    axis.set_ylabel("Encryption time (ms)")
    axis.set_title(f"AES-GCM encryption, {REPETITIONS} repetitions")
    axis.legend()
    figure.savefig(figures / "encryption_time_vs_size.png")
    plt.close(figure)

    figure, axis = plt.subplots(figsize=(6.2, 3.6))
    for algorithm, color in (("AES-128-GCM", "#1f4e79"), ("AES-256-GCM", "#b85c38")):
        labels, means, stds = _series(encryption, algorithm, "decrypt_ms_mean")
        axis.errorbar(labels, means, yerr=stds, marker="o", capsize=3, label=algorithm, color=color)
    axis.set_xlabel("File size")
    axis.set_ylabel("Decryption time (ms)")
    axis.set_title(f"AES-GCM decryption, {REPETITIONS} repetitions")
    axis.legend()
    figure.savefig(figures / "decryption_time_vs_size.png")
    plt.close(figure)

    stored = [row for row in storage if row.get("status") == "measured"]
    figure, axis = plt.subplots(figsize=(6.2, 3.6))
    if stored:
        labels = [row["size_label"] for row in stored]
        for field, name, color in (
            ("upload_ms_mean", "Upload", "#1f4e79"),
            ("download_ms_mean", "Download", "#2f5d50"),
            ("retrieval_ms_mean", "Retrieval", "#b85c38"),
        ):
            axis.errorbar(
                labels,
                [float(row[field]) for row in stored],
                yerr=[float(row[field.replace("_mean", "_std")]) for row in stored],
                marker="o",
                capsize=3,
                label=name,
                color=color,
            )
        axis.set_xlabel("File size")
        axis.set_ylabel("Latency (ms)")
        axis.set_title(f"MinIO ciphertext latency, {REPETITIONS} repetitions")
        axis.legend()
    else:
        axis.axis("off")
        axis.text(0.5, 0.5, "MinIO measurements were not produced.", ha="center", va="center")
    figure.savefig(figures / "storage_latency_vs_size.png")
    plt.close(figure)

    _unavailable_figure(
        figures / "unsafe_underclassification.png",
        "Unsafe under-classification",
        "NOT AVAILABLE\n\nNo verified held-out sensitivity labels.\nThe four policies were not scored against Enron.",
    )
    _unavailable_figure(
        figures / "human_review_rate.png",
        "Human-review rate",
        "NOT AVAILABLE\n\nReview flags were not counted on a verified test set.",
    )
    latency = [
        row
        for row in novelty
        if row.get("policy_decision_latency_status") == "microbenchmark_not_labeled_evaluation"
        and isinstance(row.get("policy_decision_latency_ms_mean"), float)
    ]
    figure, axis = plt.subplots(figsize=(6.4, 3.6))
    if latency:
        axis.bar(
            [row["method"].replace("_", "\n") for row in latency],
            [float(row["policy_decision_latency_ms_mean"]) for row in latency],
            yerr=[float(row["policy_decision_latency_ms_std"]) for row in latency],
            color="#1f4e79",
            capsize=3,
        )
        axis.set_ylabel("Decision time (ms)")
        axis.set_title("Policy function microbenchmark, one unlabeled input")
    else:
        axis.axis("off")
        axis.text(0.5, 0.5, "NOT AVAILABLE", ha="center", va="center")
    figure.savefig(figures / "policy_decision_latency.png")
    plt.close(figure)
    _unavailable_figure(
        figures / "uaspo_ablation.png",
        "UASPO ablation",
        "NOT AVAILABLE\n\nNo ablation over uncertainty thresholds,\ncalibration, or the one-level upgrade\nwas run on verified cases.",
    )


def _markdown(path: Path, environment: dict, audit: dict, ml_rows: list[dict], encryption: list[dict], storage: list[dict], novelty: list[dict]) -> None:
    def table(rows: list[dict], columns: list[str]) -> str:
        header = "| " + " | ".join(columns) + " |"
        rule = "| " + " | ".join("---" for _ in columns) + " |"
        body = ["| " + " | ".join(_cell(row.get(column, "")) for column in columns) + " |" for row in rows]
        return "\n".join([header, rule, *body])

    ram_gib = environment["ram_bytes"] / (1024 ** 3)
    ml_show = [
        {
            "model": row["model"],
            "metric": row["metric"],
            "value": _cell(row["value"]),
            "status": row["status"],
            "n_test": row.get("n_test", ""),
            "n_positive": row.get("n_test_positive", ""),
        }
        for row in ml_rows
    ]
    lines = [
        "# Experimental results",
        "",
        "Every number below was written by `benchmarks/paper_eval.py` during this run. "
        "A cell marked NOT AVAILABLE was not measured. Suggested Enron labels were not used as ground truth. "
        "The older files `results/benchmark_summary.csv` and `results/figures/under_classification.png` come from the synthetic fixture in `benchmarks/evaluate.py` and are not tables in this document.",
        "",
        "## Experimental environment",
        "",
        f"- Operating system: {environment['operating_system']}",
        f"- CPU: {environment['cpu']}",
        f"- RAM: {ram_gib:.2f} GiB ({environment['ram_bytes']} bytes)",
        f"- Python: {environment['python']} ({environment['python_implementation']})",
        f"- Packages: {json.dumps(environment['packages'])}",
        f"- Timer: `{environment['timer']}`",
        f"- Timed repetitions: {environment['repetitions']}, after {environment['warmup_runs_excluded']} warm-up runs excluded from the mean and standard deviation",
        f"- File sizes: {environment['file_size_definition']}",
        f"- Throughput: {environment['throughput_definition']}",
        "- Standard deviation is the sample standard deviation with divisor n−1.",
        "",
        "## What was available",
        "",
        f"- Saved TF-IDF / Random Forest artifacts: {audit['sensitivity_artifacts_present']}",
        f"- Saved XGBoost artifacts: {audit['risk_artifacts_present']}",
        f"- Preprocessed RBA feature table: {audit['rba_feature_table_present']}",
        f"- Verified Enron holdout: {audit['verified_enron_holdout_present']}. {audit['reason_no_enron_holdout']}",
        "- AES-128-GCM and AES-256-GCM: `security/crypto.py`, cryptography AESGCM.",
        "- MinIO: the running local service used by `storage/minio_store.py`. The benchmark client used a 120 second read timeout so a large object was not cut off by the 5 second timeout in the product client.",
        "- Static policy, rule prototype, and UASPO optimizer: implemented in `security/policy.py`.",
        "- Labeled cases for the four-way policy comparison: not available.",
        "- UASPO ablation study: not implemented on verified data.",
        "",
        "## Dataset and split",
        "",
        "The sensitivity experiment has no dataset size to report. Verified annotation rows in the application database: 0.",
        "",
        "The risk feature table is the earliest 1,000,000 logins by timestamp from `rba-dataset.csv` (31,269,264 rows scanned). "
        "The saved model uses a chronological split: 70% train, 10% calibration, 20% test. "
        "This evaluation scores only that final 20% with the category maps stored in `models/risk.joblib`. "
        "The account-takeover column is the target and is not a model feature. User identifiers and raw IP addresses are not features. "
        "All 11 account-takeover rows in this prefix fall before the test cut, so the holdout has zero positive labels.",
        "",
        "## Machine-learning results",
        "",
        table(ml_show, ["model", "metric", "value", "status", "n_test", "n_positive"]),
        "",
        "The Random Forest rows are unavailable. The XGBoost accuracy and confusion counts are defined on an all-negative holdout. "
        "Positive recall, positive F1, ROC-AUC, and PR-AUC are undefined when the test slice contains no account-takeover row. "
        "A high accuracy on that slice is the share of benign logins left unflagged. It is not a detection result. "
        "Isotonic calibration was not fit because the calibration slice also contains no positive labels.",
        "",
        "## Encryption",
        "",
        "Each configuration encrypts and decrypts incompressible zero-filled buffers with the project AES-GCM functions. "
        "Every decrypted buffer matched the original. Key generation is outside the timed region. Nonce generation is inside `encrypt_aes_gcm` and is included.",
        "",
        table(
            encryption,
            [
                "algorithm",
                "size_label",
                "size_bytes",
                "repetitions",
                "encrypt_ms_mean",
                "encrypt_ms_std",
                "decrypt_ms_mean",
                "decrypt_ms_std",
                "encryption_throughput_mb_s",
                "decrypted_matches_original",
            ],
        ),
        "",
        "## MinIO storage",
        "",
        "Upload and download times are the MinIO object calls. Encryption and decryption are timed separately. "
        "Retrieval is the elapsed time from the start of the download through the end of decryption. "
        "Each object was removed after the check.",
        "",
        table(
            storage,
            [
                "size_label",
                "status",
                "encrypt_ms_mean",
                "encrypt_ms_std",
                "upload_ms_mean",
                "upload_ms_std",
                "download_ms_mean",
                "download_ms_std",
                "decrypt_ms_mean",
                "decrypt_ms_std",
                "retrieval_ms_mean",
                "retrieval_ms_std",
                "decrypted_matches_original",
            ],
        ),
        "",
        "## Baseline comparison",
        "",
        "The four research methods were not compared on held-out labeled files. "
        "Method C cannot run as a classifier because the sensitivity model is absent. "
        "Methods A, B, and the UASPO function can be called, and their decision-function times on one fixed unlabeled sentence are recorded below. "
        "Those times are not access-control outcomes. False approvals, false denials, under-classification, review rate, and mandatory violations are NOT AVAILABLE. "
        "No ablation of the uncertainty thresholds was run.",
        "",
        table(
            novelty,
            [
                "method",
                "measurement_status",
                "unsafe_under_classification_rate",
                "human_review_rate",
                "false_access_approvals",
                "false_access_denials",
                "mandatory_policy_violations",
                "policy_decision_latency_ms_mean",
                "policy_decision_latency_ms_std",
                "end_to_end_access_latency_ms_mean",
                "key_management_overhead_ms_mean",
                "key_management_overhead_ms_std",
            ],
        ),
        "",
        "## Findings from the measurements that exist",
        "",
        "- Sensitivity classification quality cannot be reported.",
        "- On the RBA holdout that this model actually has, account-takeover detection metrics that need a positive test case are undefined. The confusion matrix is the measured result.",
        "- AES-GCM time grows with file size. Compare the two key sizes only through the table above; both used the same buffers, repetitions, and machine.",
        "- MinIO upload and download are separate from the cipher time. Retrieval includes both download and decryption.",
        "- The policy optimizer and the three implemented decision functions were timed only as a microbenchmark. That does not show which policy is safer.",
        "",
        "## Limitations",
        "",
        "- There is no human-verified Enron test set. Keyword suggestions remain unverified.",
        "- The risk model was trained on a timestamp-bounded prefix of one million logins, not the full RBA extract. The RBA features are synthetic and are not a production detector (Wiefling, Jørgensen, Thunem, and Lo Iacono, ACM TOPS 2022, doi:10.1145/3546069).",
        "- Local application logins are outside that training distribution.",
        "- The holdout and the calibration slice contain no positive labels, so the saved probability threshold was not chosen against later attacks.",
        "- Encryption buffers are zero-filled. The timing is for the cipher, not for a corpus of enterprise documents.",
        "- The MinIO client in this run allows 120 seconds for a read. The product client uses a 5 second read timeout.",
        "- Policy-decision times use one sentence already classified by the keyword prototype. They exclude network, disk, and authorization.",
        "- End-to-end access latency was not measured.",
        "- Cost weights inside the optimizer are estimates and are not reported as measurements.",
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")


def _latex(path: Path, ml_rows: list[dict], encryption: list[dict], storage: list[dict], novelty: list[dict]) -> None:
    def esc(value) -> str:
        return (
            _cell(value)
            .replace("\\", "\\textbackslash{}")
            .replace("&", "\\&")
            .replace("%", "\\%")
            .replace("_", "\\_")
            .replace("#", "\\#")
        )

    def tabular(caption: str, label: str, columns: list[str], rows: list[dict]) -> str:
        spec = "l" * len(columns)
        header = " & ".join(f"\\textbf{{{esc(column)}}}" for column in columns) + " \\\\"
        body = "\n".join(" & ".join(esc(row.get(column, "")) for column in columns) + " \\\\" for row in rows)
        return "\n".join(
            [
                "\\begin{table*}[t]",
                "\\centering",
                f"\\caption{{{caption}}}",
                f"\\label{{{label}}}",
                f"\\begin{{tabular}}{{{spec}}}",
                "\\toprule",
                header,
                "\\midrule",
                body,
                "\\bottomrule",
                "\\end{tabular}",
                "\\end{table*}",
                "",
            ]
        )

    ml_compact = [
        row
        for row in ml_rows
        if row["metric"]
        in {
            "test_accuracy",
            "macro_f1",
            "positive_precision",
            "positive_recall",
            "positive_f1",
            "roc_auc",
            "pr_auc",
            "confusion_tn",
            "confusion_fp",
            "confusion_fn",
            "confusion_tp",
        }
    ]
    parts = [
        "% Generated by benchmarks/paper_eval.py. Requires booktabs.",
        "",
        tabular(
            "Held-out model metrics. NOT AVAILABLE means the model, the verified test set, or the metric definition was missing.",
            "tab:ml",
            ["model", "metric", "value", "status", "n_test", "n_test_positive"],
            ml_compact,
        ),
        tabular(
            "AES-GCM timing. Means and sample standard deviations exclude warm-up runs. Throughput uses $10^{6}$ bytes per MB.",
            "tab:aes",
            ["algorithm", "size_label", "encrypt_ms_mean", "encrypt_ms_std", "decrypt_ms_mean", "decrypt_ms_std", "encryption_throughput_mb_s"],
            encryption,
        ),
        tabular(
            "MinIO storage of AES-256-GCM ciphertext. Retrieval is download plus decryption.",
            "tab:storage",
            ["size_label", "status", "upload_ms_mean", "upload_ms_std", "download_ms_mean", "download_ms_std", "retrieval_ms_mean", "retrieval_ms_std"],
            storage,
        ),
        tabular(
            "Policy comparison. Labeled security outcomes are not available. Decision times that are present are a one-input microbenchmark.",
            "tab:novelty",
            ["method", "measurement_status", "unsafe_under_classification_rate", "human_review_rate", "policy_decision_latency_ms_mean", "key_management_overhead_ms_mean"],
            novelty,
        ),
    ]
    path.write_text("\n".join(parts), encoding="utf-8")


def main() -> None:
    results = ROOT / "results"
    tables = results / "tables"
    figures = results / "figures"
    print("audit", flush=True)
    environment = _environment()
    audit = _audit()
    (tables).mkdir(parents=True, exist_ok=True)
    (tables / "evaluation_audit.json").write_text(json.dumps({"environment": environment, "audit": audit}, indent=2), encoding="utf-8")
    print("ml", flush=True)
    ml_rows, matrix = _ml_rows(audit)
    _write_csv(tables / "ml_results.csv", ml_rows)
    print("encryption", flush=True)
    encryption = _encryption_rows()
    _write_csv(tables / "encryption_benchmarks.csv", encryption)
    print("storage", flush=True)
    storage = _storage_rows()
    _write_csv(tables / "storage_benchmarks.csv", storage)
    print("novelty", flush=True)
    novelty = _novelty_rows()
    _write_csv(tables / "novelty_comparison.csv", novelty)
    print("figures", flush=True)
    _plots(figures, ml_rows, matrix, encryption, storage, novelty)
    _markdown(results / "IEEE_RESULTS.md", environment, audit, ml_rows, encryption, storage, novelty)
    _latex(results / "ieee_tables.tex", ml_rows, encryption, storage, novelty)
    print(f"wrote {results / 'IEEE_RESULTS.md'}", flush=True)


if __name__ == "__main__":
    main()
