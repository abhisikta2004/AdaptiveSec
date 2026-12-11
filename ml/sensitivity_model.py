"""TF-IDF + Random Forest trained only on human-verified sensitivity labels."""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import GroupShuffleSplit, train_test_split

from ml.uncertainty import assess_uncertainty
from security.policy import SENSITIVITY_LEVELS, Thresholds

VERIFIED_TRAINING = "human_verified_annotations"


class TrainingRefusal(Exception):
    pass


def parse_verified(value) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes"}


def verified_mask(frame: pd.DataFrame) -> pd.Series:
    if "is_verified" not in frame.columns or "human_label" not in frame.columns:
        raise TrainingRefusal("training data must include is_verified and human_label")
    verified = frame["is_verified"].map(parse_verified)
    labeled = frame["human_label"].isin(SENSITIVITY_LEVELS)
    return verified & labeled


def train_classifier(
    texts: list[str],
    labels: list[str],
    groups: list[str] | None = None,
    *,
    n_estimators: int = 200,
    n_jobs: int = 1,
    random_state: int = 42,
    trained_on: str = VERIFIED_TRAINING,
    minimum_rows: int = 20,
    holdout: bool = True,
) -> dict:
    if len(texts) != len(labels) or len(texts) < minimum_rows:
        raise TrainingRefusal(f"at least {minimum_rows} labeled texts are required")
    if any(label not in SENSITIVITY_LEVELS for label in labels):
        raise TrainingRefusal("labels must be public, internal, confidential, or restricted")
    frame = pd.DataFrame({"text": texts, "label": labels, "group": groups or [str(index) for index in range(len(texts))]})
    counts = frame["label"].value_counts()
    minimum_per_class = 2 if minimum_rows < 20 else 4
    if len(counts) < 2 or int(counts.min()) < minimum_per_class:
        raise TrainingRefusal("at least two classes with enough examples each are required")
    if not holdout:
        train = frame
        test = frame.iloc[0:0]
        splitter_name = "caller_holdout"
    else:
        splitter_name = "stratified_holdout"
        try:
            if groups is not None and len(set(groups)) < len(groups):
                splitter = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=random_state)
                train_index, test_index = next(splitter.split(frame, frame["label"], frame["group"]))
                splitter_name = "group_shuffle_holdout"
            else:
                raise ValueError("use stratified")
            if splitter_name == "stratified_holdout":
                raise ValueError("use stratified")
        except ValueError:
            try:
                train_index, test_index = train_test_split(
                    np.arange(len(frame)),
                    test_size=0.25,
                    random_state=random_state,
                    stratify=frame["label"],
                )
            except ValueError as exc:
                raise TrainingRefusal(
                    "the labeled set is too small for a stratified holdout with this many classes"
                ) from exc
            splitter_name = "stratified_holdout"
        train = frame.iloc[train_index]
        test = frame.iloc[test_index]
        if test.empty:
            raise TrainingRefusal("the holdout split did not leave a test set")
    if train["label"].nunique() < 2:
        raise TrainingRefusal("the training rows do not contain two classes")
    min_df = 1 if len(train) < 200 else 2
    vectorizer = TfidfVectorizer(ngram_range=(1, 2), min_df=min_df, max_features=30000, sublinear_tf=True)
    x_train = vectorizer.fit_transform(train["text"])
    leaf = 1 if len(train) < 80 else 2
    classifier = RandomForestClassifier(
        n_estimators=n_estimators,
        min_samples_leaf=leaf,
        class_weight="balanced_subsample",
        random_state=random_state,
        n_jobs=n_jobs,
    )
    calibrated = False
    probability_source = "random_forest_vote_fraction"
    calibration_note = "sigmoid calibration was not used: the verified training split has fewer than 60 rows or fewer than 8 rows in a class"
    train_counts = train["label"].value_counts()
    if len(train) >= 60 and int(train_counts.min()) >= 8:
        from sklearn.calibration import CalibratedClassifierCV

        classifier = CalibratedClassifierCV(estimator=classifier, method="sigmoid", cv=3)
        calibrated = True
        probability_source = "sigmoid_cv_on_training_split"
        calibration_note = "sigmoid calibration used internal cross-validation on the training split only"
    classifier.fit(x_train, train["label"])
    labels = [label for label in SENSITIVITY_LEVELS if label in set(frame["label"])]
    if holdout:
        predictions = classifier.predict(vectorizer.transform(test["text"]))
        report = classification_report(test["label"], predictions, output_dict=True, zero_division=0)
        matrix = confusion_matrix(test["label"], predictions, labels=labels).tolist()
        holdout_macro = float(report["macro avg"]["f1-score"])
        holdout_weighted = float(report["weighted avg"]["f1-score"])
    else:
        report = None
        matrix = None
        holdout_macro = None
        holdout_weighted = None
        calibration_note += " Holdout metrics were omitted because the caller already separated the evaluation rows."
    return {
        "vectorizer": vectorizer,
        "classifier": classifier,
        "trained_on": trained_on,
        "probabilities_calibrated": calibrated,
        "probability_source": probability_source,
        "metadata": {
            "trained_on": trained_on,
            "label_rule": "Only rows with is_verified true and a human_label in the four sensitivity classes are eligible. suggested_label is not a training target.",
            "n_rows": int(len(frame)),
            "n_train": int(len(train)),
            "n_test": int(len(test)),
            "class_counts": {str(key): int(value) for key, value in counts.to_dict().items()},
            "split": splitter_name,
            "min_df": min_df,
            "n_estimators": n_estimators,
            "probabilities_calibrated": calibrated,
            "probability_source": probability_source,
            "calibration_note": calibration_note,
            "holdout_macro_f1": holdout_macro,
            "holdout_weighted_f1": holdout_weighted,
            "holdout_report": report,
            "confusion_matrix_labels": labels,
            "confusion_matrix": matrix,
        },
    }


def save_sensitivity_bundle(directory: Path, bundle: dict) -> None:
    if bundle.get("trained_on") != VERIFIED_TRAINING:
        raise TrainingRefusal("refusing to save a sensitivity model that was not trained on human-verified annotations")
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    joblib.dump({"vectorizer": bundle["vectorizer"], "classifier": bundle["classifier"]}, directory / "sensitivity.joblib")
    (directory / "sensitivity.json").write_text(json.dumps(bundle["metadata"], indent=2), encoding="utf-8")


def estimate_from_bundle(bundle: dict, text: str, thresholds: Thresholds) -> dict:
    vectorizer = bundle["vectorizer"]
    classifier = bundle["classifier"]
    probabilities = classifier.predict_proba(vectorizer.transform([text]))[0]
    classes = [str(label) for label in classifier.classes_]
    distribution = {label: float(probability) for label, probability in zip(classes, probabilities)}
    label = classes[int(np.argmax(probabilities))]
    calibrated = bool(bundle.get("probabilities_calibrated"))
    uncertainty = assess_uncertainty(distribution, calibrated=calibrated, thresholds=thresholds)
    return {
        "label": label,
        "source": "ml" if bundle.get("trained_on") == VERIFIED_TRAINING else str(bundle.get("trained_on")),
        "probabilities": distribution,
        "rule_hits": [],
        "detail": bundle.get("probability_source", ""),
        **uncertainty,
    }
