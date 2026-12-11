"""Train XGBoost on preprocessed RBA features. The target must already be Is Account Takeover."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pandas as pd

from backend.config import get_settings
from ml.risk_model import TrainingRefusal, save_risk_bundle, train_risk_frame
from ml.sensitivity_model import TrainingRefusal as SensitivityRefusal


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Train the authentication-risk model")
    parser.add_argument("--features", required=True, help="CSV produced by scripts/preprocess_rba.py")
    parser.add_argument("--max-rows", type=int, default=None)
    args = parser.parse_args()
    path = Path(args.features)
    if not path.is_file():
        raise SystemExit(f"feature file not found: {path}")
    frame = pd.read_csv(path, nrows=args.max_rows)
    if "is_account_takeover" not in frame.columns:
        raise SystemExit("Refusing to train: is_account_takeover is missing. No substitute target was selected.")
    try:
        bundle = train_risk_frame(frame)
    except (TrainingRefusal, SensitivityRefusal) as exc:
        raise SystemExit(f"Refusing to train: {exc}") from exc
    bundle["metadata"]["feature_file"] = str(path.resolve())
    bundle["metadata"]["feature_file_rows"] = int(len(frame))
    report_path = path.with_suffix(".report.json")
    if report_path.is_file():
        report = json.loads(report_path.read_text(encoding="utf-8"))
        bundle["metadata"]["preprocess_report"] = {
            "source_file": report.get("source_file"),
            "rows_read": report.get("rows_read"),
            "rows_written": report.get("rows_written"),
            "positive_labels": report.get("positive_labels"),
            "max_rows": report.get("max_rows"),
            "timestamp_unit_inferred": report.get("timestamp_unit_inferred"),
        }
        if report.get("max_rows"):
            bundle["metadata"]["sample_note"] = (
                "Timestamp-bounded prefix of the earliest "
                f"{int(report['rows_written'])} logins by login timestamp, "
                f"scanned from {int(report.get('rows_read') or 0)} rows of {report.get('source_file')}. "
                "This is not the full RBA extract."
            )
    save_risk_bundle(Path(get_settings().models_dir), bundle)
    print(bundle["metadata"]["test_metrics"])
    print(bundle["metadata"]["dataset_warning"])
    print(f"saved {Path(get_settings().models_dir) / 'risk.joblib'}")


if __name__ == "__main__":
    main()
