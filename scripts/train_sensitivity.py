"""Train TF-IDF + Random Forest on human-verified annotations only."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pandas as pd
from sqlalchemy import select

from backend.bootstrap import initialize
from backend.config import get_settings
from backend.database import session_scope
from backend.models import Annotation
from ml.sensitivity_model import TrainingRefusal, save_sensitivity_bundle, train_classifier, verified_mask


def frame_from_database() -> pd.DataFrame:
    initialize()
    with session_scope() as db:
        rows = db.scalars(select(Annotation)).all()
        return pd.DataFrame(
            [
                {
                    "message_id": row.message_id,
                    "subject": row.subject,
                    "body_clean": row.body_clean,
                    "human_label": row.human_label or "",
                    "is_verified": row.is_verified,
                    "near_duplicate_of": row.near_duplicate_of,
                    "suggested_label": row.suggested_label,
                }
                for row in rows
            ]
        )


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Train the sensitivity classifier from verified annotations")
    parser.add_argument("--csv", default="", help="Optional CSV. Unverified rows are ignored.")
    args = parser.parse_args()
    frame = pd.read_csv(args.csv) if args.csv else frame_from_database()
    if frame.empty:
        raise SystemExit("No annotations are available. Verified human labels are required; suggestions are not used.")
    mask = verified_mask(frame)
    chosen = frame.loc[mask].copy()
    excluded = int((~mask).sum())
    print(f"verified rows: {len(chosen)}; excluded unverified rows: {excluded}")
    if chosen.empty:
        raise SystemExit("Refusing to train: there are no human-verified labels. Keyword suggestions were not used as labels.")
    texts = (chosen.get("subject", "").fillna("").astype(str) + "\n" + chosen["body_clean"].fillna("").astype(str)).tolist()
    labels = chosen["human_label"].astype(str).tolist()
    groups = []
    for row in chosen.itertuples(index=False):
        near = str(getattr(row, "near_duplicate_of", "") or "")
        groups.append(near or str(getattr(row, "message_id", "")))
    try:
        bundle = train_classifier(texts, labels, groups)
    except TrainingRefusal as exc:
        raise SystemExit(f"Refusing to train: {exc}") from exc
    bundle["metadata"]["excluded_unverified_rows"] = excluded
    save_sensitivity_bundle(Path(get_settings().models_dir), bundle)
    print(f"saved model. holdout macro F1={bundle['metadata']['holdout_macro_f1']:.4f}")
    print("This number is the holdout result for the verified rows only. It is not an Enron benchmark claim.")


if __name__ == "__main__":
    main()
