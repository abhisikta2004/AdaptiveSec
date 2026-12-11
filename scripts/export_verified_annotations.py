"""Write human-verified annotations in the CSV read by scripts/train_sensitivity.py.

Provisional suggested_label values are not exported. The file is header-only until
a person has confirmed at least one label.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.bootstrap import initialize
from backend.database import session_scope
from backend.services.annotation_service import TRAINING_COLUMNS, verified_training_frame


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Export human-verified sensitivity labels for training")
    parser.add_argument(
        "--csv",
        default=str(ROOT / "datasets" / "processed" / "sensitivity_verified.csv"),
        help="Destination CSV. Only verified rows are written.",
    )
    args = parser.parse_args()
    initialize()
    with session_scope() as db:
        frame = verified_training_frame(db)
    destination = Path(args.csv)
    destination.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(destination, index=False)
    print(f"verified rows written: {len(frame)}")
    print(f"csv: {destination}")
    print("columns: " + ",".join(TRAINING_COLUMNS))
    if frame.empty:
        print(
            "Training was not started. There are no human-verified labels. "
            "Provisional suggested_label values were not exported."
        )
        return
    counts = frame["human_label"].value_counts().to_dict()
    print("verified class counts: " + ", ".join(f"{label}={count}" for label, count in sorted(counts.items())))
    print(
        "Train only after at least 20 verified rows, at least two classes, and at least four verified rows in each class:"
    )
    print(f"  python scripts/train_sensitivity.py --csv {destination}")


if __name__ == "__main__":
    main()
