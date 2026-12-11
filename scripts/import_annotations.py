"""Load an annotation CSV into the annotation table.

Accepts the training columns (message_id, body_clean) and the Enron annotation
export (email_id, cleaned_text, suggested_label, label_status). A provisional
suggested_label is stored as a suggestion. It is copied into human_label only
with --accept-verified, and only when that row already has a real human_label
and a verified status.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.bootstrap import initialize
from backend.database import session_scope
from backend.services.annotation_service import import_frame


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Import a processed message CSV into annotations")
    parser.add_argument("--csv", required=True)
    parser.add_argument(
        "--accept-verified",
        action="store_true",
        help="Accept rows that already have a human_label and is_verified true",
    )
    args = parser.parse_args()
    initialize()
    frame = pd.read_csv(args.csv)
    with session_scope() as db:
        report = import_frame(db, frame, accept_verified=args.accept_verified, actor_id=None)
    print(report)


if __name__ == "__main__":
    main()
