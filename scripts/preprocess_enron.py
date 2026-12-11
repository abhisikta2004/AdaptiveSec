"""Parse an Enron maildir or tar archive into datasets/processed."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ml.enron import DatasetError, process_enron


def main() -> None:
    parser = argparse.ArgumentParser(description="Preprocess an Enron maildir or tar archive")
    parser.add_argument("--input", required=True, help="Path to an extracted maildir or a tar/tar.gz archive")
    parser.add_argument("--output", default=str(ROOT / "datasets" / "processed" / "enron_messages.csv"))
    args = parser.parse_args()
    try:
        report = process_enron(Path(args.input), Path(args.output), ROOT / "datasets" / "processed" / "_work_enron")
    except DatasetError as exc:
        raise SystemExit(str(exc)) from exc
    report_path = Path(args.output).with_suffix(".report.json")
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
