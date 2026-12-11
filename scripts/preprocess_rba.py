"""Extract chronological RBA features in chunks. Does not invent an account-takeover label."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ml.enron import DatasetError
from ml.rba import process_rba_csv


def main() -> None:
    parser = argparse.ArgumentParser(description="Preprocess the RBA login CSV")
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", default=str(ROOT / "datasets" / "processed" / "rba_features.csv"))
    parser.add_argument("--chunksize", type=int, default=50000)
    parser.add_argument("--max-rows", type=int, default=None)
    parser.add_argument("--allow-full-scan", action="store_true")
    args = parser.parse_args()
    try:
        report = process_rba_csv(
            Path(args.input),
            Path(args.output),
            chunksize=args.chunksize,
            max_rows=args.max_rows,
            allow_full_scan=args.allow_full_scan,
            work_dir=ROOT / "datasets" / "processed" / "_work_rba",
        )
    except DatasetError as exc:
        raise SystemExit(str(exc)) from exc
    report_path = Path(args.output).with_suffix(".report.json")
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
