"""Enron maildir or archive to a processed CSV. Suggestions are not verified."""

from __future__ import annotations

import hashlib
import sqlite3
import tarfile
from pathlib import Path

import pandas as pd

from ml.near_duplicate import near_duplicate_map
from ml.sensitivity_rules import apply_rules
from ml.text_clean import clean_text, parse_email_bytes

MAX_MEMBER_BYTES = 5_000_000
CSV_COLUMNS = [
    "message_id",
    "subject",
    "body_clean",
    "exact_duplicate_count",
    "near_duplicate_of",
    "suggested_label",
    "suggestion_source",
    "suggestion_reason",
    "human_label",
    "is_verified",
]


class DatasetError(Exception):
    pass


def iter_raw_messages(source: Path):
    if not source.exists():
        raise DatasetError(f"input does not exist: {source}")
    if source.is_file():
        if source.suffixes[-2:] == [".tar", ".gz"] or source.suffix in {".tgz", ".tar"}:
            with tarfile.open(source, "r:*") as archive:
                for member in archive:
                    if not member.isfile() or member.size > MAX_MEMBER_BYTES:
                        continue
                    extracted = archive.extractfile(member)
                    if extracted is None:
                        continue
                    yield member.name, extracted.read()
            return
        raise DatasetError("file input must be a tar or tar.gz archive, or pass an extracted maildir directory")
    for path in sorted(source.rglob("*")):
        if not path.is_file() or path.stat().st_size > MAX_MEMBER_BYTES:
            continue
        if path.name.startswith("."):
            continue
        yield str(path.relative_to(source)), path.read_bytes()


def process_enron(source: Path, output_csv: Path, work_dir: Path) -> dict:
    """Parse messages, drop exact body duplicates, and flag near-duplicates for review."""

    work_dir.mkdir(parents=True, exist_ok=True)
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    stage = work_dir / "enron_stage.sqlite"
    if stage.exists():
        stage.unlink()
    connection = sqlite3.connect(stage)
    connection.execute(
        """
        CREATE TABLE messages (
            message_id TEXT PRIMARY KEY,
            subject TEXT,
            body_clean TEXT,
            body_hash TEXT,
            suggested_label TEXT,
            suggestion_reason TEXT,
            exact_duplicate_count INTEGER
        )
        """
    )
    seen: dict[str, str] = {}
    duplicate_counts: dict[str, int] = {}
    scanned = 0
    parsed = 0
    skipped = 0
    try:
        for message_id, raw in iter_raw_messages(source):
            scanned += 1
            parsed_message = parse_email_bytes(raw)
            if parsed_message is None:
                skipped += 1
                continue
            subject, body = parsed_message
            cleaned = clean_text(body)
            if len(cleaned) < 20 and len(clean_text(subject)) < 3:
                skipped += 1
                continue
            parsed += 1
            digest = hashlib.sha256(cleaned.encode()).hexdigest()
            if digest in seen:
                duplicate_counts[digest] = duplicate_counts.get(digest, 1) + 1
                continue
            seen[digest] = message_id
            duplicate_counts[digest] = 1
            label, hits = apply_rules(f"{subject}\n{cleaned}")
            reason = "no listed phrase matched; prototype suggestion is public" if not hits else "matched phrases: " + ", ".join(hits)
            connection.execute(
                "INSERT INTO messages VALUES (?, ?, ?, ?, ?, ?, 1)",
                (message_id, subject, cleaned, digest, label, reason),
            )
        for digest, count in duplicate_counts.items():
            connection.execute("UPDATE messages SET exact_duplicate_count = ? WHERE body_hash = ?", (count, digest))
        connection.commit()
        rows = list(connection.execute("SELECT message_id, subject, body_clean, exact_duplicate_count, suggested_label, suggestion_reason FROM messages ORDER BY message_id"))
        mapping, near_report = near_duplicate_map([(row[0], f"{row[1]}\n{row[2]}") for row in rows])
        frame = pd.DataFrame(
            [
                {
                    "message_id": row[0],
                    "subject": row[1],
                    "body_clean": row[2],
                    "exact_duplicate_count": row[3],
                    "near_duplicate_of": mapping.get(row[0], ""),
                    "suggested_label": row[4],
                    "suggestion_source": "rule_prototype",
                    "suggestion_reason": row[5],
                    "human_label": "",
                    "is_verified": False,
                }
                for row in rows
            ],
            columns=CSV_COLUMNS,
        )
        frame.to_csv(output_csv, index=False)
    finally:
        connection.close()
    return {
        "source": str(source),
        "output_csv": str(output_csv),
        "files_scanned": scanned,
        "messages_parsed": parsed,
        "messages_kept": len(seen),
        "exact_duplicates_removed": parsed - len(seen),
        "messages_skipped": skipped,
        "near_duplicates": near_report,
        "verified_labels_written": 0,
        "suggestion_source": "rule_prototype",
        "note": "suggested_label is a keyword prototype for review. is_verified is false for every row. No ground-truth label was invented.",
    }
