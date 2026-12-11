"""Memory-conscious feature extraction for the RBA login dataset.

Chronological features use only earlier logins of the same user. The account-takeover
column is the target. It is not a feature. Raw IP addresses are not written out.
"""

from __future__ import annotations

import csv
import math
import sqlite3
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from ml.enron import DatasetError

TARGET = "is_account_takeover"
RAW_WARNING = (
    "Wiefling, Jørgensen, Thunem, and Lo Iacono warn that the RBA feature values are synthetic "
    "and should not be used in a production intrusion-detection system. Cite ACM TOPS 2022, doi:10.1145/3546069."
)
HEADER_ALIASES = {
    "ip address": "ip",
    "country": "country",
    "region": "region",
    "city": "city",
    "asn": "asn",
    "user agent string": "user_agent",
    "os name and version": "os",
    "browser name and version": "browser",
    "device type": "device_type",
    "user id": "user_id",
    "login timestamp": "login_timestamp",
    "round-trip time (rtt) [ms]": "rtt",
    "round-trip time [ms]": "rtt",
    "rtt": "rtt",
    "login successful": "login_successful",
    "is attack ip": "is_attack_ip",
    "is account takeover": "is_account_takeover",
}
REQUIRED = ("user_id", "login_timestamp", "login_successful", "is_account_takeover")
OUTPUT_COLUMNS = [
    "user_id",
    "login_timestamp",
    "hour",
    "dow",
    "log_rtt",
    "rtt_missing",
    "login_successful",
    "is_attack_ip",
    "is_attack_ip_missing",
    "log_seconds_since_prev",
    "is_first_seen",
    "prev_fail_count_24h",
    "country_seen",
    "device_seen",
    "browser_seen",
    "os_seen",
    "asn_seen",
    "country",
    "device_type",
    "browser_family",
    "os_family",
    "is_account_takeover",
]
MODEL_FEATURES = [
    "hour",
    "dow",
    "log_rtt",
    "rtt_missing",
    "login_successful",
    "is_attack_ip",
    "is_attack_ip_missing",
    "log_seconds_since_prev",
    "is_first_seen",
    "prev_fail_count_24h",
    "country_seen",
    "device_seen",
    "browser_seen",
    "os_seen",
    "asn_seen",
    "country_code",
    "device_code",
    "browser_code",
    "os_code",
]
LARGE_FILE_BYTES = 500_000_000


def normalize_header(name: str) -> str:
    collapsed = " ".join(str(name).strip().lower().split())
    return HEADER_ALIASES.get(collapsed, collapsed)


def parse_bool(value: str) -> bool | None:
    text = str(value).strip().lower()
    if text in {"true", "1", "yes"}:
        return True
    if text in {"false", "0", "no"}:
        return False
    return None


def parse_timestamp(value: str) -> tuple[float, str] | None:
    text = str(value).strip()
    if not text:
        return None
    try:
        number = float(text)
    except ValueError:
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp(), "iso8601"
    return timestamp_to_seconds(number)


def timestamp_to_seconds(value: float) -> tuple[float, str]:
    absolute = abs(value)
    if absolute > 1e16:
        return value / 1e9, "ns"
    if absolute > 1e14:
        return value / 1e6, "us"
    if absolute > 1e11:
        return value / 1e3, "ms"
    return value, "s"


def family(value: str) -> str:
    text = " ".join(str(value).strip().lower().split())
    if not text:
        return "unknown"
    return text.split()[0][:40]


def empty_state() -> dict:
    return {
        "prev_ts": None,
        "countries": set(),
        "devices": set(),
        "browsers": set(),
        "oses": set(),
        "asns": set(),
        "fail_times": deque(maxlen=100),
    }


def features_from_state(state: dict, row: dict) -> dict:
    timestamp = float(row["login_timestamp"])
    country = row.get("country") or ""
    device = row.get("device_type") or "unknown"
    browser = row.get("browser_family") or "unknown"
    operating_system = row.get("os_family") or "unknown"
    asn = row.get("asn") or ""
    moment = datetime.fromtimestamp(timestamp, timezone.utc)
    if state["prev_ts"] is None:
        seconds_since = 0.0
        first = 1
    else:
        seconds_since = max(0.0, timestamp - float(state["prev_ts"]))
        first = 0
    failures = sum(1 for previous in state["fail_times"] if timestamp - previous <= 86400 and previous < timestamp)
    rtt = row.get("rtt")
    return {
        "hour": moment.hour,
        "dow": moment.weekday(),
        "log_rtt": 0.0 if rtt is None else math.log1p(max(0.0, float(rtt))),
        "rtt_missing": 1 if rtt is None else 0,
        "login_successful": 1 if row["login_successful"] else 0,
        "is_attack_ip": 0 if row.get("is_attack_ip") is None else int(bool(row["is_attack_ip"])),
        "is_attack_ip_missing": 1 if row.get("is_attack_ip") is None else 0,
        "log_seconds_since_prev": math.log1p(seconds_since),
        "is_first_seen": first,
        "prev_fail_count_24h": failures,
        "country_seen": 1 if country and country in state["countries"] else 0,
        "device_seen": 1 if device in state["devices"] else 0,
        "browser_seen": 1 if browser in state["browsers"] else 0,
        "os_seen": 1 if operating_system in state["oses"] else 0,
        "asn_seen": 1 if asn and asn in state["asns"] else 0,
    }


def update_state(state: dict, row: dict) -> None:
    timestamp = float(row["login_timestamp"])
    if row.get("country"):
        state["countries"].add(row["country"])
    state["devices"].add(row.get("device_type") or "unknown")
    state["browsers"].add(row.get("browser_family") or "unknown")
    state["oses"].add(row.get("os_family") or "unknown")
    if row.get("asn"):
        state["asns"].add(row["asn"])
    if not row["login_successful"]:
        state["fail_times"].append(timestamp)
    state["prev_ts"] = timestamp


def resolve_columns(frame_columns: list[str]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for original in frame_columns:
        canonical = normalize_header(original)
        mapping[canonical] = original
    missing = [name for name in REQUIRED if name not in mapping]
    if missing:
        found = ", ".join(frame_columns)
        raise DatasetError(
            "The RBA file is missing required columns "
            f"{missing}. Found columns: {found}. "
            "Training is not run against a substitute target when Is Account Takeover is absent."
        )
    return mapping


def process_rba_csv(
    csv_path: Path,
    output_csv: Path,
    *,
    chunksize: int = 50_000,
    max_rows: int | None = None,
    allow_full_scan: bool = False,
    work_dir: Path | None = None,
) -> dict:
    if not csv_path.is_file():
        raise DatasetError(f"RBA csv does not exist: {csv_path}")
    size = csv_path.stat().st_size
    if size > LARGE_FILE_BYTES and max_rows is None and not allow_full_scan:
        raise DatasetError(
            "This CSV is larger than 500 MB. Pass --max-rows for a bounded laptop run or "
            "--allow-full-scan to stage the whole file in SQLite. The full Zenodo extract is about 9 GB."
        )
    header = pd.read_csv(csv_path, nrows=0)
    column_map = resolve_columns(list(header.columns))
    optional = ["ip", "country", "asn", "user_agent", "os", "browser", "device_type", "rtt", "is_attack_ip"]
    missing_optional = [name for name in optional if name not in column_map]
    work = work_dir or output_csv.parent
    work.mkdir(parents=True, exist_ok=True)
    stage_path = work / "rba_stage.sqlite"
    if stage_path.exists():
        stage_path.unlink()
    connection = sqlite3.connect(stage_path)
    connection.execute(
        """
        CREATE TABLE staging (
            insert_order INTEGER PRIMARY KEY,
            user_id TEXT,
            login_timestamp REAL,
            rtt REAL,
            login_successful INTEGER,
            is_attack_ip INTEGER,
            attack_missing INTEGER,
            country TEXT,
            asn TEXT,
            device_type TEXT,
            browser_family TEXT,
            os_family TEXT,
            is_account_takeover INTEGER
        )
        """
    )
    rows_read = 0
    rows_kept = 0
    rows_skipped = 0
    timestamp_unit = ""
    cutoff = None
    try:
        batch: list[tuple] = []

        def flush() -> None:
            nonlocal rows_kept, cutoff
            if not batch:
                return
            connection.executemany(
                "INSERT INTO staging (user_id, login_timestamp, rtt, login_successful, is_attack_ip, attack_missing, country, asn, device_type, browser_family, os_family, is_account_takeover) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                batch,
            )
            rows_kept += len(batch)
            batch.clear()
            connection.commit()
            if max_rows is not None and rows_kept > max_rows:
                connection.execute(
                    """
                    DELETE FROM staging WHERE insert_order NOT IN (
                        SELECT insert_order FROM staging ORDER BY login_timestamp ASC, insert_order ASC LIMIT ?
                    )
                    """,
                    (int(max_rows),),
                )
                connection.commit()
                rows_kept = int(connection.execute("SELECT COUNT(*) FROM staging").fetchone()[0])
                cutoff = connection.execute("SELECT MAX(login_timestamp) FROM staging").fetchone()[0]

        with csv_path.open(newline="", encoding="utf-8", errors="replace") as handle:
            reader = csv.DictReader(handle)
            header_map = {column: normalize_header(column) for column in (reader.fieldnames or [])}
            for raw in reader:
                rows_read += 1
                if rows_read % 1_000_000 == 0:
                    print(f"read {rows_read} rows; retained {rows_kept}", flush=True)
                record = {header_map[key]: value for key, value in raw.items() if key in header_map}
                user_id = str(record.get("user_id", "")).strip()
                success = parse_bool(record.get("login_successful", ""))
                target = parse_bool(record.get("is_account_takeover", ""))
                parsed = parse_timestamp(record.get("login_timestamp", ""))
                if parsed is None or not user_id or success is None or target is None:
                    rows_skipped += 1
                    continue
                seconds, unit = parsed
                timestamp_unit = timestamp_unit or unit
                if max_rows is not None and cutoff is not None and rows_kept >= max_rows and seconds >= cutoff:
                    continue
                rtt_text = str(record.get("rtt", "")).strip() if "rtt" in record else ""
                try:
                    rtt = float(rtt_text) if rtt_text else None
                except ValueError:
                    rtt = None
                attack = parse_bool(record.get("is_attack_ip", "")) if "is_attack_ip" in record else None
                batch.append(
                    (
                        user_id,
                        seconds,
                        rtt,
                        int(success),
                        None if attack is None else int(attack),
                        1 if attack is None else 0,
                        str(record.get("country", "")).strip().upper()[:8],
                        str(record.get("asn", "")).strip(),
                        family(record.get("device_type", "")),
                        family(record.get("browser", "")),
                        family(record.get("os", "")),
                        int(target),
                    )
                )
                if len(batch) >= chunksize:
                    flush()
            flush()
        if max_rows is not None:
            connection.execute(
                """
                DELETE FROM staging WHERE insert_order NOT IN (
                    SELECT insert_order FROM staging ORDER BY login_timestamp ASC, insert_order ASC LIMIT ?
                )
                """,
                (int(max_rows),),
            )
            connection.commit()
        output_csv.parent.mkdir(parents=True, exist_ok=True)
        states: dict[str, dict] = defaultdict(empty_state)
        positives = 0
        written = 0
        first_ts = None
        last_ts = None
        with output_csv.open("w", encoding="utf-8", newline="") as handle:
            handle.write(",".join(OUTPUT_COLUMNS) + "\n")
            cursor = connection.execute(
                """
                SELECT user_id, login_timestamp, rtt, login_successful, is_attack_ip, attack_missing,
                       country, asn, device_type, browser_family, os_family, is_account_takeover
                FROM staging ORDER BY user_id, login_timestamp, insert_order
                """
            )
            for user_id, login_timestamp, rtt, success, attack, attack_missing, country, asn, device, browser, operating_system, target in cursor:
                row = {
                    "login_timestamp": float(login_timestamp),
                    "rtt": None if rtt is None else float(rtt),
                    "login_successful": bool(success),
                    "is_attack_ip": None if attack_missing else bool(attack),
                    "country": country or "",
                    "asn": asn or "",
                    "device_type": device or "unknown",
                    "browser_family": browser or "unknown",
                    "os_family": operating_system or "unknown",
                }
                state = states[str(user_id)]
                features = features_from_state(state, row)
                update_state(state, row)
                values = [
                    str(user_id),
                    f"{login_timestamp:.6f}",
                    str(features["hour"]),
                    str(features["dow"]),
                    f"{features['log_rtt']:.6f}",
                    str(features["rtt_missing"]),
                    str(features["login_successful"]),
                    str(features["is_attack_ip"]),
                    str(features["is_attack_ip_missing"]),
                    f"{features['log_seconds_since_prev']:.6f}",
                    str(features["is_first_seen"]),
                    str(features["prev_fail_count_24h"]),
                    str(features["country_seen"]),
                    str(features["device_seen"]),
                    str(features["browser_seen"]),
                    str(features["os_seen"]),
                    str(features["asn_seen"]),
                    _csv(country),
                    _csv(device),
                    _csv(browser),
                    _csv(operating_system),
                    str(int(target)),
                ]
                handle.write(",".join(values) + "\n")
                written += 1
                positives += int(target)
                first_ts = login_timestamp if first_ts is None else min(first_ts, login_timestamp)
                last_ts = login_timestamp if last_ts is None else max(last_ts, login_timestamp)
    finally:
        connection.close()
    if written == 0:
        raise DatasetError("no usable login rows were found")
    return {
        "source_file": csv_path.name,
        "rows_read": rows_read,
        "rows_skipped": rows_skipped,
        "rows_written": written,
        "positive_labels": positives,
        "negative_labels": written - positives,
        "max_rows": max_rows,
        "chunksize": chunksize,
        "timestamp_unit_inferred": timestamp_unit,
        "missing_optional_columns": missing_optional,
        "dropped_from_output": ["ip address", "user agent string", "region", "city"],
        "target": TARGET,
        "target_used_as_feature": False,
        "history_rule": "features for a login use only earlier rows of the same user",
        "dataset_warning": RAW_WARNING,
        "output_csv": str(output_csv),
    }


def _csv(value: str) -> str:
    text = str(value or "unknown")
    if any(character in text for character in [",", '"', "\n"]):
        return '"' + text.replace('"', '""') + '"'
    return text
