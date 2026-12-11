from pathlib import Path

import pandas as pd

from ml.enron import DatasetError
from ml.rba import MODEL_FEATURES, features_from_state, process_rba_csv, update_state, empty_state


def _write_unsorted_csv(path: Path) -> None:
    rows = [
        "User ID,Login Timestamp,Round-Trip Time (RTT) [ms],IP Address,Country,ASN,User Agent String,Browser Name and Version,OS Name and Version,Device Type,Login Successful,Is Attack IP,Is Account Takeover",
        "7,3000,20,203.0.113.9,FR,100,Mozilla,Chrome 1,Windows 10,desktop,true,false,false",
        "7,1000,20,203.0.113.8,US,100,Mozilla,Chrome 1,Windows 10,desktop,true,false,false",
        "7,2000,20,203.0.113.8,US,100,Mozilla,Chrome 1,Windows 10,desktop,false,true,true",
        "8,1500,30,203.0.113.10,US,100,Mozilla,Firefox 1,Linux,desktop,true,false,false",
    ]
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")


def test_history_uses_only_earlier_rows(tmp_path):
    source = tmp_path / "rba.csv"
    _write_unsorted_csv(source)
    output = tmp_path / "features.csv"
    report = process_rba_csv(source, output, chunksize=2, max_rows=10, work_dir=tmp_path / "work")
    frame = pd.read_csv(output)
    user = frame[frame["user_id"] == 7].sort_values("login_timestamp")
    first, second, third = user.to_dict(orient="records")
    assert first["is_first_seen"] == 1
    assert first["country_seen"] == 0
    assert first["prev_fail_count_24h"] == 0
    assert second["country_seen"] == 1
    assert second["prev_fail_count_24h"] == 0
    assert third["prev_fail_count_24h"] == 1
    assert "ip" not in frame.columns
    assert "is_account_takeover" not in MODEL_FEATURES
    assert report["target_used_as_feature"] is False
    assert report["positive_labels"] == 1


def test_missing_takeover_column_is_not_replaced(tmp_path):
    path = tmp_path / "partial.csv"
    path.write_text("User ID,Login Timestamp,Login Successful\n1,1000,true\n", encoding="utf-8")
    try:
        process_rba_csv(path, tmp_path / "out.csv", work_dir=tmp_path / "work")
        raise AssertionError("missing target was accepted")
    except DatasetError as exc:
        assert "Is Account Takeover" in str(exc) or "is_account_takeover" in str(exc)


def test_feature_function_ignores_future_state():
    state = empty_state()
    early = {"login_timestamp": 1_700_000_000, "rtt": 10, "login_successful": True, "is_attack_ip": False, "country": "US", "asn": "1", "device_type": "desktop", "browser_family": "chrome", "os_family": "windows"}
    features = features_from_state(state, early)
    assert features["country_seen"] == 0
    update_state(state, early)
    later = dict(early)
    later["login_timestamp"] = early["login_timestamp"] + 10
    later["country"] = "FR"
    assert features_from_state(state, later)["country_seen"] == 0
