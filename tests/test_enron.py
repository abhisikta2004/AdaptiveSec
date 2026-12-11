import pandas as pd

from ml.enron import process_enron
from ml.near_duplicate import hamming, simhash


def test_enron_pipeline_does_not_verify_suggestions(tmp_path):
    source = tmp_path.parents[0] / "fixtures" / "maildir"
    # The fixture lives next to this test package, not in tmp.
    from pathlib import Path

    source = Path(__file__).parent / "fixtures" / "maildir"
    output = tmp_path / "enron.csv"
    report = process_enron(source, output, tmp_path / "work")
    frame = pd.read_csv(output)
    assert report["verified_labels_written"] == 0
    assert frame["is_verified"].eq(False).all()
    assert frame["human_label"].isna().all()
    assert set(frame["suggestion_source"]) == {"rule_prototype"}
    assert len(frame) == 3
    assert int(frame["exact_duplicate_count"].max()) >= 2
    restricted = frame[frame["message_id"].str.contains("msg-3")].iloc[0]
    assert restricted["suggested_label"] == "restricted"
    left = simhash(frame.iloc[0]["body_clean"])
    assert hamming(left, left) == 0


def test_near_duplicate_of_a_small_edit_is_flagged():
    from ml.near_duplicate import near_duplicate_map

    base = "holiday cafeteria newsletter " * 40
    edited = base + " today"
    mapping, report = near_duplicate_map([("a", base), ("b", edited), ("c", "completely different vocabulary about spacecraft orbits and telescopes")])
    assert mapping.get("b") == "a"
    assert "c" not in mapping
    assert report["near_duplicate_candidates"] >= 1
