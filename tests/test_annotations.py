import io
from pathlib import Path

import pandas as pd

from ml.sensitivity_model import verified_mask

ROOT = Path(__file__).resolve().parents[1]
ENRON_CSV = ROOT / "datasets" / "enron" / "enron_annotation.csv"


def _login(client, username, password):
    assert client.post("/api/auth/register", json={"username": username, "password": password}).status_code == 200
    response = client.post("/api/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return response.json()["token"]


def _auth(token):
    return {"Authorization": f"Bearer {token}"}


def test_provisional_enron_labels_are_not_treated_as_verified(client):
    token = _login(client, "enron-reviewer", "employee-pass-9")
    csv_text = (
        "email_id,subject,cleaned_text,text_length,suggested_label,human_label,label_status,text_preview\n"
        'pw1,Reset,Your password has expired,28,Needs Review,,Unverified,Your password\n'
        'ok1,Lunch,The cafeteria menu is posted,32,Public,,Unverified,The cafeteria\n'
    )
    imported = client.post(
        "/api/annotations/import",
        headers=_auth(token),
        files={"upload": ("enron_annotation.csv", csv_text, "text/csv")},
        data={"accept_verified": "true"},
    )
    assert imported.status_code == 200, imported.text
    body = imported.json()
    assert body["inserted"] == 2
    assert body["verified_accepted"] == 0
    assert body["provisional_labels_preserved"] == 2
    items = client.get("/api/annotations?limit=10", headers=_auth(token)).json()
    assert items["total"] == 2
    by_id = {item["message_id"]: item for item in items["items"]}
    assert by_id["pw1"]["suggested_label"] == "Needs Review"
    assert by_id["pw1"]["human_label"] is None
    assert by_id["pw1"]["is_verified"] is False
    assert by_id["pw1"]["body_clean"] == "Your password has expired"
    assert by_id["ok1"]["suggested_label"] == "Public"
    exported = client.get("/api/annotations/export", headers=_auth(token))
    assert exported.status_code == 200
    frame = pd.read_csv(io.StringIO(exported.text))
    assert list(frame.columns) == [
        "message_id",
        "subject",
        "body_clean",
        "human_label",
        "is_verified",
        "near_duplicate_of",
        "suggested_label",
    ]
    assert frame.empty

    verified = client.post(
        f"/api/annotations/{by_id['pw1']['id']}/verify",
        headers=_auth(token),
        json={"human_label": "restricted", "confirm": True},
    )
    assert verified.status_code == 200, verified.text
    exported = client.get("/api/annotations/export", headers=_auth(token))
    trained = pd.read_csv(io.StringIO(exported.text))
    assert len(trained) == 1
    assert int(verified_mask(trained).sum()) == 1
    assert trained.iloc[0]["human_label"] == "restricted"
    assert trained.iloc[0]["message_id"] == "pw1"
    assert "ok1" not in set(trained["message_id"])

    again = client.post(
        "/api/annotations/import",
        headers=_auth(token),
        files={"upload": ("enron_annotation.csv", csv_text, "text/csv")},
        data={"accept_verified": "false"},
    )
    assert again.json()["verified_accepted"] == 0
    kept = client.get("/api/annotations?verified=true", headers=_auth(token)).json()["items"]
    assert kept[0]["message_id"] == "pw1"
    assert kept[0]["human_label"] == "restricted"
    assert kept[0]["is_verified"] is True


def test_placed_enron_annotation_file_stays_unverified(client):
    token = _login(client, "enron-file", "employee-pass-8")
    payload = ENRON_CSV.read_bytes()
    imported = client.post(
        "/api/annotations/import",
        headers=_auth(token),
        files={"upload": ("enron_annotation.csv", payload, "text/csv")},
        data={"accept_verified": "true"},
    )
    assert imported.status_code == 200, imported.text
    assert imported.json()["inserted"] == 380
    assert imported.json()["verified_accepted"] == 0
    stats = client.get("/api/annotations/stats", headers=_auth(token)).json()
    assert stats["total"] == 380
    assert stats["verified"] == 0
    assert stats["suggested_by_label"] == {
        "Needs Review": 300,
        "Restricted": 47,
        "Confidential": 24,
        "Public": 9,
    }
    page = client.get("/api/annotations?verified=false&limit=100&offset=300", headers=_auth(token)).json()
    assert page["total"] == 380
    assert len(page["items"]) == 80
    assert all(item["human_label"] is None and item["is_verified"] is False for item in page["items"])
