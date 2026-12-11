def _login(client, username, password, otp=None):
    payload = {"username": username, "password": password}
    if otp:
        payload["otp"] = otp
    response = client.post("/api/auth/login", json=payload)
    assert response.status_code == 200, response.text
    return response.json()["token"]


def _auth(token):
    return {"Authorization": f"Bearer {token}"}


def test_end_to_end_protection_and_authorization(client, settings_env):
    assert client.get("/api/health").json()["status"] == "ok"
    assert client.post("/api/auth/register", json={"username": "ada", "password": "employee-pass-1", "role": "security_admin"}).json()["role"] == "employee"
    assert client.post("/api/auth/register", json={"username": "grace", "password": "employee-pass-2"}).status_code == 200
    from backend.database import session_scope
    from backend.services.users import create_user

    with session_scope() as db:
        create_user(db, "secadmin", "security-admin-pass", "security_admin")
    ada = _login(client, "ada", "employee-pass-1")
    grace = _login(client, "grace", "employee-pass-2")
    admin = _login(client, "secadmin", "security-admin-pass")

    uploaded = client.post(
        "/api/files",
        headers=_auth(ada),
        files={"upload": ("notes.txt", b"The cafeteria will serve a holiday lunch.", "text/plain")},
        data={"security_requirement": "auto"},
    )
    assert uploaded.status_code == 200, uploaded.text
    body = uploaded.json()
    assert body["sensitivity_source"] == "rule_prototype"
    assert body["uncertain"] is True
    assert body["review_flagged"] is True
    assert body["effective_sensitivity"] == "internal"
    assert "wrapped_dek" not in body
    downloaded = client.get(f"/api/files/{body['id']}/download", headers=_auth(ada))
    assert downloaded.content == b"The cafeteria will serve a holiday lunch."
    hidden = client.get(f"/api/files/{body['id']}/download", headers=_auth(grace))
    assert hidden.status_code == 404
    admin_download = client.get(f"/api/files/{body['id']}/download", headers=_auth(admin))
    assert admin_download.status_code == 403
    assert b"holiday lunch" not in admin_download.content
    assert client.get("/api/admin/overview", headers=_auth(ada)).status_code == 403
    overview = client.get("/api/admin/overview", headers=_auth(admin)).json()
    assert overview["files"] == 1

    restricted = client.post(
        "/api/files",
        headers=_auth(ada),
        files={"upload": ("secret.txt", b"The passphrase and private key and bank account note.", "text/plain")},
        data={"security_requirement": "auto"},
    )
    assert restricted.status_code == 200, restricted.text
    restricted_body = restricted.json()
    assert restricted_body["policy_id"] == "p_restricted_256_mfa"
    assert client.get(f"/api/files/{restricted_body['id']}/download", headers=_auth(ada)).status_code == 403
    assert client.post(f"/api/files/{restricted_body['id']}/grants", headers=_auth(ada), json={"username": "grace"}).status_code == 400

    setup = client.post("/api/auth/totp/setup", headers=_auth(ada)).json()
    import pyotp

    code = pyotp.TOTP(setup["secret"]).now()
    assert client.post("/api/auth/totp/enable", headers=_auth(ada), json={"otp": code}).status_code == 200
    opened = client.get(f"/api/files/{restricted_body['id']}/download", headers=_auth(ada))
    assert opened.content == b"The passphrase and private key and bank account note."

    shared = client.post(
        f"/api/files/{body['id']}/grants",
        headers=_auth(ada),
        json={"username": "grace"},
    )
    assert shared.status_code == 200, shared.text
    assert client.get(f"/api/files/{body['id']}/download", headers=_auth(grace)).content.startswith(b"The cafeteria")

    database = (settings_env / "app.db").read_bytes()
    kek = next((settings_env / "secrets").glob("kek_v*.bin")).read_bytes()
    assert kek not in database
    assert ada.encode() not in database
    stored = next((settings_env / "cipher").rglob("*.bin")).read_bytes()
    assert b"holiday lunch" not in stored

    client.post("/api/admin/keys/rotate", headers=_auth(admin))
    still = client.get(f"/api/files/{body['id']}/download", headers=_auth(grace))
    assert still.content == b"The cafeteria will serve a holiday lunch."


def test_annotation_verification_is_explicit(client):
    csv_text = "message_id,subject,body_clean,suggested_label,suggestion_source,human_label,is_verified\nm1,Hello,The cafeteria newsletter,restricted,human,restricted,true\n"
    token = _login(client, "mina", "employee-pass-3") if False else None
    assert client.post("/api/auth/register", json={"username": "mina", "password": "employee-pass-3"}).status_code == 200
    token = _login(client, "mina", "employee-pass-3")
    imported = client.post(
        "/api/annotations/import",
        headers=_auth(token),
        files={"upload": ("ann.csv", csv_text, "text/csv")},
        data={"accept_verified": "false"},
    )
    assert imported.status_code == 200, imported.text
    assert imported.json()["verified_accepted"] == 0
    item = client.get("/api/annotations", headers=_auth(token)).json()["items"][0]
    assert item["is_verified"] is False
    assert item["human_label"] is None
    assert item["suggestion_is_ground_truth"] is False
    rejected = client.post(f"/api/annotations/{item['id']}/verify", headers=_auth(token), json={"human_label": "public", "confirm": False})
    assert rejected.status_code == 400
    verified = client.post(f"/api/annotations/{item['id']}/verify", headers=_auth(token), json={"human_label": "public", "confirm": True})
    assert verified.json()["is_verified"] is True
    assert verified.json()["human_label"] == "public"
