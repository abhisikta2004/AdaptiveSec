def test_browser_ui_is_served_by_the_api(client):
    page = client.get("/")
    assert page.status_code == 200
    assert "AdaptiveSec" in page.text
    script = client.get("/static/app.js")
    assert script.status_code == 200
    assert "streamlit" not in script.text.lower()
    assert "/auth/login" in script.text
