import json

from app import main
from app.main import create_app


def client():
    app = create_app()
    app.config.update(TESTING=True)
    return app.test_client()


def test_healthcheck():
    response = client().get("/healthz")
    assert response.status_code == 200
    assert response.json["status"] == "ok"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"


def test_robots_contains_decoy_paths():
    response = client().get("/robots.txt")
    assert response.status_code == 200
    assert "/wp-admin/" in response.text
    assert "/.env" in response.text


def test_wordpress_login_does_not_return_success():
    response = client().post("/wp-login.php", data={"log": "admin", "pwd": "synthetic-test-only"})
    assert response.status_code == 200
    assert "incorretos" in response.text


def test_unknown_path_is_logged_and_not_executed():
    response = client().get("/.env", headers={"User-Agent": "sqlmap/1.8"})
    assert response.status_code == 404


def test_telemetry_classifies_attack_and_redacts_sensitive_query(caplog):
    with caplog.at_level("WARNING", logger="honeypot"):
        response = client().get(
            "/query?q=UNION%20SELECT%201&token=synthetic-token",
            headers={
                "User-Agent": "sqlmap/1.8",
                "Accept-Language": "pt-BR",
            },
        )

    assert response.status_code == 404
    event = json.loads(
        next(record.message for record in caplog.records if '"event"' in record.message)
    )
    assert event["signals"] == ["known_scanner", "attack_pattern"]
    assert "sql_injection" in event["attack_types"]
    assert event["risk_score"] >= 70
    assert event["query"]["values"]["token"] == "[REDACTED]"
    assert event["header_fingerprint"]
    assert event["observed_ip"] == event["client_ip"]


def test_xmlrpc_is_simulated_without_processing_payload():
    response = client().post("/xmlrpc.php", data="<methodCall>")
    assert response.status_code == 403


def test_additional_decoy_surfaces_are_available():
    assert client().get("/cpanel/").status_code == 200
    assert client().get("/phpmyadmin/").status_code == 200
    assert (
        client().post("/admin/", data={"username": "admin", "password": "synthetic"}).status_code
        == 200
    )


def test_dashboard_detail_timeline_and_exports(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "EVENT_DB_PATH", str(tmp_path / "events.sqlite3"))
    monkeypatch.setattr(main, "DASHBOARD_ENABLED", True)
    monkeypatch.setattr(main, "DASHBOARD_TOKEN", "test-token")
    test_client = create_app().test_client()
    test_client.get("/query?q=UNION%20SELECT%201", headers={"User-Agent": "sqlmap/1.8"})

    events = test_client.get("/events?token=test-token&page=1&page_size=10").json
    assert events["total"] == 1
    event = events["events"][0]
    detail = test_client.get(f"/events/{event['request_id']}?token=test-token")
    assert detail.status_code == 200
    timeline = test_client.get(f"/timeline?token=test-token&ip={event['observed_ip']}")
    assert timeline.status_code == 200
    assert timeline.json["total"] == 1
    assert (
        "request_id"
        in test_client.get("/export/events?token=test-token&format=json").json["events"][0]
    )
    assert "request_id" in test_client.get("/export/events?token=test-token&format=csv").text
