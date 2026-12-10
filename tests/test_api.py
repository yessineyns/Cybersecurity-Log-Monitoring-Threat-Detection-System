import pytest
from fastapi.testclient import TestClient

from logmonitor import database
from logmonitor.api import create_app
from logmonitor.config import load_config
from logmonitor.pipeline import ingest_file


@pytest.fixture
def config(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(f'[database]\npath = "{tmp_path / "api.db"}"\n')
    return load_config(path)


@pytest.fixture
def client(config, sample_log_path):
    conn = database.connect(config["database"]["path"])
    ingest_file(conn, sample_log_path, config)
    conn.close()
    return TestClient(create_app(config))


@pytest.fixture
def empty_client(config):
    return TestClient(create_app(config))


# --- General ----------------------------------------------------------------

def test_health(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_stats(client):
    body = client.get("/api/stats").json()
    assert body["total_events"] == 56
    assert body["successful_logins"] == 5
    assert body["failed_logins"] == 30
    assert body["total_alerts"] == 6
    assert body["threats_detected"] == 5
    assert body["alerts_by_severity"]["Critical"] == 1


def test_empty_database_works(empty_client):
    assert empty_client.get("/api/stats").json()["total_events"] == 0
    assert empty_client.get("/api/events").json() == {"total": 0, "limit": 50, "offset": 0, "items": []}
    assert empty_client.get("/api/charts/success-vs-failed").json() == {"bucket": "hour", "points": []}


def test_dashboard_is_served(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]


def test_unknown_api_path_is_404(client):
    assert client.get("/api/does-not-exist").status_code == 404


def test_post_is_not_allowed(client):
    assert client.post("/api/events").status_code == 405


# --- Events -----------------------------------------------------------------

def test_list_events_default_page(client):
    body = client.get("/api/events").json()
    assert body["total"] == 56
    assert len(body["items"]) == 50
    assert body["items"][0]["timestamp"] == "2026-12-01T16:30:00Z"  # newest first


def test_events_paging(client):
    body = client.get("/api/events", params={"limit": 10, "offset": 50}).json()
    assert len(body["items"]) == 6


def test_search_events_by_partial_ip_or_username(client):
    assert client.get("/api/events", params={"search": "203.0.113.99"}).json()["total"] == 7
    body = client.get("/api/events", params={"search": "dep"}).json()
    assert body["total"] == 10
    assert {e["username"] for e in body["items"]} == {"deploy"}


def test_filter_events(client):
    body = client.get("/api/events", params={"event_type": "ssh_login_failed", "ip": "203.0.113.45"}).json()
    assert body["total"] == 8
    body = client.get("/api/events", params={"result": "success"}).json()
    assert {e["result"] for e in body["items"]} == {"success"}
    body = client.get("/api/events", params={"username": "alice", "result": "failure"}).json()
    assert body["total"] == 5  # 4 SSH failures + 1 gdm-password failure


def test_filter_events_by_ipv6(client):
    body = client.get("/api/events", params={"ip": "2001:0db8:0000::25"}).json()
    assert body["total"] == 1  # the address is normalised before searching


def test_filter_events_by_date(client):
    assert client.get("/api/events", params={"start": "2026-12-01", "end": "2026-12-01"}).json()["total"] == 56
    assert client.get("/api/events", params={"start": "2026-12-02"}).json()["total"] == 0
    assert client.get("/api/events", params={"end": "2026-11-30"}).json()["total"] == 0


def test_get_event(client):
    first = client.get("/api/events", params={"limit": 1}).json()["items"][0]
    response = client.get(f"/api/events/{first['id']}")
    assert response.status_code == 200
    assert response.json()["raw"] == first["raw"]


def test_event_types(client):
    types = client.get("/api/event-types").json()
    assert "ssh_login_failed" in types


@pytest.mark.parametrize("params", [
    {"limit": 0},
    {"limit": 501},
    {"offset": -1},
    {"result": "maybe"},
    {"ip": "not-an-ip"},
    {"ip": "999.1.1.1"},
    {"start": "yesterday"},
    {"start": "2026-12-05", "end": "2026-12-01"},
    {"event_type": "DROP TABLE events"},
    {"search": "x" * 101},
])
def test_invalid_event_parameters_return_422(client, params):
    response = client.get("/api/events", params=params)
    assert response.status_code == 422
    assert "detail" in response.json()


@pytest.mark.parametrize("path", ["/api/events/999999", "/api/alerts/999999"])
def test_unknown_ids_return_404(client, path):
    response = client.get(path)
    assert response.status_code == 404
    assert "not found" in response.json()["detail"]


def test_non_numeric_id_returns_422(client):
    assert client.get("/api/events/abc").status_code == 422


def test_sql_injection_attempt_is_harmless(client):
    response = client.get("/api/events", params={"search": "' OR 1=1 --"})
    assert response.status_code == 200
    assert response.json()["total"] == 0
    assert client.get("/api/stats").json()["total_events"] == 56


# --- Alerts -----------------------------------------------------------------

def test_list_alerts(client):
    body = client.get("/api/alerts").json()
    assert body["total"] == 6
    assert body["items"][0]["rule"] == "root_login"  # most recent activity first


def test_filter_alerts_by_severity(client):
    body = client.get("/api/alerts", params={"severity": "Critical"}).json()
    assert body["total"] == 1
    assert body["items"][0]["rule"] == "success_after_failures"


def test_filter_alerts_by_rule_and_ip(client):
    assert client.get("/api/alerts", params={"rule": "invalid_user"}).json()["total"] == 2
    assert client.get("/api/alerts", params={"ip": "203.0.113.99"}).json()["total"] == 2


@pytest.mark.parametrize("params", [{"severity": "Extreme"}, {"severity": "high"}, {"rule": "magic"}, {"ip": "x"}])
def test_invalid_alert_filters_return_422(client, params):
    assert client.get("/api/alerts", params=params).status_code == 422


def test_alert_details_include_events(client):
    alert = client.get("/api/alerts", params={"rule": "brute_force", "ip": "203.0.113.45"}).json()["items"][0]
    details = client.get(f"/api/alerts/{alert['id']}").json()
    assert details["severity"] == "High"
    assert details["event_count"] == 10
    assert len(details["events"]) == 8  # 8 lines; one is "repeated 3 times"
    assert all(e["source_ip"] == "203.0.113.45" for e in details["events"])


# --- Charts -----------------------------------------------------------------

def test_failed_over_time(client):
    body = client.get("/api/charts/failed-over-time").json()
    assert body["bucket"] == "hour"
    assert sum(p["count"] for p in body["points"]) == 30
    assert body["points"][1] == {"period": "2026-12-01T09:00:00Z", "count": 10}


def test_success_vs_failed_by_day(client):
    body = client.get("/api/charts/success-vs-failed", params={"bucket": "day"}).json()
    assert body == {"bucket": "day", "points": [{"period": "2026-12-01", "success": 5, "failed": 30}]}


def test_invalid_bucket(client):
    assert client.get("/api/charts/success-vs-failed", params={"bucket": "week"}).status_code == 422


def test_severity_distribution(client):
    assert client.get("/api/charts/severity-distribution").json() == [
        {"severity": "Low", "count": 1},
        {"severity": "Medium", "count": 2},
        {"severity": "High", "count": 2},
        {"severity": "Critical", "count": 1},
    ]


def test_top_ips(client):
    body = client.get("/api/charts/top-ips", params={"limit": 2}).json()
    assert [row["ip"] for row in body] == ["203.0.113.45", "192.0.2.77"]
    assert client.get("/api/charts/top-ips", params={"limit": 0}).status_code == 422


# --- Database errors --------------------------------------------------------

def test_unusable_database_returns_503(tmp_path):
    blocker = tmp_path / "not-a-folder"
    blocker.write_text("a file where a folder should be")
    config_path = tmp_path / "config.toml"
    config_path.write_text(f'[database]\npath = "{blocker / "db.sqlite"}"\n')
    client = TestClient(create_app(load_config(config_path)), raise_server_exceptions=False)
    response = client.get("/api/stats")
    assert response.status_code == 503


def test_corrupt_database_returns_503(tmp_path):
    db = tmp_path / "corrupt.db"
    db.write_bytes(b"this is not a sqlite database" * 100)
    config_path = tmp_path / "config.toml"
    config_path.write_text(f'[database]\npath = "{db}"\n')
    client = TestClient(create_app(load_config(config_path)), raise_server_exceptions=False)
    response = client.get("/api/stats")
    assert response.status_code == 503
    assert "detail" in response.json()


@pytest.mark.parametrize("path", ["/css/style.css", "/js/app.js", "/js/api.js", "/js/charts.js",
                                  "/vendor/chart.umd.min.js"])
def test_frontend_assets_are_served(client, path):
    assert client.get(path).status_code == 200


def test_frontend_never_uses_innerhtml():
    # log content is attacker-controlled: the dashboard must insert it as text
    from logmonitor.api import FRONTEND_DIR
    for script in (FRONTEND_DIR / "js").glob("*.js"):
        assert "innerHTML" not in script.read_text().replace("never with innerHTML", ""), script.name
