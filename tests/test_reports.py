"""Titia Saikali | reports service contract and boundary tests."""
import pytest

MAIN = "/reports/activity"


def test_valid_seeded_request(client, admin):
    response = client.get(MAIN, headers=admin)
    assert response.status_code == 200
    data = response.json["data"]
    assert data["period"] == "all time"


def test_invalid_request(client, admin):
    response = client.open("/reports/activity?days=0", method="GET", json={} if "GET" == "POST" else None, headers=admin)
    assert response.status_code == 400
    assert response.json["status"] == "error"
    assert response.json["message"]


def test_unauthenticated_request(client):
    response = client.get(MAIN)
    assert response.status_code == 401
    assert response.json["status"] == "error"


def test_employee_forbidden(client, role_headers):
    response = client.get(MAIN, headers=role_headers["employee"])
    assert response.status_code == 403
    assert response.json["status"] == "error"


def test_missing_resource(client, admin):
    response = client.get("/reports/nonexistent", headers=admin)
    assert response.status_code == 404
    assert response.json["status"] == "error"


@pytest.mark.parametrize("fault, code, message", [
    ("unexpected", 500, "Internal server error"),
    ("readonly", 503, "Database temporarily unavailable. Retry later."),
])
def test_fault_response_is_sanitized(client, admin, fault, code, message):
    response = client.get(MAIN, headers={**admin, "X-Lab-Fault": fault})
    assert response.status_code == code
    assert response.json == {"status": "error", "message": message}
    if code == 503:
        assert response.headers["Retry-After"] == "2"
    assert client.get(MAIN, headers=admin).status_code == 200


def test_service_boundary(client, admin):
    response = client.get("/reports/analytics/incident-trends?days=366", headers=admin)
    assert response.status_code == 400


def test_incident_analytics_groups_recent_rows(client, admin, monkeypatch):
    from datetime import datetime, timezone

    monkeypatch.setattr("app.services.reports.routes.utc_now", lambda: datetime(2026, 11, 1, tzinfo=timezone.utc))
    response = client.get("/reports/analytics/incident-trends?days=365", headers=admin)
    assert response.status_code == 200
    groups = response.json["data"]["groups"]
    assert groups
    assert sum(group["count"] for group in groups) == 7
    assert any(group["mean_resolution_hours"] is not None for group in groups)
