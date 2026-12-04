"""Mohammad Kourani | notifications service contract and boundary tests."""
import pytest

MAIN = "/notifications/user/1"


def test_valid_seeded_request(client, admin):
    response = client.get(MAIN, headers=admin)
    assert response.status_code == 200
    data = response.json["data"]
    assert data["count"] == 1


def test_invalid_request(client, admin):
    response = client.open("/notifications", method="POST", json={} if "POST" == "POST" else None, headers=admin)
    assert response.status_code == 400
    assert response.json["status"] == "error"
    assert response.json["message"]


def test_unauthenticated_request(client):
    response = client.get(MAIN)
    assert response.status_code == 401
    assert response.json["status"] == "error"


def test_employee_forbidden(client, role_headers):
    response = client.post("/notifications", json={}, headers=role_headers["employee"])
    assert response.status_code == 403
    assert response.json["status"] == "error"


def test_missing_resource(client, admin):
    response = client.get("/notifications/999999", headers=admin)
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
    response = client.get("/notifications/v2/inbox/1?limit=0", headers=admin)
    assert response.status_code == 400


def test_notification_versions_and_read_filter(client, role_headers):
    analyst = role_headers["analyst"]
    before = client.get("/notifications/user/2", headers=analyst).json["data"]
    assert before["count"] == 2
    after = client.get("/notifications/v2/inbox/2?unread_only=true&limit=1", headers=analyst).json["data"]
    assert after["api_version"] == 2
    assert after["has_more"] is False
    assert len(after["items"]) == 1
    assert after["items"][0]["status"] == "Unread"
    assert client.get("/notifications/v2/inbox/1", headers=analyst).status_code == 403
