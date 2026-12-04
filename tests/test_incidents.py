"""Titia Saikali | incidents service contract and boundary tests."""
import pytest

MAIN = "/incidents"


def test_valid_seeded_request(client, admin):
    response = client.get(MAIN, headers=admin)
    assert response.status_code == 200
    data = response.json["data"]
    assert data["count"] > 0


def test_invalid_request(client, admin):
    response = client.open("/incidents", method="POST", json={} if "POST" == "POST" else None, headers=admin)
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
    response = client.get("/incidents/999999", headers=admin)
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
    response = client.put("/incidents/saved/999999", headers=admin)
    assert response.status_code == 404


def test_bookmark_is_idempotent_private_and_removable(client, role_headers):
    analyst, admin = role_headers["analyst"], role_headers["admin"]
    before = client.get("/incidents/saved", headers=analyst)
    assert before.json["data"]["items"] == []
    incident = next(row["incident_id"] for row in client.get(MAIN, headers=admin).json["data"]["incidents"]
                    if row["assigned_analyst"] and row["assigned_analyst"]["user_id"] == 2)
    path = f"/incidents/saved/{incident}"
    for _ in range(2):
        assert client.put(path, headers=analyst).status_code == 200
    assert len(client.get("/incidents/saved", headers=analyst).json["data"]["items"]) == 1
    assert client.get("/incidents/saved", headers=admin).json["data"]["items"] == []
    assert client.delete(path, headers=analyst).status_code == 200
    assert client.get("/incidents/saved", headers=analyst).json["data"]["items"] == []
