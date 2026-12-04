"""Mohammad Kourani | users service contract and boundary tests."""
import pytest

MAIN = "/users"


def test_valid_seeded_request(client, admin):
    response = client.get(MAIN, headers=admin)
    assert response.status_code == 200
    data = response.json["data"]
    assert data["count"] == 6


def test_invalid_request(client, admin):
    response = client.open("/users/register", method="POST", json={} if "POST" == "POST" else None, headers=admin)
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
    response = client.get("/users/does-not-exist", headers=admin)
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
    response = client.post("/users/login", json={"username": "ADMIN", "password": "wrong"})
    assert response.status_code == 401


def test_login_rate_limit_rejects_at_configured_boundary(app, client, monkeypatch):
    app.config.update(LOGIN_RATE_LIMIT=2, LOGIN_RATE_WINDOW_SECONDS=60)
    monkeypatch.setattr("app.services.users.rate_limit.time", lambda: 120)
    request = {"username": "unknown", "password": "wrong"}
    assert [client.post("/users/login", json=request).status_code for _ in range(3)] == [401, 401, 429]
    monkeypatch.setattr("app.services.users.rate_limit.time", lambda: 180)
    assert client.post("/users/login", json=request).status_code == 401

def test_case_insensitive_login(client):
    response = client.post("/users/login", json={"username": "ADMIN", "password": "Admin@1234"})
    assert response.status_code == 200
    assert response.json["data"]["user"]["username"] == "admin"
