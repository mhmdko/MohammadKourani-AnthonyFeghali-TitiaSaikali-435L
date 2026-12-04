"""Anthony Feghali | vulnerabilities service contract and boundary tests."""
import pytest

MAIN = "/vulnerabilities"


def test_valid_seeded_request(client, admin):
    response = client.get(MAIN, headers=admin)
    assert response.status_code == 200
    data = response.json["data"]
    assert data["count"] > 0


def test_invalid_request(client, admin):
    response = client.open("/vulnerabilities/search?asset_id=no", method="GET", json={} if "GET" == "POST" else None, headers=admin)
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
    response = client.get("/vulnerabilities/999999", headers=admin)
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
    response = client.get("/vulnerabilities/search?asset_id=1", headers=admin)
    assert response.status_code == 200


@pytest.mark.parametrize("score, severity", [(0, "Low"), (3.9, "Low"), (10, "Critical")])
def test_cvss_boundaries(score, severity):
    from app.common.network_validation import require_cvss, severity_for_cvss

    assert severity_for_cvss(require_cvss(score)) == severity

def test_cvss_rejects_above_maximum():
    from app.common.errors import ApiError
    from app.common.network_validation import require_cvss

    with pytest.raises(ApiError, match="0.0 and 10.0"):
        require_cvss(10.1)

def test_secret_replacement_revokes_old_jwt(app, client, admin, tmp_path, monkeypatch):
    from app.config import _require

    key_file = tmp_path / "jwt"
    monkeypatch.delenv("JWT_SECRET", raising=False)
    monkeypatch.setenv("JWT_SECRET_FILE", str(key_file))
    key_file.write_text("a" * 40)
    first = _require("JWT_SECRET")
    assert client.get(MAIN, headers=admin).status_code == 200
    key_file.write_text("b" * 40)
    app.config["JWT_SECRET"] = _require("JWT_SECRET")
    assert app.config["JWT_SECRET"] != first
    assert client.get(MAIN, headers=admin).status_code == 401
