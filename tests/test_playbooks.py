"""Titia Saikali | playbooks service contract and boundary tests."""
import pytest

MAIN = "/playbooks"


def test_valid_seeded_request(client, admin):
    response = client.get(MAIN, headers=admin)
    assert response.status_code == 200
    data = response.json["data"]
    assert data["count"] > 0


def test_invalid_request(client, admin):
    response = client.open("/playbooks", method="POST", json={} if "POST" == "POST" else None, headers=admin)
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
    response = client.get("/playbooks/999999", headers=admin)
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
    response = client.post("/playbooks/workflow-alerts/scan", json={"hours": 0}, headers=admin)
    assert response.status_code == 400


def test_overdue_notifications_are_created_once(app, client, admin):
    from sqlalchemy import text
    from app.extensions import db

    with app.app_context():
        db.session.execute(text("UPDATE response_actions SET assigned_user_id=2 WHERE action_id=3"))
        db.session.commit()
    path = "/playbooks/workflow-alerts/scan"
    first = client.post(path, json={"hours": 1}, headers=admin)
    second = client.post(path, json={"hours": 1}, headers=admin)
    assert first.json["data"]["alerts_created"] > 0
    assert second.json["data"]["alerts_created"] == 0
    inbox = client.get("/notifications/user/2", headers=admin).json["data"]["notifications"]
    assert any(row["title"] == "Response action is overdue" for row in inbox)
