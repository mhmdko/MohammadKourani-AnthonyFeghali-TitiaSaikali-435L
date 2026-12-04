"""Anthony Feghali | threats service contract and boundary tests."""
import pytest

MAIN = "/threats"


def test_valid_seeded_request(client, admin):
    response = client.get(MAIN, headers=admin)
    assert response.status_code == 200
    data = response.json["data"]
    assert data["count"] > 0


def test_invalid_request(client, admin):
    response = client.open("/threats/search?severity=invalid", method="GET", json={} if "GET" == "POST" else None, headers=admin)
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
    response = client.get("/threats/999999", headers=admin)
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
    response = client.get("/threats/feed/lookup?type=Domain&value=TRAINING-INDICATOR.EXAMPLE", headers=admin)
    assert response.status_code == 200


def test_feed_returns_normalized_match_and_source(client, admin):
    result = client.get("/threats/feed/lookup?type=Domain&value=Training-Indicator.Example", headers=admin)
    assert result.json["data"] == {"source": "EECE 435L mock feed", "matches": [
        {"type": "Domain", "value": "training-indicator.example", "severity": "Medium"}
    ]}

def test_feed_http_success_and_failure(app, client, admin):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    class Feed(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"indicators":[{"type":"Domain","value":"Training-Indicator.Example","severity":"High"}]}')

    server = ThreadingHTTPServer(("127.0.0.1", 0), Feed)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    app.config["THREAT_FEED_URL"] = f"http://127.0.0.1:{server.server_port}/feed"
    route = "/threats/feed/lookup?type=Domain&value=training-indicator.example"
    try:
        response = client.get(route, headers=admin)
        assert response.status_code == 200
        assert response.json["data"]["source"] == "configured HTTP feed"
        assert response.json["data"]["matches"][0]["severity"] == "High"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    assert client.get(route, headers=admin).status_code == 503
