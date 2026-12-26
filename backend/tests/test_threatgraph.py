from fastapi.testclient import TestClient
from app.graph_engine import build_threat_graph, export_stix_bundle
from app.main import app


def _auth_headers(client: TestClient) -> dict:
    res = client.post("/api/auth/login", json={"username": "analyst", "password": "AnalystPass#2026"})
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_networkx_correlation_centrality_sorting_and_stix_bundle():
    events = [
        {"id": 1, "source_host": "host-a", "indicator": "10.0.0.99", "indicator_type": "IP", "severity": "LOW", "confidence": 0.9},
        {"id": 2, "source_host": "host-b", "indicator": "10.0.0.99", "indicator_type": "IP", "severity": "HIGH", "confidence": 0.9},
        {"id": 3, "source_host": "host-a", "indicator": "evil'quote.example", "indicator_type": "DOMAIN", "severity": "CRITICAL", "confidence": 0.95},
    ]
    graph = build_threat_graph(events)
    assert len(graph["correlated_clusters"]) == 1
    assert graph["nodes"][0]["centrality"] >= graph["nodes"][-1]["centrality"]
    bundle = export_stix_bundle(events)
    assert bundle["type"] == "bundle"
    assert bundle["id"].startswith("bundle--")
    assert len(bundle["objects"]) == 3
    domain_obj = bundle["objects"][2]
    assert domain_obj["pattern_type"] == "stix"
    assert "valid_from" in domain_obj and "created" in domain_obj
    assert domain_obj["pattern"] == "[domain-name:value = 'evil\\'quote.example']"


def test_threatgraph_api_auth_validation_and_contain():
    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200
        assert client.get("/api/threat/overview").status_code == 401
        assert client.post("/api/threat/events", json={"source_host": "h1", "indicator": "1.2.3.4"}).status_code == 401

        headers = _auth_headers(client)
        bad_len = client.post(
            "/api/threat/events",
            headers=headers,
            json={"source_host": "h1", "indicator": "A" * 200, "indicator_type": "IP", "severity": "HIGH"},
        )
        assert bad_len.status_code == 422

        bad_enum = client.post(
            "/api/threat/events",
            headers=headers,
            json={"source_host": "h1", "indicator": "bad.example", "indicator_type": "BOGUS", "severity": "HIGH"},
        )
        assert bad_enum.status_code == 422

        missing_case = client.post(
            "/api/threat/cases/999999/contain",
            headers=headers,
            json={"analyst_notes": "test note", "status": "CONTAINED"},
        )
        assert missing_case.status_code == 404

        res = client.post(
            "/api/threat/events",
            headers=headers,
            json={"source_host": "db-prod-02", "indicator": "203.0.113.77", "indicator_type": "IP", "severity": "CRITICAL"},
        )
        assert res.status_code == 201
        ov = client.get("/api/threat/overview", headers=headers)
        assert ov.status_code == 200
        created_case = next((c for c in ov.json()["cases"] if c["primary_ioc"] == "203.0.113.77" and c["status"] == "OPEN"), None)
        assert created_case is not None

        contain = client.post(
            f"/api/threat/cases/{created_case['id']}/contain",
            headers=headers,
            json={"analyst_notes": "Isolated db-prod-02", "status": "CONTAINED"},
        )
        assert contain.status_code == 200
        assert client.post(
            f"/api/threat/cases/{created_case['id']}/contain",
            headers=headers,
            json={"analyst_notes": "Duplicate", "status": "CONTAINED"},
        ).status_code == 409
