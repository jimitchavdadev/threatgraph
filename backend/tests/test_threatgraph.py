from fastapi.testclient import TestClient
from app.graph_engine import build_threat_graph, export_stix_bundle
from app.main import app


def test_networkx_correlation_and_stix_bundle():
    events = [
        {"id": 1, "source_host": "host-a", "indicator": "10.0.0.99", "indicator_type": "IP", "severity": "HIGH", "confidence": 0.9},
        {"id": 2, "source_host": "host-b", "indicator": "10.0.0.99", "indicator_type": "IP", "severity": "HIGH", "confidence": 0.9},
    ]
    graph = build_threat_graph(events)
    assert len(graph["correlated_clusters"]) == 1
    bundle = export_stix_bundle(events)
    assert bundle["type"] == "bundle"
    assert len(bundle["objects"]) == 2


def test_threatgraph_api_ingest_and_contain():
    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200
        res = client.post(
            "/api/threat/events",
            json={"source_host": "db-prod-02", "indicator": "203.0.113.77", "indicator_type": "IP", "severity": "CRITICAL"},
        )
        assert res.status_code == 200
        stix = client.get("/api/threat/stix-export")
        assert stix.status_code == 200
        assert stix.json()["type"] == "bundle"
