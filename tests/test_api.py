"""Integration tests for FastAPI REST endpoints and interactive dashboard."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from cti_graph.api import create_app

DATASETS_DIR = Path(__file__).resolve().parents[1] / "datasets"
client = TestClient(create_app(DATASETS_DIR))


def test_dashboard_overview_and_indicators_endpoints() -> None:
    home = client.get("/")
    assert home.status_code == 200
    assert "Threat Intel Graph" in home.text

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    overview = client.get("/api/overview").json()
    assert overview["total_indicators"] >= 15
    assert overview["suppressed_indicators"] >= 4
    assert overview["decayed_indicators"] >= 1

    suppressed = client.get("/api/indicators?verdict=SUPPRESSED").json()
    assert any(item["indicator"] == "1.1.1.1" for item in suppressed)


def test_lookup_pivot_simulate_campaign_and_stix_endpoints() -> None:
    lkp = client.get("/api/lookup", params={"indicator": "https://update-cdn-telemetry.example/loader.exe"})
    assert lkp.status_code == 200
    assert lkp.json()["found"] is True

    piv = client.get("/api/pivot", params={"seed": "198.51.100.42", "max_hops": 2})
    assert piv.status_code == 200
    assert "Operation Cobalt Dusk" in piv.json()["campaigns"]

    sim = client.post(
        "/api/simulate",
        json={"indicator": "198.51.100.42", "age_days_override": 90.0},
    )
    assert sim.status_code == 200
    assert sim.json()["enrichment"]["score"]["verdict"] == "EXPIRED"
    assert len(sim.json()["decay_curve"]) == 7

    camp = client.get("/api/campaigns/Operation Cobalt Dusk")
    assert camp.status_code == 200
    assert "LummaStealer" in camp.json()["malware_families"]

    stix_resp = client.get("/api/stix", params={"seed": "203.0.113.77", "max_hops": 2})
    assert stix_resp.status_code == 200
    assert stix_resp.json()["type"] == "bundle"
