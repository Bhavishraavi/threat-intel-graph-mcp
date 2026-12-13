"""Tests for NetworkX multi-hop graph pivoting and MCPServer tool execution."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from cti_graph.graph import ThreatIntelGraph
from cti_graph.mcp_server import create_mcp_server

DATASETS_DIR = Path(__file__).resolve().parents[1] / "datasets"


def test_multi_hop_pivot_uncovers_shared_infra_and_campaign() -> None:
    graph = ThreatIntelGraph.from_datasets_dir(DATASETS_DIR)
    piv = graph.pivot("198.51.100.42", max_hops=2)

    related_values = {item.indicator for item in piv.related_indicators}
    assert "update-cdn-telemetry.example" in related_values
    assert "telemetry-mirror-sync.example" in related_values
    assert "LummaStealer" in piv.malware_families
    assert "Operation Cobalt Dusk" in piv.campaigns
    assert "TA-542" in piv.threat_actors
    assert "CVE-2024-21412" in piv.cves
    assert any("AS64512" in infra for infra in piv.shared_infrastructure)

    clusters = graph.shared_infrastructure_clusters()
    assert len(clusters) >= 2
    assert any("AS64512" in c["infrastructure"] and c["indicator_count"] >= 4 for c in clusters)


def test_campaign_summary_and_stale_decay() -> None:
    graph = ThreatIntelGraph.from_datasets_dir(DATASETS_DIR)

    active_camp = graph.campaign_summary("Operation Cobalt Dusk")
    assert active_camp.active_indicators >= 6
    assert active_camp.suppressed_indicators == 0

    stale_camp = graph.campaign_summary("Legacy Botnet Archive")
    assert stale_camp.decayed_indicators >= 1


def test_mcp_server_tools_and_call_execution() -> None:
    server = create_mcp_server(DATASETS_DIR)

    async def _exercise() -> None:
        tools = await server.list_tools()
        tool_names = {t.name for t in tools}
        assert {
            "cti_lookup",
            "cti_pivot",
            "cti_score_ioc",
            "cti_campaign_summary",
            "cti_export_stix",
        }.issubset(tool_names)

        active_res = await server.call_tool("cti_lookup", {"indicator": "203.0.113.77"})
        active_data = json.loads(active_res.content[0].text)
        assert active_data["found"] is True
        assert active_data["score"]["verdict"] == "CRITICAL"

        fp_res = await server.call_tool("cti_lookup", {"indicator": "1.1.1.1"})
        fp_data = json.loads(fp_res.content[0].text)
        assert fp_data["allowlist"]["suppressed"] is True
        assert fp_data["score"]["verdict"] == "SUPPRESSED"

        unk_res = await server.call_tool("cti_lookup", {"indicator": "8.8.8.8"})
        unk_data = json.loads(unk_res.content[0].text)
        assert unk_data["found"] is False
        assert unk_data["verdict"] == "SUPPRESSED"

        piv_res = await server.call_tool(
            "cti_pivot", {"seed": "203.0.113.77", "max_hops": 2}
        )
        piv_data = json.loads(piv_res.content[0].text)
        assert "LockBit" in piv_data["malware_families"]
        assert "CVE-2024-3400" in piv_data["cves"]

    asyncio.run(_exercise())
