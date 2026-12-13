"""Official MCP Server exposing deterministic CTI lookup, pivot, scoring, and STIX tools."""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer

from cti_graph.graph import IndicatorNotFoundError, ThreatIntelGraph
from cti_graph.models import IndicatorType

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def infer_indicator_type(value: str) -> IndicatorType:
    """Heuristically classify an unknown IOC string for allowlist fallback checks."""
    cleaned = value.strip()
    if cleaned.lower().startswith(("http://", "https://")):
        return "url"
    if cleaned.upper().startswith("CVE-"):
        return "cve"
    try:
        ipaddress.ip_address(cleaned)
        return "ip"
    except ValueError:
        pass
    if len(cleaned) == 64 and all(c in "0123456789abcdefABCDEF" for c in cleaned):
        return "sha256"
    return "domain"


def create_mcp_server(datasets_dir: Path | None = None) -> MCPServer:
    """Create and configure the MCPServer instance backed by ThreatIntelGraph."""
    resolved_dir = datasets_dir or Path(
        os.environ.get("CTI_DATASETS_DIR", str(PROJECT_ROOT / "datasets"))
    )
    graph = ThreatIntelGraph.from_datasets_dir(resolved_dir)

    server = MCPServer(
        name="threat-intel-graph-mcp",
        title="Threat Intel Graph & Time-Decay MCP Server",
        description="Deterministic STIX 2.1 CTI enrichment, false-positive suppression, time-decay scoring, and multi-hop graph pivoting.",
        instructions=(
            "Use cti_lookup to score an IOC with allowlist/time-decay checks, "
            "cti_pivot to uncover related infrastructure/malware/campaigns/CVEs, "
            "and cti_export_stix to retrieve a validated STIX 2.1 bundle."
        ),
    )

    @server.tool()
    def cti_lookup(indicator: str, as_of: str | None = None) -> dict[str, Any]:
        """Enrich an IOC (IP, domain, URL, or SHA256) with allowlist suppression and time-decay score."""
        try:
            enriched = graph.enrich_indicator(indicator, as_of=as_of)
            return {"found": True, **enriched.model_dump()}
        except IndicatorNotFoundError:
            inferred_type = infer_indicator_type(indicator)
            al_match = graph.allowlist.check(indicator, inferred_type)
            return {
                "found": False,
                "indicator": indicator,
                "inferred_type": inferred_type,
                "allowlist": al_match.model_dump(),
                "verdict": "SUPPRESSED" if al_match.suppressed else "UNKNOWN",
                "note": "Indicator not observed in active CTI feeds.",
            }

    @server.tool()
    def cti_pivot(
        seed: str,
        max_hops: int = 2,
        include_suppressed: bool = False,
        as_of: str | None = None,
    ) -> dict[str, Any]:
        """Pivot multi-hop across shared ASNs, TLS certs, malware, campaigns, CVEs, and ATT&CK TTPs."""
        hops = max(1, min(4, int(max_hops)))
        result = graph.pivot(
            seed=seed,
            max_hops=hops,
            include_suppressed=include_suppressed,
            as_of=as_of,
        )
        return result.model_dump()

    @server.tool()
    def cti_score_ioc(
        indicator: str,
        age_days: float | None = None,
        disable_allowlist: bool = False,
    ) -> dict[str, Any]:
        """Compute or simulate the explainable time-decay score breakdown for an indicator."""
        enriched = graph.enrich_indicator(
            indicator,
            age_days_override=age_days,
            disable_allowlist=disable_allowlist,
        )
        return enriched.score.model_dump()

    @server.tool()
    def cti_campaign_summary(campaign: str, as_of: str | None = None) -> dict[str, Any]:
        """Summarize threat actor, malware, CVEs, ATT&CK TTPs, and active/decayed IOCs for a campaign."""
        return graph.campaign_summary(campaign, as_of=as_of).model_dump()

    @server.tool()
    def cti_export_stix(seed: str | None = None, max_hops: int = 2) -> str:
        """Export either the full non-suppressed CTI graph or a pivoted subgraph as STIX 2.1 JSON."""
        return graph.export_stix_bundle(seed=seed, max_hops=max(1, min(4, int(max_hops))))

    @server.resource("cti://overview")
    def cti_overview_resource() -> str:
        """Read-only JSON overview of the loaded Threat Intel Graph."""
        return json.dumps(graph.overview().model_dump(), indent=2)

    return server


def run_stdio_server(datasets_dir: Path | None = None) -> None:
    """Run the MCP server over stdio transport for MCP-compatible agents."""
    server = create_mcp_server(datasets_dir=datasets_dir)
    server.run(transport="stdio")
