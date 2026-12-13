"""FastAPI application serving CTI graph analytics, pivoting, simulation, and Web UI."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, Response

from cti_graph.graph import IndicatorNotFoundError, ThreatIntelGraph
from cti_graph.mcp_server import infer_indicator_type
from cti_graph.models import (
    CampaignSummary,
    GraphOverview,
    IndicatorEnrichment,
    PivotResult,
    ScoreSimulationRequest,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
STATIC_DIR = Path(__file__).resolve().parent / "static"


def _datasets_dir() -> Path:
    return Path(os.environ.get("CTI_DATASETS_DIR", str(PROJECT_ROOT / "datasets")))


def create_app(datasets_dir: Path | None = None) -> FastAPI:
    """Create the FastAPI app backed by ThreatIntelGraph."""
    resolved_dir = datasets_dir or _datasets_dir()
    graph = ThreatIntelGraph.from_datasets_dir(resolved_dir)

    app = FastAPI(
        title="Threat Intel Graph, Time-Decay Scoring & MCP Server",
        version="0.1.0",
        description="STIX 2.1 CTI enrichment, false-positive suppression, time-decay scoring, and multi-hop graph pivoting.",
    )

    @app.get("/", response_class=HTMLResponse)
    def serve_dashboard() -> HTMLResponse:
        index_path = STATIC_DIR / "index.html"
        if not index_path.exists():
            raise HTTPException(status_code=404, detail="Dashboard UI not found")
        return HTMLResponse(index_path.read_text(encoding="utf-8"))

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "datasets_dir": str(resolved_dir)}

    @app.get("/api/overview", response_model=GraphOverview)
    def get_overview(as_of: str | None = None) -> GraphOverview:
        return graph.overview(as_of=as_of)

    @app.get("/api/indicators", response_model=list[IndicatorEnrichment])
    def list_indicators(
        verdict: str | None = None,
        ioc_type: str | None = None,
        include_suppressed: bool = True,
        q: str | None = None,
        as_of: str | None = None,
    ) -> list[IndicatorEnrichment]:
        items = graph.list_indicators(
            verdict=verdict,
            ioc_type=ioc_type,
            include_suppressed=include_suppressed,
            as_of=as_of,
        )
        if q:
            needle = q.strip().lower()
            items = [
                item
                for item in items
                if needle in item.indicator.lower()
                or any(needle in m.lower() for m in item.malware_families)
                or any(needle in c.lower() for c in item.campaigns)
            ]
        return items

    @app.get("/api/lookup")
    def lookup_indicator(
        indicator: str = Query(..., min_length=1),
        as_of: str | None = None,
    ) -> dict[str, Any]:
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
            }

    @app.get("/api/pivot", response_model=PivotResult)
    def pivot_graph(
        seed: str = Query(..., min_length=1),
        max_hops: int = Query(2, ge=1, le=4),
        include_suppressed: bool = False,
        as_of: str | None = None,
    ) -> PivotResult:
        try:
            return graph.pivot(
                seed=seed,
                max_hops=max_hops,
                include_suppressed=include_suppressed,
                as_of=as_of,
            )
        except IndicatorNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/campaigns/{name}", response_model=CampaignSummary)
    def get_campaign(name: str, as_of: str | None = None) -> CampaignSummary:
        try:
            return graph.campaign_summary(name, as_of=as_of)
        except IndicatorNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/simulate")
    def simulate_decay(req: ScoreSimulationRequest) -> dict[str, Any]:
        try:
            enriched = graph.enrich_indicator(
                req.indicator,
                age_days_override=req.age_days_override,
                disable_allowlist=req.disable_allowlist,
            )
        except IndicatorNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        curve_days = [0, 7, 14, 30, 60, 120, 180]
        decay_curve = []
        for day in curve_days:
            sim = graph.enrich_indicator(
                req.indicator,
                age_days_override=float(day),
                disable_allowlist=req.disable_allowlist,
            )
            decay_curve.append(
                {
                    "age_days": day,
                    "score": sim.score.final_score,
                    "verdict": sim.score.verdict,
                }
            )
        return {
            "enrichment": enriched.model_dump(),
            "decay_curve": decay_curve,
        }

    @app.get("/api/stix")
    def export_stix(
        seed: str | None = None,
        max_hops: int = Query(2, ge=1, le=4),
    ) -> Response:
        try:
            bundle_json = graph.export_stix_bundle(seed=seed, max_hops=max_hops)
        except IndicatorNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return Response(content=bundle_json, media_type="application/json")

    return app


app = create_app()
