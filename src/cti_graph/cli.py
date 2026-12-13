"""CLI entry point for Threat Intel Graph operations, MCP server, and Web UI."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import uvicorn

from cti_graph.graph import IndicatorNotFoundError, ThreatIntelGraph
from cti_graph.ingest import sync_live_cisa_kev
from cti_graph.mcp_server import run_stdio_server


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cti-graph",
        description="STIX 2.1 Threat Intel Graph, Time-Decay Scoring & MCP Server",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_sum = sub.add_parser("overview", help="Show CTI graph overview and shared infra clusters")
    p_sum.add_argument("--datasets", type=Path, default=Path("datasets"))

    p_lkp = sub.add_parser("lookup", help="Look up an IOC with allowlist and time-decay scoring")
    p_lkp.add_argument("indicator")
    p_lkp.add_argument("--datasets", type=Path, default=Path("datasets"))

    p_piv = sub.add_parser("pivot", help="Pivot multi-hop across the CTI knowledge graph")
    p_piv.add_argument("seed")
    p_piv.add_argument("--hops", type=int, default=2)
    p_piv.add_argument("--datasets", type=Path, default=Path("datasets"))

    p_stix = sub.add_parser("export-stix", help="Export STIX 2.1 JSON bundle")
    p_stix.add_argument("--seed", default=None)
    p_stix.add_argument("--hops", type=int, default=2)
    p_stix.add_argument("--datasets", type=Path, default=Path("datasets"))
    p_stix.add_argument("--out", type=Path, default=None)

    p_sync = sub.add_parser("sync-kev", help="Optionally refresh CISA KEV sample from cisa.gov")
    p_sync.add_argument("--out", type=Path, default=Path("datasets/cisa_kev_live.json"))
    p_sync.add_argument("--limit", type=int, default=25)

    p_mcp = sub.add_parser("mcp", help="Run the MCP server over stdio")
    p_mcp.add_argument("--datasets", type=Path, default=Path("datasets"))

    p_srv = sub.add_parser("serve", help="Run the FastAPI server and interactive Threat Graph UI")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8001)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "overview":
        graph = ThreatIntelGraph.from_datasets_dir(args.datasets)
        print(json.dumps(graph.overview().model_dump(), indent=2))
        return 0

    if args.command == "lookup":
        graph = ThreatIntelGraph.from_datasets_dir(args.datasets)
        try:
            print(json.dumps(graph.enrich_indicator(args.indicator).model_dump(), indent=2))
            return 0
        except IndicatorNotFoundError as exc:
            print(json.dumps({"found": False, "error": str(exc)}, indent=2))
            return 1

    if args.command == "pivot":
        graph = ThreatIntelGraph.from_datasets_dir(args.datasets)
        try:
            res = graph.pivot(args.seed, max_hops=args.hops)
            print(json.dumps(res.model_dump(), indent=2))
            return 0
        except IndicatorNotFoundError as exc:
            print(json.dumps({"found": False, "error": str(exc)}, indent=2))
            return 1

    if args.command == "export-stix":
        graph = ThreatIntelGraph.from_datasets_dir(args.datasets)
        bundle = graph.export_stix_bundle(seed=args.seed, max_hops=args.hops)
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(bundle, encoding="utf-8")
            print(f"Wrote STIX 2.1 bundle to {args.out}")
        else:
            print(bundle)
        return 0

    if args.command == "sync-kev":
        count = sync_live_cisa_kev(args.out, limit=args.limit)
        print(f"Synced {count} CISA KEV entries to {args.out}")
        return 0

    if args.command == "mcp":
        run_stdio_server(args.datasets)
        return 0

    if args.command == "serve":
        uvicorn.run("cti_graph.api:app", host=args.host, port=args.port, reload=False)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
