"""Tests for multi-feed ingestion, DuckDB persistence, and OASIS STIX 2.1 export."""

from __future__ import annotations

from pathlib import Path

import stix2

from cti_graph.graph import ThreatIntelGraph
from cti_graph.ingest import load_cti_dataset, persist_to_duckdb

DATASETS_DIR = Path(__file__).resolve().parents[1] / "datasets"


def test_ingest_loads_feeds_and_persists_duckdb() -> None:
    dataset = load_cti_dataset(DATASETS_DIR)
    assert "198.51.100.42" in dataset.indicators
    assert "203.0.113.77" in dataset.indicators
    assert "Operation Cobalt Dusk" in dataset.campaigns
    assert "CVE-2024-3400" in dataset.cves

    con = persist_to_duckdb(dataset)
    ind_count = con.execute("SELECT COUNT(*) FROM indicators").fetchone()[0]
    obs_count = con.execute("SELECT COUNT(*) FROM observations").fetchone()[0]
    rel_count = con.execute("SELECT COUNT(*) FROM relationships").fetchone()[0]
    con.close()

    assert ind_count == len(dataset.indicators)
    assert obs_count >= ind_count
    assert rel_count > 15


def test_stix_bundle_export_is_valid_and_excludes_suppressed_indicators() -> None:
    graph = ThreatIntelGraph.from_datasets_dir(DATASETS_DIR)
    bundle_json = graph.export_stix_bundle(seed="198.51.100.42", max_hops=2)
    parsed = stix2.parse(bundle_json, allow_custom=True)

    assert parsed.type == "bundle"
    assert len(parsed.objects) >= 5
    ind_names = [obj.name for obj in parsed.objects if obj.type == "indicator"]
    assert any("198.51.100.42" in name for name in ind_names)
    assert all("1.1.1.1" not in name for name in ind_names)
