"""NetworkX CTI knowledge graph, multi-hop pivot engine, and STIX bundle exporter."""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import networkx as nx

from cti_graph.allowlist import AllowlistEngine
from cti_graph.ingest import (
    DEFAULT_AS_OF,
    NormalizedCTIDataset,
    build_stix_bundle_for_objects,
    build_stix_pattern,
    deterministic_stix_id,
    load_cti_dataset,
    persist_to_duckdb,
)
from cti_graph.models import (
    AllowlistMatch,
    CampaignSummary,
    GraphEdge,
    GraphNode,
    GraphOverview,
    IndicatorEnrichment,
    PivotResult,
)
from cti_graph.scoring import parse_iso_datetime, score_indicator


class IndicatorNotFoundError(KeyError):
    """Raised when an indicator or entity is missing from the CTI graph."""


class ThreatIntelGraph:
    """In-memory NetworkX + DuckDB threat intelligence graph with time-decay scoring."""

    def __init__(
        self,
        dataset: NormalizedCTIDataset,
        allowlist: AllowlistEngine,
        default_as_of: datetime = DEFAULT_AS_OF,
    ) -> None:
        self.dataset = dataset
        self.allowlist = allowlist
        self.default_as_of = default_as_of
        self.duckdb = persist_to_duckdb(dataset)
        self.graph = nx.DiGraph()
        self._build_graph()

    @classmethod
    def from_datasets_dir(
        cls,
        datasets_dir: Path,
        default_as_of: datetime | None = None,
    ) -> ThreatIntelGraph:
        """Load datasets + allowlist from disk and construct the graph engine."""
        dataset = load_cti_dataset(datasets_dir)
        allowlist = AllowlistEngine.from_json_file(datasets_dir / "allowlist.json")
        return cls(
            dataset=dataset,
            allowlist=allowlist,
            default_as_of=default_as_of or DEFAULT_AS_OF,
        )

    def _resolve_as_of(self, as_of: str | None) -> datetime:
        if as_of:
            return parse_iso_datetime(as_of)
        return self.default_as_of

    def _indicator_has_kev_and_ransomware(self, cves: set[str]) -> tuple[bool, bool]:
        has_kev = False
        has_ransomware = False
        for cve_id in cves:
            meta = self.dataset.cves.get(cve_id)
            if meta:
                has_kev = True
                if str(meta.get("knownRansomwareCampaignUse", "")).lower() == "known":
                    has_ransomware = True
        return has_kev, has_ransomware

    def enrich_indicator(
        self,
        value: str,
        as_of: str | None = None,
        age_days_override: float | None = None,
        disable_allowlist: bool = False,
    ) -> IndicatorEnrichment:
        """Compute allowlist status, time-decayed score, and context for an indicator."""
        cleaned = value.strip()
        rec = self.dataset.indicators.get(cleaned) or self.dataset.indicators.get(cleaned.lower())
        if rec is None:
            raise IndicatorNotFoundError(f"Indicator {value!r} not found in CTI graph")

        as_of_dt = self._resolve_as_of(as_of)
        al_match = (
            AllowlistMatch(suppressed=False)
            if disable_allowlist
            else self.allowlist.check(rec.value, rec.ioc_type)
        )
        has_kev, has_ransomware = self._indicator_has_kev_and_ransomware(rec.cves)
        score = score_indicator(
            indicator_type=rec.ioc_type,
            observations=rec.observations,
            allowlist_match=al_match,
            as_of=as_of_dt,
            has_kev_link=has_kev,
            has_ransomware_link=has_ransomware,
            age_days_override=age_days_override,
        )

        return IndicatorEnrichment(
            indicator=rec.value,
            indicator_type=rec.ioc_type,
            stix_id=deterministic_stix_id("indicator", rec.value),
            stix_pattern=build_stix_pattern(rec.value, rec.ioc_type),
            observations=rec.observations,
            allowlist=al_match,
            score=score,
            malware_families=sorted(rec.malware_families),
            campaigns=sorted(rec.campaigns),
            threat_actors=sorted(rec.threat_actors),
            cves=sorted(rec.cves),
            attack_techniques=sorted(rec.attack_techniques),
            infrastructure=sorted(rec.infrastructure),
        )

    def _build_graph(self) -> None:
        """Populate typed nodes and directed relationship edges in NetworkX."""
        for rec in self.dataset.indicators.values():
            enriched = self.enrich_indicator(rec.value)
            self.graph.add_node(
                f"ioc:{rec.value}",
                label=rec.value,
                kind="indicator",
                subtype=rec.ioc_type,
                score=enriched.score.final_score,
                verdict=enriched.score.verdict,
                suppressed=enriched.allowlist.suppressed,
                attributes={
                    "stix_id": enriched.stix_id,
                    "sources": sorted({o.source for o in rec.observations}),
                },
            )

        for node_id, meta in self.dataset.infrastructure.items():
            self.graph.add_node(
                node_id,
                label=meta["label"],
                kind="infrastructure",
                subtype=meta["infra_type"],
            )

        for cve_id, meta in self.dataset.cves.items():
            self.graph.add_node(
                f"cve:{cve_id}",
                label=cve_id,
                kind="vulnerability",
                subtype="cve",
                attributes={
                    "vendor": meta.get("vendorProject", ""),
                    "product": meta.get("product", ""),
                    "ransomware": meta.get("knownRansomwareCampaignUse", "Unknown"),
                },
            )

        for camp_name, meta in self.dataset.campaigns.items():
            self.graph.add_node(
                f"campaign:{camp_name}",
                label=camp_name,
                kind="campaign",
                subtype="campaign",
                attributes={"description": meta.get("description", "")},
            )
            if meta.get("threat_actor"):
                actor = str(meta["threat_actor"])
                self.graph.add_node(
                    f"actor:{actor}",
                    label=actor,
                    kind="threat_actor",
                    subtype="threat_actor",
                )
            for mal in meta.get("malware_families", []):
                self.graph.add_node(
                    f"malware:{mal}",
                    label=str(mal),
                    kind="malware",
                    subtype="malware",
                )

        for tech_id, tech_name in self.dataset.techniques.items():
            self.graph.add_node(
                f"attack:{tech_id}",
                label=f"{tech_id} ({tech_name})",
                kind="attack_pattern",
                subtype="mitre_attack",
            )

        for src, tgt, rel, conf in self.dataset.edges:
            if not self.graph.has_node(src):
                kind = "malware" if src.startswith("malware:") else "indicator"
                self.graph.add_node(src, label=src.split(":", 1)[-1], kind=kind)
            if not self.graph.has_node(tgt):
                kind = "malware" if tgt.startswith("malware:") else "indicator"
                self.graph.add_node(tgt, label=tgt.split(":", 1)[-1], kind=kind)
            self.graph.add_edge(src, tgt, relationship=rel, confidence=conf)

    def list_indicators(
        self,
        verdict: str | None = None,
        ioc_type: str | None = None,
        include_suppressed: bool = True,
        as_of: str | None = None,
    ) -> list[IndicatorEnrichment]:
        """Return enriched indicators filtered by verdict/type and sorted by score."""
        items: list[IndicatorEnrichment] = []
        for value in self.dataset.indicators:
            enriched = self.enrich_indicator(value, as_of=as_of)
            if not include_suppressed and enriched.allowlist.suppressed:
                continue
            if verdict and enriched.score.verdict != verdict.upper():
                continue
            if ioc_type and enriched.indicator_type != ioc_type.lower():
                continue
            items.append(enriched)
        return sorted(items, key=lambda item: (-item.score.final_score, item.indicator))

    def _resolve_seed_node(self, seed: str) -> str:
        cleaned = seed.strip()
        candidates = [
            cleaned,
            f"ioc:{cleaned}",
            f"ioc:{cleaned.lower()}",
            f"campaign:{cleaned}",
            f"malware:{cleaned}",
            f"cve:{cleaned.upper()}",
            f"actor:{cleaned}",
            f"infra:{cleaned}",
            f"attack:{cleaned.upper()}",
        ]
        for node_id in candidates:
            if self.graph.has_node(node_id):
                return node_id
        for node_id, data in self.graph.nodes(data=True):
            if str(data.get("label", "")).lower() == cleaned.lower():
                return node_id
        raise IndicatorNotFoundError(f"Seed entity {seed!r} not found in CTI graph")

    def pivot(
        self,
        seed: str,
        max_hops: int = 2,
        include_suppressed: bool = False,
        as_of: str | None = None,
    ) -> PivotResult:
        """Traverse the knowledge graph up to max_hops around a seed indicator or entity."""
        seed_node_id = self._resolve_seed_node(seed)
        as_of_dt = self._resolve_as_of(as_of)

        undirected = self.graph.to_undirected()
        visited_dist: dict[str, int] = {seed_node_id: 0}
        queue: deque[str] = deque([seed_node_id])

        while queue:
            current = queue.popleft()
            dist = visited_dist[current]
            if dist >= max_hops:
                continue
            for neighbor in undirected.neighbors(current):
                if neighbor in visited_dist:
                    continue
                ndata = self.graph.nodes[neighbor]
                if (
                    not include_suppressed
                    and ndata.get("kind") == "indicator"
                    and ndata.get("suppressed")
                ):
                    continue
                visited_dist[neighbor] = dist + 1
                queue.append(neighbor)

        sub_nodes: list[GraphNode] = []
        related_indicators: list[IndicatorEnrichment] = []
        malware_families: set[str] = set()
        campaigns: set[str] = set()
        threat_actors: set[str] = set()
        cves: set[str] = set()
        techniques: set[str] = set()
        shared_infra: set[str] = set()

        for node_id in sorted(visited_dist):
            data = self.graph.nodes[node_id]
            kind = data.get("kind", "indicator")
            label = str(data.get("label", node_id))
            if kind == "indicator":
                enriched = self.enrich_indicator(label, as_of=as_of_dt.isoformat())
                sub_nodes.append(
                    GraphNode(
                        id=node_id,
                        label=label,
                        kind="indicator",
                        subtype=enriched.indicator_type,
                        score=enriched.score.final_score,
                        verdict=enriched.score.verdict,
                        suppressed=enriched.allowlist.suppressed,
                        attributes={"hop": visited_dist[node_id]},
                    )
                )
                if node_id != seed_node_id:
                    related_indicators.append(enriched)
            else:
                sub_nodes.append(
                    GraphNode(
                        id=node_id,
                        label=label,
                        kind=kind,
                        subtype=str(data.get("subtype", "")),
                        attributes={"hop": visited_dist[node_id], **data.get("attributes", {})},
                    )
                )
                if kind == "malware":
                    malware_families.add(label)
                elif kind == "campaign":
                    campaigns.add(label)
                elif kind == "threat_actor":
                    threat_actors.add(label)
                elif kind == "vulnerability":
                    cves.add(label)
                elif kind == "attack_pattern":
                    techniques.add(label)
                elif kind == "infrastructure":
                    shared_infra.add(label)

        visited_set = set(visited_dist)
        sub_edges: list[GraphEdge] = []
        for u, v, edata in self.graph.edges(data=True):
            if u in visited_set and v in visited_set:
                sub_edges.append(
                    GraphEdge(
                        source=u,
                        target=v,
                        relationship=str(edata.get("relationship", "related_to")),
                        confidence=float(edata.get("confidence", 1.0)),
                    )
                )

        related_indicators.sort(key=lambda item: (-item.score.final_score, item.indicator))
        return PivotResult(
            seed=seed,
            seed_node_id=seed_node_id,
            max_hops=max_hops,
            as_of=as_of_dt.isoformat(),
            nodes=sub_nodes,
            edges=sub_edges,
            related_indicators=related_indicators,
            malware_families=sorted(malware_families),
            campaigns=sorted(campaigns),
            threat_actors=sorted(threat_actors),
            cves=sorted(cves),
            attack_techniques=sorted(techniques),
            shared_infrastructure=sorted(shared_infra),
        )

    def shared_infrastructure_clusters(self, as_of: str | None = None) -> list[dict[str, Any]]:
        """Identify ASNs and SSL certs shared across multiple non-suppressed indicators."""
        clusters: list[dict[str, Any]] = []
        for node_id, data in self.graph.nodes(data=True):
            if data.get("kind") != "infrastructure":
                continue
            connected = [
                self.graph.nodes[pred]["label"]
                for pred in self.graph.predecessors(node_id)
                if self.graph.nodes[pred].get("kind") == "indicator"
                and not self.graph.nodes[pred].get("suppressed")
            ]
            unique_iocs = sorted(set(connected))
            if len(unique_iocs) >= 2:
                enriched_iocs = [self.enrich_indicator(v, as_of=as_of) for v in unique_iocs]
                avg_score = round(
                    sum(item.score.final_score for item in enriched_iocs) / len(enriched_iocs), 2
                )
                clusters.append(
                    {
                        "infrastructure": data["label"],
                        "type": data.get("subtype", "infra"),
                        "indicator_count": len(unique_iocs),
                        "avg_score": avg_score,
                        "indicators": unique_iocs,
                    }
                )
        return sorted(clusters, key=lambda c: (-c["indicator_count"], -c["avg_score"]))

    def campaign_summary(self, name: str, as_of: str | None = None) -> CampaignSummary:
        """Build a consolidated threat brief for a named campaign."""
        matched_name = None
        for camp_name in self.dataset.campaigns:
            if camp_name.lower() == name.strip().lower():
                matched_name = camp_name
                break
        if matched_name is None:
            raise IndicatorNotFoundError(f"Campaign {name!r} not found")

        meta = self.dataset.campaigns[matched_name]
        enriched: list[IndicatorEnrichment] = []
        infra: set[str] = set()
        for val in meta.get("indicators", []):
            try:
                item = self.enrich_indicator(str(val), as_of=as_of)
                enriched.append(item)
                infra.update(item.infrastructure)
            except IndicatorNotFoundError:
                continue

        suppressed = sum(1 for e in enriched if e.allowlist.suppressed)
        decayed = sum(1 for e in enriched if e.score.verdict == "EXPIRED")
        active = len(enriched) - suppressed - decayed
        enriched.sort(key=lambda item: (-item.score.final_score, item.indicator))

        return CampaignSummary(
            name=matched_name,
            threat_actors=[str(meta["threat_actor"])] if meta.get("threat_actor") else [],
            malware_families=[str(m) for m in meta.get("malware_families", [])],
            active_indicators=active,
            decayed_indicators=decayed,
            suppressed_indicators=suppressed,
            cves=[str(c).upper() for c in meta.get("cves", [])],
            attack_techniques=[str(t["id"]).upper() for t in meta.get("attack_techniques", [])],
            infrastructure=sorted(infra),
            top_indicators=enriched,
        )

    def overview(self, as_of: str | None = None) -> GraphOverview:
        """Return overall counts, verdict distribution, and shared infra clusters."""
        as_of_dt = self._resolve_as_of(as_of)
        all_items = self.list_indicators(include_suppressed=True, as_of=as_of_dt.isoformat())
        verdict_counts = Counter(item.score.verdict for item in all_items)
        source_counts: Counter[str] = Counter()
        for item in all_items:
            for obs in item.observations:
                source_counts[obs.source] += 1

        suppressed_count = verdict_counts.get("SUPPRESSED", 0)
        decayed_count = verdict_counts.get("EXPIRED", 0)
        active_count = len(all_items) - suppressed_count - decayed_count

        return GraphOverview(
            as_of=as_of_dt.isoformat(),
            total_indicators=len(all_items),
            active_indicators=active_count,
            decayed_indicators=decayed_count,
            suppressed_indicators=suppressed_count,
            total_nodes=self.graph.number_of_nodes(),
            total_edges=self.graph.number_of_edges(),
            verdict_counts=dict(verdict_counts),
            source_counts=dict(source_counts),
            campaigns=sorted(self.dataset.campaigns.keys()),
            shared_infra_clusters=self.shared_infrastructure_clusters(as_of=as_of_dt.isoformat()),
        )

    def export_stix_bundle(
        self,
        seed: str | None = None,
        max_hops: int = 2,
        as_of: str | None = None,
    ) -> str:
        """Serialize either the full graph or a pivoted subgraph into valid STIX 2.1 JSON."""
        if seed:
            piv = self.pivot(seed=seed, max_hops=max_hops, include_suppressed=False, as_of=as_of)
            node_ids = {n.id for n in piv.nodes}
            ind_values = [n.label for n in piv.nodes if n.kind == "indicator"]
            rels = [(e.source, e.target, e.relationship) for e in piv.edges]
        else:
            node_ids = set(self.graph.nodes)
            ind_values = [
                self.graph.nodes[n]["label"]
                for n in node_ids
                if self.graph.nodes[n].get("kind") == "indicator"
                and not self.graph.nodes[n].get("suppressed")
            ]
            rels = [
                (u, v, str(d.get("relationship", "related_to")))
                for u, v, d in self.graph.edges(data=True)
            ]

        indicators_payload = []
        for val in ind_values:
            item = self.enrich_indicator(val, as_of=as_of)
            if not item.allowlist.suppressed:
                indicators_payload.append(
                    (
                        item.indicator,
                        item.indicator_type,
                        item.score.final_score,
                        item.malware_families or ["malicious-activity"],
                    )
                )

        malwares = [
            self.graph.nodes[n]["label"]
            for n in node_ids
            if self.graph.nodes[n].get("kind") == "malware"
        ]
        campaigns_list = [
            self.dataset.campaigns[self.graph.nodes[n]["label"]]
            for n in node_ids
            if self.graph.nodes[n].get("kind") == "campaign"
            and self.graph.nodes[n]["label"] in self.dataset.campaigns
        ]
        cves_list = [
            self.dataset.cves[self.graph.nodes[n]["label"]]
            for n in node_ids
            if self.graph.nodes[n].get("kind") == "vulnerability"
            and self.graph.nodes[n]["label"] in self.dataset.cves
        ]
        tech_map = {
            n.split(":", 1)[1]: self.dataset.techniques.get(n.split(":", 1)[1], n.split(":", 1)[1])
            for n in node_ids
            if self.graph.nodes[n].get("kind") == "attack_pattern"
        }

        bundle = build_stix_bundle_for_objects(
            indicators=indicators_payload,
            malwares=malwares,
            campaigns=campaigns_list,
            cves=cves_list,
            techniques=tech_map,
            relationships=rels,
        )
        return bundle.serialize(pretty=True)
