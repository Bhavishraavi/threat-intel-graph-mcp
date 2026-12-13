"""Pydantic models for CTI ingestion, allowlist suppression, time-decay scoring, and graph pivots."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

IndicatorType = Literal["ip", "domain", "url", "sha256", "cve"]
VerdictType = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "EXPIRED", "SUPPRESSED"]
NodeKind = Literal[
    "indicator",
    "infrastructure",
    "malware",
    "campaign",
    "threat_actor",
    "vulnerability",
    "attack_pattern",
]


class FeedObservation(BaseModel):
    """Single sighting of an indicator from a specific CTI feed."""

    source: str
    feed_reliability: float = Field(ge=0.0, le=1.0)
    raw_confidence: float = Field(ge=0.0, le=100.0)
    first_seen: str
    last_seen: str
    tags: list[str] = Field(default_factory=list)
    reference: str = ""


class AllowlistMatch(BaseModel):
    """Result of evaluating an indicator against false-positive suppression rules."""

    suppressed: bool = False
    category: str | None = None
    reason: str | None = None
    matched_rule: str | None = None


class ScoreBreakdown(BaseModel):
    """Explainable time-decay and multi-source corroboration score breakdown."""

    base_confidence: float
    feed_weight: float
    age_days: float
    half_life_days: float
    decay_factor: float
    corroboration_sources: int
    corroboration_multiplier: float
    context_boost: float
    suppressed: bool
    suppression_reason: str | None = None
    final_score: float
    verdict: VerdictType


class IndicatorEnrichment(BaseModel):
    """Normalized indicator with allowlist status, dynamic score, and linked context."""

    indicator: str
    indicator_type: IndicatorType
    stix_id: str
    stix_pattern: str
    observations: list[FeedObservation] = Field(default_factory=list)
    allowlist: AllowlistMatch
    score: ScoreBreakdown
    malware_families: list[str] = Field(default_factory=list)
    campaigns: list[str] = Field(default_factory=list)
    threat_actors: list[str] = Field(default_factory=list)
    cves: list[str] = Field(default_factory=list)
    attack_techniques: list[str] = Field(default_factory=list)
    infrastructure: list[str] = Field(default_factory=list)


class GraphNode(BaseModel):
    """Typed node in the CTI knowledge graph."""

    id: str
    label: str
    kind: NodeKind
    subtype: str = ""
    score: float | None = None
    verdict: VerdictType | None = None
    suppressed: bool = False
    attributes: dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    """Directed relationship edge in the CTI knowledge graph."""

    source: str
    target: str
    relationship: str
    confidence: float = 1.0


class PivotResult(BaseModel):
    """Multi-hop CTI pivot result returning subgraph, related IOCs, and blast radius."""

    seed: str
    seed_node_id: str
    max_hops: int
    as_of: str
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
    related_indicators: list[IndicatorEnrichment] = Field(default_factory=list)
    malware_families: list[str] = Field(default_factory=list)
    campaigns: list[str] = Field(default_factory=list)
    threat_actors: list[str] = Field(default_factory=list)
    cves: list[str] = Field(default_factory=list)
    attack_techniques: list[str] = Field(default_factory=list)
    shared_infrastructure: list[str] = Field(default_factory=list)


class CampaignSummary(BaseModel):
    """Aggregated threat intelligence brief for a campaign or malware cluster."""

    name: str
    threat_actors: list[str] = Field(default_factory=list)
    malware_families: list[str] = Field(default_factory=list)
    active_indicators: int
    decayed_indicators: int
    suppressed_indicators: int
    cves: list[str] = Field(default_factory=list)
    attack_techniques: list[str] = Field(default_factory=list)
    infrastructure: list[str] = Field(default_factory=list)
    top_indicators: list[IndicatorEnrichment] = Field(default_factory=list)


class GraphOverview(BaseModel):
    """High-level summary metrics for the CTI knowledge graph."""

    as_of: str
    total_indicators: int
    active_indicators: int
    decayed_indicators: int
    suppressed_indicators: int
    total_nodes: int
    total_edges: int
    verdict_counts: dict[str, int] = Field(default_factory=dict)
    source_counts: dict[str, int] = Field(default_factory=dict)
    campaigns: list[str] = Field(default_factory=list)
    shared_infra_clusters: list[dict[str, Any]] = Field(default_factory=list)


class ScoreSimulationRequest(BaseModel):
    """What-if simulation payload to inspect time-decay curves for an IOC."""

    indicator: str
    age_days_override: float | None = Field(default=None, ge=0.0, le=3650.0)
    disable_allowlist: bool = False
