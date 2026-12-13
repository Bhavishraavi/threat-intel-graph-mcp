"""Multi-feed CTI ingestion, normalization, DuckDB persistence, and STIX 2.1 export."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
from typing import Any
import uuid

import duckdb
import httpx
import stix2

from cti_graph.models import FeedObservation, IndicatorType

STIX_UUID_NAMESPACE = uuid.UUID("7f3f0c4a-5d22-4a8e-9b7a-112233445566")
DEFAULT_AS_OF = datetime(2026, 12, 12, 12, 0, 0, tzinfo=timezone.utc)


def deterministic_stix_id(stix_type: str, key: str) -> str:
    """Create a deterministic STIX 2.1 identifier for repeatable graph linking."""
    uid = uuid.uuid5(STIX_UUID_NAMESPACE, f"{stix_type}:{key.lower()}")
    return f"{stix_type}--{uid}"


def build_stix_pattern(value: str, ioc_type: IndicatorType) -> str:
    """Build a valid STIX 2.1 indicator pattern string."""
    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    if ioc_type == "ip":
        try:
            addr = ipaddress.ip_address(value.strip())
            obj_type = "ipv6-addr" if addr.version == 6 else "ipv4-addr"
        except ValueError:
            obj_type = "ipv4-addr"
        return f"[{obj_type}:value = '{escaped}']"
    if ioc_type == "domain":
        return f"[domain-name:value = '{escaped}']"
    if ioc_type == "url":
        return f"[url:value = '{escaped}']"
    if ioc_type == "sha256":
        return f"[file:hashes.'SHA-256' = '{escaped.lower()}']"
    return f"[vulnerability:name = '{escaped.upper()}']"


def normalize_ioc_value(value: str, ioc_type: IndicatorType) -> str:
    """Normalize casing/whitespace by indicator type."""
    cleaned = value.strip()
    if ioc_type in {"domain", "sha256"}:
        return cleaned.lower()
    if ioc_type == "cve":
        return cleaned.upper()
    return cleaned


@dataclass
class RawIndicatorRecord:
    """Intermediate normalized indicator before time-decay scoring."""

    value: str
    ioc_type: IndicatorType
    observations: list[FeedObservation] = field(default_factory=list)
    malware_families: set[str] = field(default_factory=set)
    campaigns: set[str] = field(default_factory=set)
    threat_actors: set[str] = field(default_factory=set)
    cves: set[str] = field(default_factory=set)
    attack_techniques: set[str] = field(default_factory=set)
    infrastructure: set[str] = field(default_factory=set)
    resolves_to: set[str] = field(default_factory=set)
    c2_links: set[str] = field(default_factory=set)


@dataclass
class NormalizedCTIDataset:
    """Complete normalized CTI entities and edges ready for graph & DuckDB loading."""

    indicators: dict[str, RawIndicatorRecord]
    cves: dict[str, dict[str, Any]]
    campaigns: dict[str, dict[str, Any]]
    techniques: dict[str, str]
    infrastructure: dict[str, dict[str, str]]
    edges: list[tuple[str, str, str, float]]


def _ensure_indicator(
    store: dict[str, RawIndicatorRecord],
    value: str,
    ioc_type: IndicatorType,
) -> RawIndicatorRecord:
    norm = normalize_ioc_value(value, ioc_type)
    if norm not in store:
        store[norm] = RawIndicatorRecord(value=norm, ioc_type=ioc_type)
    return store[norm]


def _load_json(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError(f"Expected JSON array in {path}")
    return data


def load_cti_dataset(datasets_dir: Path) -> NormalizedCTIDataset:
    """Load and correlate ThreatFox, URLhaus, CISA KEV, and campaign datasets."""
    indicators: dict[str, RawIndicatorRecord] = {}
    cves: dict[str, dict[str, Any]] = {}
    campaigns: dict[str, dict[str, Any]] = {}
    techniques: dict[str, str] = {}
    infrastructure: dict[str, dict[str, str]] = {}
    edges: list[tuple[str, str, str, float]] = []

    def add_infra(label: str, infra_type: str) -> str:
        node_id = f"infra:{label}"
        infrastructure.setdefault(node_id, {"label": label, "infra_type": infra_type})
        return node_id

    for kev in _load_json(datasets_dir / "cisa_kev_sample.json"):
        cve_id = str(kev["cveID"]).upper()
        cves[cve_id] = kev

    for row in _load_json(datasets_dir / "threatfox_sample.json"):
        ioc_type: IndicatorType = row["ioc_type"]
        rec = _ensure_indicator(indicators, row["ioc"], ioc_type)
        source = str(row.get("source_override") or "threatfox")
        reliability = 0.65 if source == "otx_community" else 0.90
        rec.observations.append(
            FeedObservation(
                source=source,
                feed_reliability=reliability,
                raw_confidence=float(row.get("confidence_level", 75)),
                first_seen=str(row["first_seen"]),
                last_seen=str(row["last_seen"]),
                tags=[str(t) for t in row.get("tags", [])],
                reference=str(row.get("reference", "")),
            )
        )
        malware = row.get("malware")
        if malware and str(malware).lower() != "unknown":
            rec.malware_families.add(str(malware))
            edges.append((f"ioc:{rec.value}", f"malware:{malware}", "indicates", 0.90))

        if row.get("asn"):
            asn_id = add_infra(str(row["asn"]), "asn")
            rec.infrastructure.add(str(row["asn"]))
            edges.append((f"ioc:{rec.value}", asn_id, "hosted_on", 0.92))

        if row.get("ssl_cert"):
            cert_id = add_infra(str(row["ssl_cert"]), "ssl_cert")
            rec.infrastructure.add(str(row["ssl_cert"]))
            edges.append((f"ioc:{rec.value}", cert_id, "presents_cert", 0.95))

        for ip_target in row.get("resolves_to", []):
            norm_ip = normalize_ioc_value(str(ip_target), "ip")
            rec.resolves_to.add(norm_ip)
            edges.append((f"ioc:{rec.value}", f"ioc:{norm_ip}", "resolves_to", 0.94))

        for c2 in row.get("c2_links", []):
            c2_norm = str(c2).strip()
            rec.c2_links.add(c2_norm)
            edges.append((f"ioc:{rec.value}", f"ioc:{c2_norm}", "communicates_with", 0.93))

        for cve_id in row.get("cves", []):
            upper_cve = str(cve_id).upper()
            rec.cves.add(upper_cve)
            cves.setdefault(upper_cve, {"cveID": upper_cve, "knownRansomwareCampaignUse": "Unknown"})
            edges.append((f"ioc:{rec.value}", f"cve:{upper_cve}", "exploits", 0.88))

    for row in _load_json(datasets_dir / "urlhaus_sample.json"):
        url_rec = _ensure_indicator(indicators, row["url"], "url")
        url_rec.observations.append(
            FeedObservation(
                source="urlhaus",
                feed_reliability=0.86,
                raw_confidence=float(row.get("confidence_level", 80)),
                first_seen=str(row["first_seen"]),
                last_seen=str(row["last_seen"]),
                tags=[str(t) for t in row.get("tags", [])],
                reference=str(row.get("reference", "")),
            )
        )
        malware = row.get("malware")
        if malware and str(malware).lower() != "unknown":
            url_rec.malware_families.add(str(malware))
            edges.append((f"ioc:{url_rec.value}", f"malware:{malware}", "delivers", 0.90))

        host = row.get("host")
        if host:
            host_str = str(host).strip()
            try:
                ipaddress.ip_address(host_str)
                host_type: IndicatorType = "ip"
            except ValueError:
                host_type = "domain"
            host_rec = _ensure_indicator(indicators, host_str, host_type)
            host_rec.observations.append(
                FeedObservation(
                    source="urlhaus",
                    feed_reliability=0.86,
                    raw_confidence=float(row.get("confidence_level", 80)) * 0.95,
                    first_seen=str(row["first_seen"]),
                    last_seen=str(row["last_seen"]),
                    tags=[str(t) for t in row.get("tags", [])],
                    reference=str(row.get("reference", "")),
                )
            )
            edges.append((f"ioc:{url_rec.value}", f"ioc:{host_rec.value}", "hosted_at", 0.96))

        host_ip = row.get("host_ip")
        if host_ip:
            ip_norm = normalize_ioc_value(str(host_ip), "ip")
            _ensure_indicator(indicators, ip_norm, "ip")
            edges.append((f"ioc:{url_rec.value}", f"ioc:{ip_norm}", "resolves_to", 0.92))

        payload_hash = row.get("payload_sha256")
        if payload_hash:
            hash_norm = normalize_ioc_value(str(payload_hash), "sha256")
            hash_rec = _ensure_indicator(indicators, hash_norm, "sha256")
            hash_rec.observations.append(
                FeedObservation(
                    source="urlhaus",
                    feed_reliability=0.86,
                    raw_confidence=float(row.get("confidence_level", 80)),
                    first_seen=str(row["first_seen"]),
                    last_seen=str(row["last_seen"]),
                    tags=[str(t) for t in row.get("tags", [])],
                    reference=str(row.get("reference", "")),
                )
            )
            if malware and str(malware).lower() != "unknown":
                hash_rec.malware_families.add(str(malware))
            edges.append((f"ioc:{url_rec.value}", f"ioc:{hash_norm}", "drops", 0.95))

    for camp in _load_json(datasets_dir / "attack_campaigns.json"):
        camp_name = str(camp["campaign"])
        campaigns[camp_name] = camp
        camp_node = f"campaign:{camp_name}"
        actor = camp.get("threat_actor")
        if actor:
            edges.append((camp_node, f"actor:{actor}", "attributed_to", 0.85))
        for mal in camp.get("malware_families", []):
            edges.append((camp_node, f"malware:{mal}", "uses_malware", 0.92))
        for cve_id in camp.get("cves", []):
            upper_cve = str(cve_id).upper()
            cves.setdefault(upper_cve, {"cveID": upper_cve, "knownRansomwareCampaignUse": "Unknown"})
            edges.append((camp_node, f"cve:{upper_cve}", "exploits", 0.90))
        for tech in camp.get("attack_techniques", []):
            tech_id = str(tech["id"]).upper()
            tech_name = str(tech.get("name", tech_id))
            techniques[tech_id] = tech_name
            edges.append((camp_node, f"attack:{tech_id}", "uses_technique", 0.90))
        for ioc_val in camp.get("indicators", []):
            key = ioc_val.strip()
            rec = indicators.get(key) or indicators.get(key.lower())
            if rec:
                rec.campaigns.add(camp_name)
                if actor:
                    rec.threat_actors.add(str(actor))
                for mal in camp.get("malware_families", []):
                    rec.malware_families.add(str(mal))
                for cve_id in camp.get("cves", []):
                    rec.cves.add(str(cve_id).upper())
                for tech in camp.get("attack_techniques", []):
                    rec.attack_techniques.add(str(tech["id"]).upper())
                edges.append((f"ioc:{rec.value}", camp_node, "part_of_campaign", 0.90))

    return NormalizedCTIDataset(
        indicators=indicators,
        cves=cves,
        campaigns=campaigns,
        techniques=techniques,
        infrastructure=infrastructure,
        edges=edges,
    )


def persist_to_duckdb(
    dataset: NormalizedCTIDataset,
    db_path: str | Path = ":memory:",
) -> duckdb.DuckDBPyConnection:
    """Store normalized CTI indicators, observations, and relationships in DuckDB."""
    con = duckdb.connect(str(db_path))
    con.execute(
        """
        CREATE OR REPLACE TABLE indicators (
            value VARCHAR PRIMARY KEY,
            ioc_type VARCHAR,
            stix_id VARCHAR,
            stix_pattern VARCHAR,
            observation_count INTEGER,
            malware_families VARCHAR[],
            campaigns VARCHAR[]
        )
        """
    )
    con.execute(
        """
        CREATE OR REPLACE TABLE observations (
            indicator VARCHAR,
            source VARCHAR,
            feed_reliability DOUBLE,
            raw_confidence DOUBLE,
            first_seen VARCHAR,
            last_seen VARCHAR,
            tags VARCHAR[]
        )
        """
    )
    con.execute(
        """
        CREATE OR REPLACE TABLE relationships (
            source_node VARCHAR,
            target_node VARCHAR,
            relationship VARCHAR,
            confidence DOUBLE
        )
        """
    )

    ind_rows = []
    obs_rows = []
    for rec in dataset.indicators.values():
        ind_rows.append(
            (
                rec.value,
                rec.ioc_type,
                deterministic_stix_id("indicator", rec.value),
                build_stix_pattern(rec.value, rec.ioc_type),
                len(rec.observations),
                sorted(rec.malware_families),
                sorted(rec.campaigns),
            )
        )
        for obs in rec.observations:
            obs_rows.append(
                (
                    rec.value,
                    obs.source,
                    obs.feed_reliability,
                    obs.raw_confidence,
                    obs.first_seen,
                    obs.last_seen,
                    obs.tags,
                )
            )

    if ind_rows:
        con.executemany("INSERT INTO indicators VALUES (?, ?, ?, ?, ?, ?, ?)", ind_rows)
    if obs_rows:
        con.executemany("INSERT INTO observations VALUES (?, ?, ?, ?, ?, ?, ?)", obs_rows)
    if dataset.edges:
        con.executemany("INSERT INTO relationships VALUES (?, ?, ?, ?)", dataset.edges)
    return con


def build_stix_bundle_for_objects(
    indicators: list[tuple[str, IndicatorType, float, list[str]]],
    malwares: list[str],
    campaigns: list[dict[str, Any]],
    cves: list[dict[str, Any]],
    techniques: dict[str, str],
    relationships: list[tuple[str, str, str]],
) -> stix2.Bundle:
    """Create a validated OASIS STIX 2.1 Bundle from normalized CTI objects."""
    objects: list[Any] = []
    id_map: dict[str, str] = {}

    for value, ioc_type, confidence, labels in indicators:
        stix_id = deterministic_stix_id("indicator", value)
        id_map[f"ioc:{value}"] = stix_id
        objects.append(
            stix2.Indicator(
                id=stix_id,
                name=f"{ioc_type.upper()}: {value}",
                pattern=build_stix_pattern(value, ioc_type),
                pattern_type="stix",
                valid_from="2026-12-01T00:00:00Z",
                confidence=int(round(max(0.0, min(100.0, confidence)))),
                labels=labels or ["malicious-activity"],
            )
        )

    for mal in sorted(set(malwares)):
        stix_id = deterministic_stix_id("malware", mal)
        id_map[f"malware:{mal}"] = stix_id
        objects.append(stix2.Malware(id=stix_id, name=mal, is_family=True))

    for camp in campaigns:
        name = str(camp["campaign"])
        stix_id = deterministic_stix_id("campaign", name)
        id_map[f"campaign:{name}"] = stix_id
        objects.append(
            stix2.Campaign(
                id=stix_id,
                name=name,
                description=str(camp.get("description", "")),
            )
        )
        actor = camp.get("threat_actor")
        if actor:
            actor_id = deterministic_stix_id("threat-actor", str(actor))
            if f"actor:{actor}" not in id_map:
                id_map[f"actor:{actor}"] = actor_id
                objects.append(stix2.ThreatActor(id=actor_id, name=str(actor)))

    for cve in cves:
        cve_id = str(cve["cveID"]).upper()
        stix_id = deterministic_stix_id("vulnerability", cve_id)
        id_map[f"cve:{cve_id}"] = stix_id
        objects.append(
            stix2.Vulnerability(
                id=stix_id,
                name=cve_id,
                description=str(cve.get("shortDescription", cve_id)),
            )
        )

    for tech_id, tech_name in sorted(techniques.items()):
        stix_id = deterministic_stix_id("attack-pattern", tech_id)
        id_map[f"attack:{tech_id}"] = stix_id
        objects.append(
            stix2.AttackPattern(
                id=stix_id,
                name=f"{tech_id} - {tech_name}",
                external_references=[
                    {
                        "source_name": "mitre-attack",
                        "external_id": tech_id,
                        "url": f"https://attack.mitre.org/techniques/{tech_id.replace('.', '/')}/",
                    }
                ],
            )
        )

    seen_rel_ids: set[str] = set()
    for src_key, tgt_key, rel_type in relationships:
        src_stix = id_map.get(src_key)
        tgt_stix = id_map.get(tgt_key)
        if not src_stix or not tgt_stix:
            continue
        stix_rel_type = rel_type.replace("_", "-")
        rel_id = deterministic_stix_id(
            "relationship", f"{src_stix}:{stix_rel_type}:{tgt_stix}"
        )
        if rel_id in seen_rel_ids:
            continue
        seen_rel_ids.add(rel_id)
        objects.append(
            stix2.Relationship(
                id=rel_id,
                relationship_type=stix_rel_type,
                source_ref=src_stix,
                target_ref=tgt_stix,
            )
        )

    return stix2.Bundle(objects=objects, allow_custom=True)


def sync_live_cisa_kev(output_path: Path, limit: int = 25) -> int:
    """Optionally pull fresh entries from CISA's public Known Exploited Vulnerabilities JSON feed."""
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    with httpx.Client(timeout=20.0) as client:
        resp = client.get(url)
        resp.raise_for_status()
        payload = resp.json()
    vulns = payload.get("vulnerabilities", [])[:limit]
    output_path.write_text(json.dumps(vulns, indent=2), encoding="utf-8")
    return len(vulns)
