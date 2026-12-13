# Threat Intel Graph, Time-Decay Scoring & MCP Server

A **Cyber Threat Intelligence (CTI)** engineering platform that correlates multi-feed indicators (`ThreatFox`, `URLhaus`, `CISA KEV`, `MITRE ATT&CK`) into a **NetworkX + DuckDB knowledge graph**, suppresses false positives on shared/internal infrastructure, computes explainable **time-decayed confidence scores**, exports valid **STIX 2.1 Bundles**, and exposes deterministic tools over the **Model Context Protocol (MCP)** alongside an interactive **FastAPI** workbench UI.

## Architecture

![Threat Intel Graph & MCP Server Architecture](docs/architecture.svg)

## Key Capabilities

1. **False-Positive Suppression (`allowlist.py`)**
   - Automatically suppresses noisy IOC sightings matching RFC1918 private IPs, loopback/link-local ranges, public DNS resolvers (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`), shared CDNs (`cloudflare.net`, `104.16.0.0/12`), researcher sinkholes (`shadowserver.org`), and benign binary allowlists.
2. **Time-Decay Confidence Scoring (`scoring.py`)**
   - Computes dynamic `0–100` threat scores using feed reliability weights, IOC-type half-lives (`ip=14d`, `url=21d`, `domain=45d`, `sha256=180d`, `cve=365d`), multi-source corroboration multipliers, and CISA KEV / ransomware boosts—yielding `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `EXPIRED`, or `SUPPRESSED`.
3. **Multi-Hop Infrastructure Graph Pivoting (`graph.py`)**
   - Links `Indicator ↔ ASN / TLS Cert ↔ Malware ↔ Campaign / Threat Actor ↔ CVE ↔ MITRE ATT&CK` so analysts or agents can pivot 1–3 hops from a single indicator to uncover shared hosting clusters and campaign blast radius.
4. **STIX 2.1 & DuckDB Persistence (`ingest.py`)**
   - Stores normalized CTI observations and edges in DuckDB and exports validated OASIS `stix2.Bundle` JSON (excluding suppressed false positives).
5. **MCP Server (`mcp_server.py`) & FastAPI Workbench (`api.py`)**
   - Exposes `cti_lookup`, `cti_pivot`, `cti_score_ioc`, `cti_campaign_summary`, and `cti_export_stix` via `mcp.server.mcpserver.MCPServer`, plus an interactive SVG graph explorer and time-decay simulator UI.

## Quickstart

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -e ".[dev]"
```

### CLI Examples

```bash
cti-graph overview --datasets datasets
cti-graph lookup 198.51.100.42 --datasets datasets
cti-graph pivot 198.51.100.42 --hops 2 --datasets datasets
cti-graph export-stix --seed 203.0.113.77 --hops 2 --datasets datasets
```

### Launch the Web Workbench UI

```bash
cti-graph serve --host 127.0.0.1 --port 8001
```

Open `http://127.0.0.1:8001` to inspect the interactive radial pivot graph, allowlist suppression reasons, live time-decay curves, and STIX 2.1 exports.

### Run as an MCP Server (stdio)

```bash
cti-graph mcp --datasets datasets
```

### Run Automated Tests

```bash
pytest -v
```
