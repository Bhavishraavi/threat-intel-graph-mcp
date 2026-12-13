"""Deterministic false-positive suppression for CTI indicators."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from urllib.parse import urlparse

from cti_graph.models import AllowlistMatch, IndicatorType

# Explicit non-routable / internal IPv4 & IPv6 ranges (kept distinct from RFC5737 test-nets).
INTERNAL_IPV4_CIDRS: list[tuple[ipaddress.IPv4Network, str, str]] = [
    (ipaddress.ip_network("10.0.0.0/8"), "internal_ip", "Private RFC1918 IPv4 space (10.0.0.0/8)"),
    (ipaddress.ip_network("172.16.0.0/12"), "internal_ip", "Private RFC1918 IPv4 space (172.16.0.0/12)"),
    (ipaddress.ip_network("192.168.0.0/16"), "internal_ip", "Private RFC1918 IPv4 space (192.168.0.0/16)"),
    (ipaddress.ip_network("127.0.0.0/8"), "internal_ip", "Loopback address space (127.0.0.0/8)"),
    (ipaddress.ip_network("169.254.0.0/16"), "internal_ip", "Link-local / cloud metadata range (169.254.0.0/16)"),
    (ipaddress.ip_network("100.64.0.0/10"), "internal_ip", "Carrier-grade NAT shared address space (100.64.0.0/10)"),
]

INTERNAL_IPV6_CIDRS: list[tuple[ipaddress.IPv6Network, str, str]] = [
    (ipaddress.ip_network("::1/128"), "internal_ip", "IPv6 loopback (::1/128)"),
    (ipaddress.ip_network("fc00::/7"), "internal_ip", "IPv6 unique local address (fc00::/7)"),
    (ipaddress.ip_network("fe80::/10"), "internal_ip", "IPv6 link-local (fe80::/10)"),
]


class AllowlistEngine:
    """Evaluates IPs, domains, URLs, and hashes against curated suppression rules."""

    def __init__(
        self,
        cidr_rules: list[dict[str, str]] | None = None,
        domain_rules: list[dict[str, str]] | None = None,
        hash_rules: list[dict[str, str]] | None = None,
    ) -> None:
        self.cidr_rules: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str, str, str]] = []
        for item in cidr_rules or []:
            net = ipaddress.ip_network(item["cidr"], strict=False)
            self.cidr_rules.append(
                (net, item.get("category", "cdn_or_resolver"), item["reason"], item["cidr"])
            )

        self.domain_rules: list[tuple[str, str, str]] = [
            (
                item["domain"].strip().lower().lstrip("."),
                item.get("category", "trusted_infrastructure"),
                item["reason"],
            )
            for item in (domain_rules or [])
        ]

        self.hash_rules: dict[str, tuple[str, str]] = {
            item["sha256"].strip().lower(): (
                item.get("category", "known_benign_binary"),
                item["reason"],
            )
            for item in (hash_rules or [])
        }

    @classmethod
    def from_json_file(cls, path: Path) -> AllowlistEngine:
        """Load allowlist configuration from a JSON file."""
        if not path.exists():
            return cls()
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(
            cidr_rules=data.get("cidrs", []),
            domain_rules=data.get("domains", []),
            hash_rules=data.get("hashes", []),
        )

    def _check_ip(self, raw_ip: str) -> AllowlistMatch:
        try:
            addr = ipaddress.ip_address(raw_ip.strip())
        except ValueError:
            return AllowlistMatch(suppressed=False)

        if isinstance(addr, ipaddress.IPv4Address):
            for net, category, reason in INTERNAL_IPV4_CIDRS:
                if addr in net:
                    return AllowlistMatch(
                        suppressed=True,
                        category=category,
                        reason=reason,
                        matched_rule=str(net),
                    )
        else:
            for net, category, reason in INTERNAL_IPV6_CIDRS:
                if addr in net:
                    return AllowlistMatch(
                        suppressed=True,
                        category=category,
                        reason=reason,
                        matched_rule=str(net),
                    )

        for net, category, reason, raw_rule in self.cidr_rules:
            if addr.version == net.version and addr in net:
                return AllowlistMatch(
                    suppressed=True,
                    category=category,
                    reason=reason,
                    matched_rule=raw_rule,
                )
        return AllowlistMatch(suppressed=False)

    def _check_domain(self, host: str) -> AllowlistMatch:
        cleaned = host.strip().lower().rstrip(".")
        if not cleaned:
            return AllowlistMatch(suppressed=False)
        for rule_domain, category, reason in self.domain_rules:
            if cleaned == rule_domain or cleaned.endswith("." + rule_domain):
                return AllowlistMatch(
                    suppressed=True,
                    category=category,
                    reason=reason,
                    matched_rule=rule_domain,
                )
        return AllowlistMatch(suppressed=False)

    def check(self, indicator: str, indicator_type: IndicatorType) -> AllowlistMatch:
        """Check whether an indicator should be suppressed as benign or shared infra."""
        if indicator_type == "ip":
            return self._check_ip(indicator)

        if indicator_type == "domain":
            return self._check_domain(indicator)

        if indicator_type == "url":
            parsed = urlparse(indicator.strip())
            hostname = parsed.hostname or ""
            ip_match = self._check_ip(hostname)
            if ip_match.suppressed:
                return ip_match
            return self._check_domain(hostname)

        if indicator_type == "sha256":
            hit = self.hash_rules.get(indicator.strip().lower())
            if hit:
                category, reason = hit
                return AllowlistMatch(
                    suppressed=True,
                    category=category,
                    reason=reason,
                    matched_rule=indicator.strip().lower(),
                )

        return AllowlistMatch(suppressed=False)
