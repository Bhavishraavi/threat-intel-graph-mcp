"""Tests for false-positive allowlist suppression and time-decay confidence scoring."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from cti_graph.allowlist import AllowlistEngine
from cti_graph.models import AllowlistMatch, FeedObservation
from cti_graph.scoring import score_indicator

DATASETS_DIR = Path(__file__).resolve().parents[1] / "datasets"


def test_allowlist_suppresses_internal_dns_cdn_sinkholes_and_preserves_threats() -> None:
    engine = AllowlistEngine.from_json_file(DATASETS_DIR / "allowlist.json")

    assert engine.check("10.20.30.40", "ip").suppressed is True
    assert engine.check("192.168.10.55", "ip").suppressed is True
    assert engine.check("127.0.0.1", "ip").suppressed is True
    assert engine.check("169.254.169.254", "ip").suppressed is True
    assert engine.check("1.1.1.1", "ip").suppressed is True
    assert engine.check("8.8.8.8", "ip").suppressed is True
    assert engine.check("104.16.132.229", "ip").suppressed is True

    assert engine.check("sinkhole.shadowserver.org", "domain").suppressed is True
    assert engine.check("https://cdn.cloudflare.net/assets/app.js", "url").suppressed is True
    assert engine.check("https://github.com/org/repo", "url").suppressed is True
    assert (
        engine.check(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "sha256"
        ).suppressed
        is True
    )

    # Active malicious threat indicators must not be suppressed.
    assert engine.check("198.51.100.42", "ip").suppressed is False
    assert engine.check("203.0.113.77", "ip").suppressed is False
    assert engine.check("update-cdn-telemetry.example", "domain").suppressed is False


def test_time_decay_monotonically_reduces_score_and_expires_stale_iocs() -> None:
    as_of = datetime(2026, 12, 12, 12, 0, 0, tzinfo=timezone.utc)
    obs = [
        FeedObservation(
            source="threatfox",
            feed_reliability=0.90,
            raw_confidence=95.0,
            first_seen="2026-12-10T00:00:00Z",
            last_seen="2026-12-12T12:00:00Z",
        )
    ]
    no_al = AllowlistMatch(suppressed=False)

    s0 = score_indicator("ip", obs, no_al, as_of, age_days_override=0.0)
    s14 = score_indicator("ip", obs, no_al, as_of, age_days_override=14.0)
    s60 = score_indicator("ip", obs, no_al, as_of, age_days_override=60.0)

    assert s0.final_score > s14.final_score > s60.final_score
    assert s0.verdict == "CRITICAL"
    assert s14.verdict == "MEDIUM"
    assert s60.verdict == "EXPIRED"


def test_corroboration_and_suppression_scoring() -> None:
    as_of = datetime(2026, 12, 12, 12, 0, 0, tzinfo=timezone.utc)
    obs_single = [
        FeedObservation(
            source="threatfox",
            feed_reliability=0.90,
            raw_confidence=80.0,
            first_seen="2026-12-12T12:00:00Z",
            last_seen="2026-12-12T12:00:00Z",
        )
    ]
    obs_multi = [
        *obs_single,
        FeedObservation(
            source="urlhaus",
            feed_reliability=0.86,
            raw_confidence=80.0,
            first_seen="2026-12-12T12:00:00Z",
            last_seen="2026-12-12T12:00:00Z",
        ),
    ]
    no_al = AllowlistMatch(suppressed=False)

    single = score_indicator("domain", obs_single, no_al, as_of)
    multi = score_indicator("domain", obs_multi, no_al, as_of)
    assert multi.corroboration_sources == 2
    assert multi.final_score > single.final_score

    suppressed = score_indicator(
        "ip",
        obs_multi,
        AllowlistMatch(suppressed=True, reason="Public DNS"),
        as_of,
    )
    assert suppressed.final_score == 0.0
    assert suppressed.verdict == "SUPPRESSED"
