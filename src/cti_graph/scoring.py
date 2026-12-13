"""Time-decay confidence scoring and multi-source corroboration engine."""

from __future__ import annotations

from datetime import datetime, timezone

from cti_graph.models import (
    AllowlistMatch,
    FeedObservation,
    IndicatorType,
    ScoreBreakdown,
    VerdictType,
)

HALF_LIFE_DAYS: dict[IndicatorType, float] = {
    "ip": 14.0,
    "url": 21.0,
    "domain": 45.0,
    "sha256": 180.0,
    "cve": 365.0,
}

DEFAULT_FEED_RELIABILITY: dict[str, float] = {
    "cisa_kev": 0.98,
    "threatfox": 0.90,
    "urlhaus": 0.86,
    "campaign_intel": 0.92,
    "otx_community": 0.65,
}


def parse_iso_datetime(value: str) -> datetime:
    """Parse an ISO-8601 UTC timestamp cleanly."""
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _corroboration_multiplier(distinct_sources: int) -> float:
    if distinct_sources >= 3:
        return 1.22
    if distinct_sources == 2:
        return 1.12
    return 1.0


def _verdict_for_score(score: float, suppressed: bool) -> VerdictType:
    if suppressed:
        return "SUPPRESSED"
    if score >= 80.0:
        return "CRITICAL"
    if score >= 60.0:
        return "HIGH"
    if score >= 35.0:
        return "MEDIUM"
    if score >= 15.0:
        return "LOW"
    return "EXPIRED"


def score_indicator(
    indicator_type: IndicatorType,
    observations: list[FeedObservation],
    allowlist_match: AllowlistMatch,
    as_of: datetime,
    has_kev_link: bool = False,
    has_ransomware_link: bool = False,
    age_days_override: float | None = None,
) -> ScoreBreakdown:
    """Compute an explainable time-decayed threat confidence score (0-100)."""
    half_life = HALF_LIFE_DAYS.get(indicator_type, 30.0)

    if not observations:
        return ScoreBreakdown(
            base_confidence=0.0,
            feed_weight=0.0,
            age_days=0.0,
            half_life_days=half_life,
            decay_factor=1.0,
            corroboration_sources=0,
            corroboration_multiplier=1.0,
            context_boost=0.0,
            suppressed=allowlist_match.suppressed,
            suppression_reason=allowlist_match.reason,
            final_score=0.0,
            verdict="SUPPRESSED" if allowlist_match.suppressed else "EXPIRED",
        )

    best_obs = max(
        observations,
        key=lambda obs: (
            obs.raw_confidence * obs.feed_reliability,
            parse_iso_datetime(obs.last_seen),
        ),
    )
    latest_seen = max(parse_iso_datetime(obs.last_seen) for obs in observations)
    computed_age_days = max(0.0, (as_of - latest_seen).total_seconds() / 86400.0)
    effective_age = age_days_override if age_days_override is not None else computed_age_days

    decay_factor = 0.5 ** (effective_age / half_life)
    distinct_sources = len({obs.source.strip().lower() for obs in observations})
    corr_mult = _corroboration_multiplier(distinct_sources)

    context_boost = 0.0
    if has_kev_link:
        context_boost += 6.0
    if has_ransomware_link:
        context_boost += 6.0

    weighted_base = best_obs.raw_confidence * best_obs.feed_reliability
    decayed_context = round(context_boost * (0.25 + 0.75 * decay_factor), 2)
    raw_final = min(100.0, weighted_base * decay_factor * corr_mult + decayed_context)

    if allowlist_match.suppressed:
        final_score = 0.0
    else:
        final_score = round(raw_final, 2)

    verdict = _verdict_for_score(final_score, allowlist_match.suppressed)
    return ScoreBreakdown(
        base_confidence=round(best_obs.raw_confidence, 2),
        feed_weight=round(best_obs.feed_reliability, 2),
        age_days=round(effective_age, 2),
        half_life_days=half_life,
        decay_factor=round(decay_factor, 4),
        corroboration_sources=distinct_sources,
        corroboration_multiplier=corr_mult,
        context_boost=context_boost,
        suppressed=allowlist_match.suppressed,
        suppression_reason=allowlist_match.reason,
        final_score=final_score,
        verdict=verdict,
    )
