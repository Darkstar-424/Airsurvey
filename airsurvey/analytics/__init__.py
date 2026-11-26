"""Derived analytics over a set of BSS records."""

from __future__ import annotations

from collections import Counter

from ..models import BssRecord
from ..radio import Band
from .congestion import best_channel, channel_scores
from .distance import estimate_distance_m
from .grouping import group_physical_aps, group_systems
from .interference import interference_findings, rogue_findings
from .types import (
    AnalyticsReport,
    AnalyticsSettings,
    ChannelScore,
    Finding,
    MultiApSystem,
    PhysicalAp,
    Summary,
)

BANDS = (Band.GHZ_2_4, Band.GHZ_5, Band.GHZ_6)
GRADE_ORDER = "FDCBA?"


def summarize(records: list[BssRecord], scores: dict[Band, list[ChannelScore]]) -> Summary:
    """Dashboard counts."""
    congested = sorted((s for band in BANDS for s in scores.get(band, []) if s.ap_count),
                       key=lambda s: -s.score)[:8]
    weakest = sorted(records, key=lambda r: (r.security.score, r.ssid_display))[:8]
    return Summary(
        total_bss=len(records), total_ssids=len({r.ssid for r in records if not r.hidden}),
        hidden=sum(r.hidden for r in records),
        by_band=dict(Counter(str(r.band) for r in records)),
        by_security=dict(Counter(r.security.mode for r in records).most_common()),
        by_generation=dict(Counter(r.phy.generation for r in records).most_common()),
        by_grade=dict(sorted(Counter(r.security.grade for r in records).items(),
                             key=lambda kv: GRADE_ORDER.index(kv[0]) if kv[0] in GRADE_ORDER else 9)),
        by_vendor=dict(Counter(r.vendor or "Unknown" for r in records).most_common(10)),
        most_congested=[(str(s.band), s.channel, s.score) for s in congested],
        weakest_security=[(r.ssid_display, r.bssid, r.security.mode, r.security.grade) for r in weakest],
    )


def apply_distance(records: list[BssRecord], settings: AnalyticsSettings) -> None:
    """Set ``record.distance_m`` using the configured path-loss model."""
    for r in records:
        freq = r.channel.freq_mhz
        if not freq:
            r.distance_m = None
            continue
        tx = settings.tx_power_dbm
        if settings.use_advertised_tx_power and r.power.tpc_tx_power_dbm is not None:
            tx = float(r.power.tpc_tx_power_dbm)
        r.distance_m = estimate_distance_m(r.rssi, freq, tx, settings.path_loss_exponent)


def analyze(records: list[BssRecord], settings: AnalyticsSettings | None = None) -> AnalyticsReport:
    """Run every analytic over ``records`` (mutates group IDs and distance on the records)."""
    settings = settings or AnalyticsSettings()
    apply_distance(records, settings)
    aps = group_physical_aps(records)
    systems = group_systems(records, aps)
    scores = {band: channel_scores(records, band) for band in BANDS}
    best: dict[Band, ChannelScore | None] = {}
    for band in BANDS:
        relevant = band is not Band.GHZ_6 or any(r.band is Band.GHZ_6 for r in records)
        best[band] = best_channel(scores[band]) if relevant else None
    return AnalyticsReport(aps, systems, scores, best, interference_findings(records), rogue_findings(records),
                           summarize(records, scores))


__all__ = ["AnalyticsReport", "AnalyticsSettings", "ChannelScore", "Finding", "MultiApSystem", "PhysicalAp",
           "Summary", "analyze", "estimate_distance_m"]
