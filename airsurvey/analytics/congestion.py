"""Per-channel congestion scoring and best-channel recommendation."""

from __future__ import annotations

import math

from ..models import BssRecord
from ..radio import NON_OVERLAPPING_24, PSC_6, Band, all_channels, is_dfs_channel
from .types import ChannelScore

DFS_PENALTY = 5.0


def overlap_factor(channel: int, rec: BssRecord) -> float:
    """How much ``rec``'s occupied spectrum overlaps 20 MHz ``channel`` (0..1)."""
    if not rec.channel.subchannels:
        return 0.0
    if rec.band is Band.GHZ_2_4:
        # 2.4 GHz channels are 5 MHz apart with ~20-22 MHz masks: 5 channels apart = no overlap.
        return max(max(0.0, 1 - abs(channel - s) / 5) for s in rec.channel.subchannels)
    return 1.0 if channel in rec.channel.subchannels else 0.0


def rssi_weight(rssi: int) -> float:
    """0 at -95 dBm, 1 at -35 dBm and above."""
    return max(0.0, min(1.0, (rssi + 95) / 60))


def candidate_channels(band: Band) -> list[int]:
    if band is Band.GHZ_2_4:
        return sorted(NON_OVERLAPPING_24)
    if band is Band.GHZ_6:
        return sorted(PSC_6)
    # UNII-4 (169-177) is not permitted for APs in most regulatory domains.
    return [c for c in all_channels(band) if c <= 165]


def channel_scores(records: list[BssRecord], band: Band) -> list[ChannelScore]:
    """Score every 20 MHz channel in ``band`` from 0 (clear) to 100 (saturated).

    Each AP contributes ``overlap × (0.3 + 0.7 × rssi_weight) × (1 + utilization)``
    where utilization comes from its BSS Load element when advertised. The sum
    is mapped to 0–100 with ``100 × (1 − e^(−sum/1.5))``.
    """
    recs = [r for r in records if r.band is band]
    cands = set(candidate_channels(band))
    out: list[ChannelScore] = []
    for ch in all_channels(band):
        total = 0.0
        co = overl = 0
        strongest: int | None = None
        utils: list[float] = []
        for r in recs:
            f = overlap_factor(ch, r)
            if f <= 0:
                continue
            util = r.bss_load.channel_utilization_pct / 100 if r.bss_load else 0.0
            total += f * (0.3 + 0.7 * rssi_weight(r.rssi)) * (1 + util)
            if r.channel.primary == ch:
                co += 1
                if r.bss_load:
                    utils.append(r.bss_load.channel_utilization_pct)
            else:
                overl += 1
            strongest = r.rssi if strongest is None else max(strongest, r.rssi)
        out.append(ChannelScore(band, ch, round(100 * (1 - math.exp(-total / 1.5)), 1), co, overl, strongest,
                                max(utils) if utils else None, is_dfs_channel(ch, band), ch in cands))
    return out


def best_channel(scores: list[ChannelScore]) -> ChannelScore | None:
    """Lowest-scoring candidate channel (DFS channels get a small penalty)."""
    cands = [s for s in scores if s.recommended_candidate]
    if not cands:
        return None
    return min(cands, key=lambda s: (s.score + (DFS_PENALTY if s.dfs else 0.0), s.channel))
