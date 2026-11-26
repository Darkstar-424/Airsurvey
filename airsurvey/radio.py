"""Radio math: bands, channel/frequency conversion, channel widths, PHY rates."""

from __future__ import annotations

from enum import StrEnum


class Band(StrEnum):
    """Wi-Fi frequency band."""

    GHZ_2_4 = "2.4 GHz"
    GHZ_5 = "5 GHz"
    GHZ_6 = "6 GHz"
    UNKNOWN = "Unknown"


#: 5 GHz 20 MHz channels grouped into contiguous bonding blocks.
_CHANNELS_5 = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128,
               132, 136, 140, 144, 149, 153, 157, 161, 165, 169, 173, 177]
#: Valid 5 GHz bonded-channel center indices per width.
_CENTERS_5: dict[int, list[int]] = {
    40: [38, 46, 54, 62, 102, 110, 118, 126, 134, 142, 151, 159, 167, 175],
    80: [42, 58, 106, 122, 138, 155, 171],
    160: [50, 114, 163],
}
#: 6 GHz preferred scanning channels.
PSC_6 = frozenset(range(5, 234, 16))
#: Non-overlapping 2.4 GHz channels (FCC/ETSI plan).
NON_OVERLAPPING_24 = frozenset({1, 6, 11})


def band_from_freq(mhz: int | None) -> Band:
    """Return the band for a center frequency in MHz."""
    if mhz is None:
        return Band.UNKNOWN
    if 2400 <= mhz <= 2500:
        return Band.GHZ_2_4
    if 4900 <= mhz < 5925:
        return Band.GHZ_5
    if 5925 <= mhz <= 7125:
        return Band.GHZ_6
    return Band.UNKNOWN


def freq_to_channel(mhz: int | None) -> int | None:
    """Convert a 20 MHz channel center frequency (MHz) to its channel number."""
    if mhz is None:
        return None
    if mhz == 2484:
        return 14
    if 2412 <= mhz <= 2472:
        return (mhz - 2407) // 5
    if mhz == 5935:
        return 2
    if 5950 < mhz <= 7125:
        return (mhz - 5950) // 5
    if 4900 <= mhz < 5925:
        return (mhz - 5000) // 5
    return None


def channel_to_freq(channel: int | None, band: Band) -> int | None:
    """Convert a channel number in ``band`` to its center frequency in MHz."""
    if channel is None or channel <= 0:
        return None
    if band is Band.GHZ_2_4:
        return 2484 if channel == 14 else 2407 + 5 * channel
    if band is Band.GHZ_5:
        return 5000 + 5 * channel
    if band is Band.GHZ_6:
        return 5935 if channel == 2 else 5950 + 5 * channel
    return None


def is_dfs_channel(channel: int, band: Band) -> bool:
    """True for 5 GHz channels that require radar detection (UNII-2/2e)."""
    return band is Band.GHZ_5 and 52 <= channel <= 144


def default_center(primary: int, width: int, band: Band) -> int | None:
    """Return the standard bonded-channel center for ``primary`` at ``width``."""
    n = width // 20
    if width <= 20:
        return primary
    if band is Band.GHZ_5:
        for center in _CENTERS_5.get(width, []):
            if abs(primary - center) < 2 * n:
                return center
        return None
    if band is Band.GHZ_6:
        index = (primary - 1) // 4
        block = index // n
        first = 1 + block * n * 4
        return first + (n - 1) * 2
    return None


def subchannels(primary: int | None, width: int, band: Band, center: int | None,
                secondary_above: bool | None = None) -> list[int]:
    """List the 20 MHz channel numbers occupied by a BSS."""
    if primary is None:
        return []
    if band is Band.GHZ_2_4:
        if width >= 40 and secondary_above is not None:
            other = primary + 4 if secondary_above else primary - 4
            return sorted({primary, other})
        return [primary]
    if width <= 20:
        return [primary]
    c = center if center is not None else default_center(primary, width, band)
    if c is None:
        return [primary]
    n = width // 20
    first = c - 2 * (n - 1)
    chans = [first + 4 * k for k in range(n)]
    if band is Band.GHZ_5:
        chans = [ch for ch in chans if ch in _CHANNELS_5] or [primary]
    return chans


def all_channels(band: Band) -> list[int]:
    """All 20 MHz channels considered for congestion scoring in ``band``."""
    if band is Band.GHZ_2_4:
        return list(range(1, 14))
    if band is Band.GHZ_5:
        return list(_CHANNELS_5)
    if band is Band.GHZ_6:
        return list(range(1, 234, 4))
    return []


# --- PHY rate math -----------------------------------------------------------------

#: MCS index -> (bits per subcarrier, coding rate)
_MCS_TABLE: dict[int, tuple[int, float]] = {
    0: (1, 1 / 2), 1: (2, 1 / 2), 2: (2, 3 / 4), 3: (4, 1 / 2), 4: (4, 3 / 4),
    5: (6, 2 / 3), 6: (6, 3 / 4), 7: (6, 5 / 6), 8: (8, 3 / 4), 9: (8, 5 / 6),
    10: (10, 3 / 4), 11: (10, 5 / 6), 12: (12, 3 / 4), 13: (12, 5 / 6),
}
_DATA_SC_HT_VHT = {20: 52, 40: 108, 80: 234, 160: 468}
_DATA_SC_HE_EHT = {20: 234, 40: 468, 80: 980, 160: 1960, 320: 3920}


def phy_rate_mbps(phy: str, width: int, nss: int, mcs: int, short_gi: bool = True) -> float:
    """Theoretical PHY data rate.

    Args:
        phy: one of ``"ht"``, ``"vht"``, ``"he"``, ``"eht"``.
        width: channel width in MHz.
        nss: spatial streams.
        mcs: MCS index (per-stream index for HT, i.e. 0-7).
        short_gi: HT/VHT 400 ns guard interval; HE/EHT always use the best (0.8 us) GI.
    """
    if nss <= 0 or mcs not in _MCS_TABLE:
        return 0.0
    bits, rate = _MCS_TABLE[mcs]
    if phy in ("ht", "vht"):
        sc = _DATA_SC_HT_VHT.get(width)
        symbol_us = 3.6 if short_gi else 4.0
    else:
        sc = _DATA_SC_HE_EHT.get(width)
        symbol_us = 12.8 + 0.8
    if sc is None:
        return 0.0
    return round(sc * bits * rate * nss / symbol_us, 1)
