"""HT (802.11n) and VHT (802.11ac) capability/operation elements."""

from __future__ import annotations

from dataclasses import dataclass

from .registry import IEBody, element
from .util import Reader, bit, bits_field

SM_POWER_SAVE = {0: "Static", 1: "Dynamic", 2: "Reserved", 3: "Disabled"}
HT_PROTECTION = {0: "None", 1: "Non-member", 2: "20 MHz", 3: "Non-HT mixed"}


@dataclass(frozen=True, slots=True)
class HtCapabilitiesIE(IEBody):
    ldpc: bool
    width_40: bool
    sm_power_save: str
    greenfield: bool
    sgi_20: bool
    sgi_40: bool
    tx_stbc: bool
    rx_stbc_streams: int
    max_amsdu_bytes: int
    dsss_cck_40: bool
    intolerant_40: bool
    ampdu_max_bytes: int
    rx_mcs: list[int]
    streams: int
    rx_highest_rate_mbps: int


@element(45)
def parse_ht_caps(data: bytes) -> HtCapabilitiesIE:
    r = Reader(data)
    info = r.u16()
    ampdu = r.u8()
    mcs = r.take(16)
    rx_bitmask = int.from_bytes(mcs[:10], "little") & ((1 << 77) - 1)
    rx_mcs = [i for i in range(77) if bit(rx_bitmask, i)]
    streams = sum(1 for i in range(4) if mcs[i])
    highest = int.from_bytes(mcs[10:12], "little") & 0x3FF
    return HtCapabilitiesIE(
        ldpc=bit(info, 0), width_40=bit(info, 1), sm_power_save=SM_POWER_SAVE[bits_field(info, 2, 2)],
        greenfield=bit(info, 4), sgi_20=bit(info, 5), sgi_40=bit(info, 6), tx_stbc=bit(info, 7),
        rx_stbc_streams=bits_field(info, 8, 2), max_amsdu_bytes=7935 if bit(info, 11) else 3839,
        dsss_cck_40=bit(info, 12), intolerant_40=bit(info, 14),
        ampdu_max_bytes=(1 << (13 + (ampdu & 0x03))) - 1,
        rx_mcs=rx_mcs, streams=streams, rx_highest_rate_mbps=highest,
    )


@dataclass(frozen=True, slots=True)
class HtOperationIE(IEBody):
    primary_channel: int
    secondary_offset: str | None
    sta_channel_width_any: bool
    rifs: bool
    protection: str
    non_greenfield_present: bool
    obss_non_ht_present: bool
    dual_beacon: bool
    stbc_beacon: bool
    ccfs2: int


@element(61)
def parse_ht_op(data: bytes) -> HtOperationIE:
    r = Reader(data)
    primary = r.u8()
    b1 = r.u8()
    b23 = r.u16()
    b45 = r.u16() if r.has(2) else 0
    offset = {1: "above", 3: "below"}.get(b1 & 0x03)
    return HtOperationIE(
        primary, offset, bit(b1, 2), bit(b1, 3), HT_PROTECTION[b23 & 0x03], bit(b23, 2), bit(b23, 4),
        bit(b45, 6), bit(b45, 7), bits_field(b23, 5, 8),
    )


def decode_mcs_map(value: int, streams: int = 8, base: tuple[int, int, int] = (7, 9, 11),
                   vht: bool = True) -> list[int | None]:
    """Decode a 2-bit-per-stream MCS map into the max MCS per stream (None = unsupported).

    VHT maps: 0 -> MCS 0-7, 1 -> 0-8, 2 -> 0-9. HE maps: 0 -> 0-7, 1 -> 0-9, 2 -> 0-11.
    """
    table = {0: 7, 1: 8, 2: 9} if vht else {0: base[0], 1: base[1], 2: base[2]}
    out: list[int | None] = []
    for s in range(streams):
        code = (value >> (2 * s)) & 0x03
        out.append(None if code == 3 else table[code])
    return out


def streams_from_map(m: list[int | None]) -> int:
    """Highest stream index with a supported MCS."""
    n = 0
    for i, v in enumerate(m):
        if v is not None:
            n = i + 1
    return n


@dataclass(frozen=True, slots=True)
class VhtCapabilitiesIE(IEBody):
    max_mpdu_bytes: int
    supported_width_set: int
    width_160: bool
    width_80p80: bool
    rx_ldpc: bool
    sgi_80: bool
    sgi_160: bool
    tx_stbc: bool
    rx_stbc: int
    su_beamformer: bool
    su_beamformee: bool
    beamformee_sts: int
    sounding_dimensions: int
    mu_beamformer: bool
    mu_beamformee: bool
    txop_ps: bool
    htc_vht: bool
    ext_nss_bw: int
    rx_mcs_map: list[int | None]
    tx_mcs_map: list[int | None]
    streams: int
    max_mcs: int | None


@element(191)
def parse_vht_caps(data: bytes) -> VhtCapabilitiesIE:
    r = Reader(data)
    info = r.u32()
    rx_map = r.u16()
    r.u16()
    tx_map = r.u16()
    r.u16()
    width_set = bits_field(info, 2, 2)
    ext_nss = bits_field(info, 30, 2)
    rx = decode_mcs_map(rx_map)
    supported = [m for m in rx if m is not None]
    return VhtCapabilitiesIE(
        max_mpdu_bytes={0: 3895, 1: 7991, 2: 11454}.get(bits_field(info, 0, 2), 3895),
        supported_width_set=width_set, width_160=width_set in (1, 2) or ext_nss > 0,
        width_80p80=width_set == 2, rx_ldpc=bit(info, 4), sgi_80=bit(info, 5), sgi_160=bit(info, 6),
        tx_stbc=bit(info, 7), rx_stbc=bits_field(info, 8, 3), su_beamformer=bit(info, 11),
        su_beamformee=bit(info, 12), beamformee_sts=bits_field(info, 13, 3) + 1,
        sounding_dimensions=bits_field(info, 16, 3) + 1, mu_beamformer=bit(info, 19),
        mu_beamformee=bit(info, 20), txop_ps=bit(info, 21), htc_vht=bit(info, 22), ext_nss_bw=ext_nss,
        rx_mcs_map=rx, tx_mcs_map=decode_mcs_map(tx_map), streams=streams_from_map(rx),
        max_mcs=max(supported) if supported else None,
    )


VHT_WIDTH_CODES = {0: "20/40 MHz", 1: "80/160/80+80 MHz", 2: "160 MHz (deprecated)", 3: "80+80 MHz (deprecated)"}


@dataclass(frozen=True, slots=True)
class VhtOperationIE(IEBody):
    channel_width_code: int
    channel_width: str
    ccfs0: int
    ccfs1: int
    basic_mcs_map: list[int | None]


@element(192)
def parse_vht_op(data: bytes) -> VhtOperationIE:
    r = Reader(data)
    code, c0, c1 = r.u8(), r.u8(), r.u8()
    basic = r.u16() if r.has(2) else 0xFFFF
    return VhtOperationIE(code, VHT_WIDTH_CODES.get(code, f"Reserved ({code})"), c0, c1, decode_mcs_map(basic))
