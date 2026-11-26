"""HE (802.11ax) and EHT (802.11be) extension elements, plus Multi-Link."""

from __future__ import annotations

from dataclasses import dataclass

from .ht_vht import decode_mcs_map, streams_from_map
from .registry import IEBody, extension
from .util import Reader, bit, bits_field, mac_str


@dataclass(frozen=True, slots=True)
class HeCapabilitiesIE(IEBody):
    htc_he: bool
    twt_requester: bool
    twt_responder: bool
    broadcast_twt: bool
    ofdma_ra: bool
    om_control: bool
    width_40_24ghz: bool
    width_40_80_5ghz: bool
    width_160_5ghz: bool
    width_80p80_5ghz: bool
    ldpc: bool
    stbc_tx: bool
    stbc_rx: bool
    full_bw_ul_mu_mimo: bool
    partial_bw_ul_mu_mimo: bool
    su_beamformer: bool
    su_beamformee: bool
    mu_beamformer: bool
    rx_mcs_80: list[int | None]
    rx_mcs_160: list[int | None] | None
    streams: int
    max_mcs: int | None
    ppe_thresholds_present: bool


@extension(35)
def parse_he_caps(data: bytes) -> HeCapabilitiesIE:
    r = Reader(data)
    mac = r.uint(6)
    phy = r.uint(11)
    rx80 = r.u16()
    r.u16()
    rx160_map: list[int | None] | None = None
    if bit(phy, 3) and r.has(4):
        rx160_map = decode_mcs_map(r.u16(), vht=False)
        r.u16()
    if bit(phy, 4) and r.has(4):
        r.take(4)
    rx = decode_mcs_map(rx80, vht=False)
    supported = [m for m in rx if m is not None]
    return HeCapabilitiesIE(
        htc_he=bit(mac, 0), twt_requester=bit(mac, 1), twt_responder=bit(mac, 2),
        broadcast_twt=bit(mac, 20), ofdma_ra=bit(mac, 26), om_control=bit(mac, 25),
        width_40_24ghz=bit(phy, 1), width_40_80_5ghz=bit(phy, 2), width_160_5ghz=bit(phy, 3),
        width_80p80_5ghz=bit(phy, 4), ldpc=bit(phy, 13), stbc_tx=bit(phy, 18), stbc_rx=bit(phy, 19),
        full_bw_ul_mu_mimo=bit(phy, 22), partial_bw_ul_mu_mimo=bit(phy, 23),
        su_beamformer=bit(phy, 31), su_beamformee=bit(phy, 32), mu_beamformer=bit(phy, 33),
        rx_mcs_80=rx, rx_mcs_160=rx160_map, streams=streams_from_map(rx),
        max_mcs=max(supported) if supported else None, ppe_thresholds_present=bit(phy, 63),
    )


SIX_GHZ_WIDTHS = {0: 20, 1: 40, 2: 80, 3: 160}


@dataclass(frozen=True, slots=True)
class SixGhzOperationInfo:
    primary_channel: int
    width_code: int
    duplicate_beacon: bool
    regulatory_info: int
    ccfs0: int
    ccfs1: int
    min_rate_mbps: int


@dataclass(frozen=True, slots=True)
class HeOperationIE(IEBody):
    default_pe_duration: int
    twt_required: bool
    txop_rts_threshold: int
    vht_info_present: bool
    cohosted_bss: bool
    er_su_disable: bool
    bss_color: int
    partial_bss_color: bool
    bss_color_disabled: bool
    basic_mcs_map: list[int | None]
    vht_width_code: int | None
    vht_ccfs0: int | None
    vht_ccfs1: int | None
    max_bssid_indicator: int | None
    six_ghz: SixGhzOperationInfo | None


@extension(36)
def parse_he_op(data: bytes) -> HeOperationIE:
    r = Reader(data)
    params = r.uint(3)
    color = r.u8()
    basic = r.u16()
    vht_present, cohosted, six_present = bit(params, 14), bit(params, 15), bit(params, 17)
    vw = vc0 = vc1 = mbi = None
    if vht_present:
        vw, vc0, vc1 = r.u8(), r.u8(), r.u8()
    if cohosted:
        mbi = r.u8()
    six = None
    if six_present:
        prim, ctrl, c0, c1, mr = r.u8(), r.u8(), r.u8(), r.u8(), r.u8()
        six = SixGhzOperationInfo(prim, ctrl & 0x03, bit(ctrl, 2), bits_field(ctrl, 3, 3), c0, c1, mr)
    return HeOperationIE(
        default_pe_duration=bits_field(params, 0, 3), twt_required=bit(params, 3),
        txop_rts_threshold=bits_field(params, 4, 10), vht_info_present=vht_present, cohosted_bss=cohosted,
        er_su_disable=bit(params, 16), bss_color=color & 0x3F, partial_bss_color=bit(color, 6),
        bss_color_disabled=bit(color, 7), basic_mcs_map=decode_mcs_map(basic, vht=False),
        vht_width_code=vw, vht_ccfs0=vc0, vht_ccfs1=vc1, max_bssid_indicator=mbi, six_ghz=six,
    )


@dataclass(frozen=True, slots=True)
class HeSixGhzBandCapsIE(IEBody):
    min_mpdu_start_spacing: int
    max_ampdu_exp: int
    max_mpdu_len: int
    sm_power_save: int


@extension(59)
def parse_he_6ghz_caps(data: bytes) -> HeSixGhzBandCapsIE:
    v = Reader(data).u16()
    return HeSixGhzBandCapsIE(bits_field(v, 0, 3), bits_field(v, 3, 3), bits_field(v, 6, 2), bits_field(v, 9, 2))


@dataclass(frozen=True, slots=True)
class EhtCapabilitiesIE(IEBody):
    epcs_priority_access: bool
    om_control: bool
    width_320_6ghz: bool
    su_beamformer: bool
    su_beamformee: bool
    streams: int
    max_mcs: int | None


@extension(108)
def parse_eht_caps(data: bytes) -> EhtCapabilitiesIE:
    r = Reader(data)
    mac = r.u16()
    phy = r.uint(9)
    # Supported EHT-MCS/NSS set (non-20-MHz-only form): 3 bytes per BW, nibbles = Rx/Tx NSS
    nss = {9: 0, 11: 0, 13: 0}
    if r.has(3):
        b = r.take(3)
        for mcs, byte in zip((9, 11, 13), b, strict=True):
            nss[mcs] = max(nss[mcs], byte & 0x0F)
    supported = [m for m, n in nss.items() if n > 0]
    return EhtCapabilitiesIE(
        epcs_priority_access=bit(mac, 0), om_control=bit(mac, 1), width_320_6ghz=bit(phy, 1),
        su_beamformer=bit(phy, 5), su_beamformee=bit(phy, 6),
        streams=max(nss.values()), max_mcs=max(supported) if supported else None,
    )


EHT_WIDTHS = {0: 20, 1: 40, 2: 80, 3: 160, 4: 320}


@dataclass(frozen=True, slots=True)
class EhtOperationIE(IEBody):
    op_info_present: bool
    disabled_subchannel_present: bool
    default_pe_duration: bool
    width_mhz: int | None
    ccfs0: int | None
    ccfs1: int | None
    disabled_subchannel_bitmap: int | None


@extension(106)
def parse_eht_op(data: bytes) -> EhtOperationIE:
    r = Reader(data)
    params = r.u8()
    r.take(4)  # basic EHT-MCS and NSS set
    present, disabled = bit(params, 0), bit(params, 1)
    width = c0 = c1 = bitmap = None
    if present and r.has(3):
        ctrl, c0, c1 = r.u8(), r.u8(), r.u8()
        width = EHT_WIDTHS.get(ctrl & 0x07)
        if disabled and r.has(2):
            bitmap = r.u16()
    return EhtOperationIE(present, disabled, bit(params, 2), width, c0, c1, bitmap)


ML_TYPES = {0: "Basic", 1: "Probe Request", 2: "Reconfiguration", 3: "TDLS", 4: "Priority Access", 5: "EPCS"}


@dataclass(frozen=True, slots=True)
class MultiLinkIE(IEBody):
    type: int
    type_name: str
    mld_mac: str | None
    link_id: int | None
    max_simultaneous_links: int | None
    per_sta_profiles: int


@extension(107)
def parse_multi_link(data: bytes) -> MultiLinkIE:
    r = Reader(data)
    ctrl = r.u16()
    mtype = ctrl & 0x07
    mld = link = maxlinks = None
    profiles = 0
    if mtype == 0 and r.has(7):
        info_len = r.u8()
        common = Reader(r.take(max(0, min(info_len - 1, r.remaining()))))
        mld = mac_str(common.take(6))
        if bit(ctrl, 4) and common.has(1):
            link = common.u8() & 0x0F
        if bit(ctrl, 5) and common.has(1):
            common.u8()
        if bit(ctrl, 6) and common.has(2):
            common.u16()
        if bit(ctrl, 7) and common.has(2):
            common.u16()
        if bit(ctrl, 8) and common.has(2):
            maxlinks = (common.u16() & 0x0F) + 1
        while r.has(2):
            sid, sln = r.u8(), r.u8()
            r.take(min(sln, r.remaining()))
            if sid == 0:
                profiles += 1
    return MultiLinkIE(mtype, ML_TYPES.get(mtype, f"Type {mtype}"), mld, link, maxlinks, profiles)
