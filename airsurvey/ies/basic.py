"""Basic 802.11 elements: SSID, rates, DS, TIM, country, load, power, ERP, ext caps, 11k/11r, RNR."""

from __future__ import annotations

from dataclasses import dataclass, field

from .registry import IEBody, element
from .util import IEError, Reader, bit, mac_str, safe_text, set_bits

# --- SSID / rates / DS / TIM ---------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SsidIE(IEBody):
    raw: bytes
    text: str
    hidden: bool


@element(0)
def parse_ssid(data: bytes) -> SsidIE:
    hidden = len(data) == 0 or all(b == 0 for b in data)
    return SsidIE(data, "" if hidden else safe_text(data), hidden)


#: BSS membership selectors (sent with the basic bit set in a rates element).
MEMBERSHIP_SELECTORS = {127: "HT PHY", 126: "VHT PHY", 123: "GLK", 122: "SAE Hash-to-Element only",
                        121: "EPD", 120: "HE PHY"}


@dataclass(frozen=True, slots=True)
class Rate:
    mbps: float
    basic: bool


@dataclass(frozen=True, slots=True)
class SupportedRatesIE(IEBody):
    rates: list[Rate]
    selectors: list[str] = field(default_factory=list)


def _parse_rates(data: bytes) -> SupportedRatesIE:
    rates: list[Rate] = []
    selectors: list[str] = []
    for b in data:
        basic = bool(b & 0x80)
        value = b & 0x7F
        if basic and value in MEMBERSHIP_SELECTORS:
            selectors.append(MEMBERSHIP_SELECTORS[value])
            continue
        rates.append(Rate(value * 0.5, basic))
    return SupportedRatesIE(rates, selectors)


@element(1)
def parse_supported_rates(data: bytes) -> SupportedRatesIE:
    return _parse_rates(data)


@element(50)
def parse_ext_supported_rates(data: bytes) -> SupportedRatesIE:
    return _parse_rates(data)


@dataclass(frozen=True, slots=True)
class DsParamIE(IEBody):
    channel: int


@element(3)
def parse_ds(data: bytes) -> DsParamIE:
    return DsParamIE(Reader(data).u8())


@dataclass(frozen=True, slots=True)
class TimIE(IEBody):
    dtim_count: int
    dtim_period: int
    multicast_buffered: bool


@element(5)
def parse_tim(data: bytes) -> TimIE:
    r = Reader(data)
    count, period, ctrl = r.u8(), r.u8(), r.u8()
    return TimIE(count, period, bool(ctrl & 1))


# --- Country / BSS load / power ------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CountryTriplet:
    first_channel: int
    num_channels: int
    max_power_dbm: int


@dataclass(frozen=True, slots=True)
class OperatingTriplet:
    extension_id: int
    operating_class: int
    coverage_class: int


ENVIRONMENTS = {" ": "any", "O": "outdoor", "I": "indoor", "X": "non-country", "\x04": "global op-class table"}


@dataclass(frozen=True, slots=True)
class CountryIE(IEBody):
    code: str
    environment: str
    triplets: list[CountryTriplet]
    operating_triplets: list[OperatingTriplet]


@element(7)
def parse_country(data: bytes) -> CountryIE:
    r = Reader(data)
    raw = r.take(3)
    code = raw[:2].decode("ascii", "replace")
    env_char = chr(raw[2])
    triplets: list[CountryTriplet] = []
    ops: list[OperatingTriplet] = []
    while r.has(3):
        a, b, c = r.u8(), r.u8(), r.u8()
        if a >= 201:
            ops.append(OperatingTriplet(a, b, c))
        else:
            triplets.append(CountryTriplet(a, b, int.from_bytes(bytes([c]), "little", signed=True)))
    return CountryIE(code, ENVIRONMENTS.get(env_char, repr(env_char)), triplets, ops)


@dataclass(frozen=True, slots=True)
class BssLoadIE(IEBody):
    station_count: int
    channel_utilization: int
    channel_utilization_pct: float
    available_admission_capacity: int


@element(11)
def parse_bss_load(data: bytes) -> BssLoadIE:
    r = Reader(data)
    stations, util, aac = r.u16(), r.u8(), r.u16()
    return BssLoadIE(stations, util, round(util * 100 / 255, 1), aac)


@dataclass(frozen=True, slots=True)
class PowerConstraintIE(IEBody):
    local_constraint_db: int


@element(32)
def parse_power_constraint(data: bytes) -> PowerConstraintIE:
    return PowerConstraintIE(Reader(data).u8())


@dataclass(frozen=True, slots=True)
class TpcReportIE(IEBody):
    tx_power_dbm: int
    link_margin_db: int


@element(35)
def parse_tpc_report(data: bytes) -> TpcReportIE:
    r = Reader(data)
    return TpcReportIE(r.i8(), r.i8())


@dataclass(frozen=True, slots=True)
class ErpIE(IEBody):
    non_erp_present: bool
    use_protection: bool
    barker_preamble_mode: bool


@element(42)
def parse_erp(data: bytes) -> ErpIE:
    v = Reader(data).u8()
    return ErpIE(bit(v, 0), bit(v, 1), bit(v, 2))


# --- Extended capabilities / 11k / 11r -----------------------------------------------

EXT_CAP_BITS: dict[int, str] = {
    0: "20/40 BSS Coexistence Management", 2: "Extended Channel Switching", 4: "PSMP",
    6: "S-PSMP", 7: "Event", 8: "Diagnostics", 9: "Multicast Diagnostics", 10: "Location Tracking",
    11: "FMS", 12: "Proxy ARP", 13: "Collocated Interference Reporting", 14: "Civic Location",
    15: "Geospatial Location", 16: "TFS", 17: "WNM Sleep Mode", 18: "TIM Broadcast",
    19: "BSS Transition (802.11v)", 20: "QoS Traffic Capability", 21: "AC Station Count",
    22: "Multiple BSSID", 23: "Timing Measurement", 24: "Channel Usage", 25: "SSID List", 26: "DMS",
    27: "UTC TSF Offset", 28: "TPU Buffer STA", 29: "TDLS Peer PSM", 30: "TDLS Channel Switching",
    31: "Interworking (802.11u)", 32: "QoS Map", 33: "EBR", 34: "SSPN Interface", 36: "MSGCF",
    37: "TDLS Support", 38: "TDLS Prohibited", 39: "TDLS Channel Switching Prohibited",
    40: "Reject Unadmitted Frame", 44: "Identifier Location", 45: "U-APSD Coexistence",
    46: "WNM Notification", 47: "QAB Capability", 48: "UTF-8 SSID", 49: "QMF Activated",
    61: "TDLS Wider Bandwidth", 62: "Operating Mode Notification", 65: "Channel Schedule Management",
    66: "Geodatabase Inband Enabling Signal", 67: "Network Channel Control", 68: "White Space Map",
    69: "Channel Availability Query", 70: "FTM Responder", 71: "FTM Initiator", 72: "FILS Capability",
    73: "Extended Spectrum Management", 74: "Future Channel Guidance", 75: "PAD",
    77: "TWT Requester", 78: "TWT Responder", 79: "OBSS Narrow Bandwidth RU in OFDMA Tolerance",
    80: "Complete List of Non-TxBSSID Profiles", 81: "SAE Password Identifiers In Use",
    82: "SAE Password Identifiers Used Exclusively", 84: "Beacon Protection", 85: "Mirrored SCS",
    87: "Local MAC Address Policy",
}


@dataclass(frozen=True, slots=True)
class ExtendedCapabilitiesIE(IEBody):
    set_bits: list[int]
    features: list[str]
    bss_transition: bool
    interworking: bool
    proxy_arp: bool
    multiple_bssid: bool
    twt_responder: bool
    ftm_responder: bool
    beacon_protection: bool
    utf8_ssid: bool


@element(127)
def parse_ext_caps(data: bytes) -> ExtendedCapabilitiesIE:
    value = int.from_bytes(data, "little")
    bits = [n for n in range(len(data) * 8) if bit(value, n)]
    return ExtendedCapabilitiesIE(
        bits, [EXT_CAP_BITS.get(n, f"bit {n}") for n in bits],
        bit(value, 19), bit(value, 31), bit(value, 12), bit(value, 22),
        bit(value, 78), bit(value, 70), bit(value, 84), bit(value, 48),
    )


RM_CAP_BITS: dict[int, str] = {
    0: "Link Measurement", 1: "Neighbor Report", 2: "Parallel Measurements", 3: "Repeated Measurements",
    4: "Beacon Passive Measurement", 5: "Beacon Active Measurement", 6: "Beacon Table Measurement",
    7: "Beacon Measurement Reporting Conditions", 8: "Frame Measurement", 9: "Channel Load Measurement",
    10: "Noise Histogram Measurement", 11: "Statistics Measurement", 12: "LCI Measurement",
    13: "LCI Azimuth", 14: "Transmit Stream/Category Measurement", 15: "Triggered Transmit Stream",
    16: "AP Channel Report", 17: "RM MIB", 27: "Measurement Pilot Transmission Information",
    28: "Neighbor Report TSF Offset", 29: "RCPI Measurement", 30: "RSNI Measurement",
    31: "BSS Average Access Delay", 32: "BSS Available Admission Capacity", 33: "Antenna",
    34: "FTM Range Report", 35: "Civic Location Measurement",
}


@dataclass(frozen=True, slots=True)
class RmEnabledCapabilitiesIE(IEBody):
    features: list[str]
    neighbor_report: bool
    beacon_measurement: bool


@element(70)
def parse_rm_caps(data: bytes) -> RmEnabledCapabilitiesIE:
    value = int.from_bytes(data, "little")
    return RmEnabledCapabilitiesIE(set_bits(value, RM_CAP_BITS), bit(value, 1),
                                   bit(value, 4) or bit(value, 5) or bit(value, 6))


@dataclass(frozen=True, slots=True)
class MobilityDomainIE(IEBody):
    mdid: str
    ft_over_ds: bool
    resource_request_protocol: bool


@element(54)
def parse_mobility_domain(data: bytes) -> MobilityDomainIE:
    r = Reader(data)
    mdid = r.take(2)
    caps = r.u8() if r.has(1) else 0
    return MobilityDomainIE(mdid.hex(), bit(caps, 0), bit(caps, 1))


# --- Reduced Neighbor Report ----------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RnrNeighbor:
    operating_class: int
    channel: int
    bssid: str | None
    short_ssid: str | None
    same_ssid: bool | None
    colocated: bool | None
    mld_id: int | None


@dataclass(frozen=True, slots=True)
class ReducedNeighborReportIE(IEBody):
    neighbors: list[RnrNeighbor]


@element(201)
def parse_rnr(data: bytes) -> ReducedNeighborReportIE:
    r = Reader(data)
    neighbors: list[RnrNeighbor] = []
    while r.has(4):
        hdr = r.u16()
        count = ((hdr >> 4) & 0x0F) + 1
        info_len = (hdr >> 8) & 0xFF
        op_class, channel = r.u8(), r.u8()
        has_bssid = info_len in (7, 8, 9, 11, 12, 13) or info_len >= 16
        has_short = info_len in (5, 6, 11, 12, 13) or info_len >= 16
        has_params = info_len in (2, 6, 8, 9, 12, 13) or info_len >= 16
        has_psd = info_len in (9, 13) or info_len >= 16
        for _ in range(count):
            info = Reader(r.take(info_len))
            info.take(1)  # TBTT offset
            bssid = mac_str(info.take(6)) if has_bssid else None
            short = info.take(4).hex() if has_short else None
            params = info.u8() if has_params else None
            if has_psd:
                info.take(1)
            mld_id = info.u8() if info_len >= 16 else None
            neighbors.append(RnrNeighbor(
                op_class, channel, bssid, short,
                None if params is None else bit(params, 1),
                None if params is None else bit(params, 6),
                mld_id,
            ))
    if r.remaining() and not neighbors:
        raise IEError("RNR too short")
    return ReducedNeighborReportIE(neighbors)


# --- Mesh ------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class MeshIdIE(IEBody):
    mesh_id: str


@element(114)
def parse_mesh_id(data: bytes) -> MeshIdIE:
    return MeshIdIE(safe_text(data))
