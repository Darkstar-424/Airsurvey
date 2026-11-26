"""802.11u Interworking, Roaming Consortium, Hotspot 2.0, OWE transition, MBO-OCE."""

from __future__ import annotations

from dataclasses import dataclass, field

from .registry import IEBody, element, vendor
from .util import Reader, bit, mac_str, safe_text

ACCESS_NETWORK_TYPES = {
    0: "Private", 1: "Private with guest access", 2: "Chargeable public", 3: "Free public",
    4: "Personal device", 5: "Emergency services only", 14: "Test/experimental", 15: "Wildcard",
}
VENUE_GROUPS = {
    0: "Unspecified", 1: "Assembly", 2: "Business", 3: "Educational", 4: "Factory/Industrial",
    5: "Institutional", 6: "Mercantile", 7: "Residential", 8: "Storage", 9: "Utility/Misc",
    10: "Vehicular", 11: "Outdoor",
}


@dataclass(frozen=True, slots=True)
class InterworkingIE(IEBody):
    access_network_type: int
    access_network: str
    internet: bool
    asra: bool
    esr: bool
    uesa: bool
    venue_group: str | None
    venue_type: int | None
    hessid: str | None


@element(107)
def parse_interworking(data: bytes) -> InterworkingIE:
    r = Reader(data)
    opts = r.u8()
    vg = vt = None
    hessid = None
    if r.remaining() in (2, 8):
        vg, vt = r.u8(), r.u8()
    if r.has(6):
        hessid = mac_str(r.take(6))
    ant = opts & 0x0F
    return InterworkingIE(ant, ACCESS_NETWORK_TYPES.get(ant, f"Reserved ({ant})"), bit(opts, 4), bit(opts, 5),
                          bit(opts, 6), bit(opts, 7), None if vg is None else VENUE_GROUPS.get(vg, str(vg)),
                          vt, hessid)


@dataclass(frozen=True, slots=True)
class RoamingConsortiumIE(IEBody):
    anqp_oi_count: int
    ois: list[str] = field(default_factory=list)


@element(111)
def parse_roaming_consortium(data: bytes) -> RoamingConsortiumIE:
    r = Reader(data)
    count = r.u8()
    lens = r.u8()
    ois: list[str] = []
    for ln in (lens & 0x0F, lens >> 4):
        if ln and r.has(ln):
            ois.append(r.take(ln).hex().upper())
    if r.remaining():
        ois.append(r.rest().hex().upper())
    return RoamingConsortiumIE(count, ois)


WFA = "50:6F:9A"


@dataclass(frozen=True, slots=True)
class Hotspot20IE(IEBody):
    release: int
    dgaf_disabled: bool
    pps_mo_id: int | None
    anqp_domain_id: int | None


@vendor(WFA, 0x10, "Hotspot 2.0 Indication (Passpoint)")
def parse_hs20(data: bytes) -> Hotspot20IE:
    r = Reader(data)
    cfg = r.u8()
    pps = r.u16() if bit(cfg, 1) and r.has(2) else None
    anqp = r.u16() if bit(cfg, 2) and r.has(2) else None
    return Hotspot20IE((cfg >> 4) + 1, bit(cfg, 0), pps, anqp)


@dataclass(frozen=True, slots=True)
class OweTransitionIE(IEBody):
    bssid: str
    ssid: str
    operating_class: int | None
    channel: int | None


@vendor(WFA, 0x1C, "OWE Transition Mode")
def parse_owe_transition(data: bytes) -> OweTransitionIE:
    r = Reader(data)
    bssid = mac_str(r.take(6))
    ln = r.u8()
    ssid = safe_text(r.take(ln))
    op = ch = None
    if r.has(2):
        op, ch = r.u8(), r.u8()
    return OweTransitionIE(bssid, ssid, op, ch)


MBO_ATTRS = {1: "AP Capability Indication", 2: "Non-preferred Channel Report", 3: "Cellular Data Capabilities",
             4: "Association Disallowed", 5: "Cellular Data Connection Preference",
             6: "Transition Reason Code", 7: "Transition Rejection Reason Code",
             8: "Association Retry Delay", 101: "OCE Capability Indication", 102: "RSSI-based Assoc Rejection",
             103: "Reduced WAN Metrics", 104: "RNR Completeness"}


@dataclass(frozen=True, slots=True)
class MboOceIE(IEBody):
    attributes: list[str]
    cellular_aware: bool
    association_disallowed: bool
    oce: bool


@vendor(WFA, 0x16, "MBO-OCE")
def parse_mbo(data: bytes) -> MboOceIE:
    r = Reader(data)
    names: list[str] = []
    cell = disallowed = oce = False
    while r.has(2):
        aid, ln = r.u8(), r.u8()
        val = r.take(min(ln, r.remaining()))
        names.append(MBO_ATTRS.get(aid, f"Attribute {aid}"))
        if aid == 1 and val:
            cell = bit(val[0], 6)
        elif aid == 4:
            disallowed = True
        elif aid == 101:
            oce = True
    return MboOceIE(names, cell, disallowed, oce)


@dataclass(frozen=True, slots=True)
class P2pIE(IEBody):
    attribute_ids: list[int]


@vendor(WFA, 0x09, "Wi-Fi Direct (P2P)")
def parse_p2p(data: bytes) -> P2pIE:
    r = Reader(data)
    ids: list[int] = []
    while r.has(3):
        aid = r.u8()
        ln = r.u16()
        r.take(min(ln, r.remaining()))
        ids.append(aid)
    return P2pIE(ids)
