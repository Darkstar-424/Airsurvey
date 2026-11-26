"""Vendor-specific elements: WMM/QoS, Cisco, Aruba, Ubiquiti, MikroTik, Apple, Broadcom, etc.

Elements whose format is not publicly documented are identified by OUI only
(see :data:`registry.KNOWN_VENDOR_OUIS`); the decoders here cover formats
documented by the vendor or by the Wireshark dissectors.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .registry import IEBody, ParserFn, element, vendor
from .util import Reader, bit, safe_text

AC_NAMES = {0: "AC_BE", 1: "AC_BK", 2: "AC_VI", 3: "AC_VO"}


@dataclass(frozen=True, slots=True)
class WmmAc:
    name: str
    aifsn: int
    acm: bool
    cw_min: int
    cw_max: int
    txop_limit_us: int


@dataclass(frozen=True, slots=True)
class WmmIE(IEBody):
    subtype: str
    version: int
    uapsd: bool
    parameter_set_count: int
    access_categories: list[WmmAc] = field(default_factory=list)


@vendor("00:50:F2", 2, "WMM/WME (QoS)")
def parse_wmm(data: bytes) -> WmmIE:
    r = Reader(data)
    subtype = r.u8()
    version = r.u8()
    qos = r.u8()
    acs: list[WmmAc] = []
    if subtype == 1:
        r.u8()  # reserved
        while r.has(4):
            aci_aifsn, ecw, txop = r.u8(), r.u8(), r.u16()
            acs.append(WmmAc(
                AC_NAMES[(aci_aifsn >> 5) & 0x03], aci_aifsn & 0x0F, bit(aci_aifsn, 4),
                (1 << (ecw & 0x0F)) - 1, (1 << (ecw >> 4)) - 1, txop * 32,
            ))
        acs.sort(key=lambda a: ["AC_BK", "AC_BE", "AC_VI", "AC_VO"].index(a.name))
    name = {0: "Information", 1: "Parameter", 2: "TSPEC"}.get(subtype, str(subtype))
    return WmmIE(name, version, bit(qos, 7), qos & 0x0F, acs)


@dataclass(frozen=True, slots=True)
class CiscoApNameIE(IEBody):
    ap_name: str
    client_count: int | None


@element(133, "Cisco CCX1 CKIP (AP Name)")
def parse_cisco_133(data: bytes) -> CiscoApNameIE:
    r = Reader(data)
    r.take(10)
    name = safe_text(r.take(16).rstrip(b"\x00"))
    clients = r.u8() if r.has(1) else None
    return CiscoApNameIE(name, clients)


@dataclass(frozen=True, slots=True)
class CiscoVendorIE(IEBody):
    subtype: int
    description: str
    ccx_version: int | None = None
    ap_name: str | None = None


CISCO_TYPES = {0x01: "Aironet extensions", 0x03: "CCX version", 0x0B: "DTPC (Dynamic Transmit Power)",
               0x0C: "Unknown/Client MFP", 0x14: "CCX Radio Management", 0x2C: "AP name / IP"}


@vendor("00:40:96", None, "Cisco Aironet/CCX")
def parse_cisco_vendor(data: bytes) -> CiscoVendorIE:
    r = Reader(data)
    sub = r.u8()
    ver = None
    name = None
    if sub == 0x03 and r.has(1):
        ver = r.u8()
    elif sub == 0x2C and r.remaining() > 0:
        name = safe_text(r.rest().rstrip(b"\x00")) or None
    return CiscoVendorIE(sub, CISCO_TYPES.get(sub, f"Cisco type 0x{sub:02x}"), ver, name)


@dataclass(frozen=True, slots=True)
class ArubaIE(IEBody):
    subtype: int
    ap_name: str | None


@vendor("00:0B:86", None, "Aruba (HPE)")
def parse_aruba(data: bytes) -> ArubaIE:
    r = Reader(data)
    sub = r.u8()
    name = None
    if sub == 0x03 and r.has(2):
        r.u8()
        name = safe_text(r.rest().rstrip(b"\x00")) or None
    return ArubaIE(sub, name)


@dataclass(frozen=True, slots=True)
class MikrotikIE(IEBody):
    radio_name: str | None


@vendor("00:0C:42", None, "MikroTik")
def parse_mikrotik(data: bytes) -> MikrotikIE:
    # MikroTik IE: type 0, then TLV sub-elements; sub-element 1 carries the radio name at offset 10.
    r = Reader(data)
    r.u8()
    r.take(1)
    name = None
    while r.has(2):
        sid, ln = r.u8(), r.u8()
        val = r.take(min(ln, r.remaining()))
        if sid == 1 and len(val) > 10:
            name = safe_text(val[10:].split(b"\x00", 1)[0]) or None
    return MikrotikIE(name)


@dataclass(frozen=True, slots=True)
class GenericVendorIE(IEBody):
    vendor: str
    vendor_type: int | None
    note: str


def _generic(vendor_name: str, notes: dict[int, str]) -> ParserFn:
    def parse(data: bytes) -> GenericVendorIE:
        t = data[0] if data else None
        return GenericVendorIE(vendor_name, t, notes.get(t, "undocumented format") if t is not None else "empty")
    return parse


for _oui, _name, _notes in (
    ("00:15:6D", "Ubiquiti", {1: "AirMAX/UniFi capabilities"}),
    ("00:27:22", "Ubiquiti", {}),
    ("24:A4:3C", "Ubiquiti", {}),
    ("DC:9F:DB", "Ubiquiti", {}),
    ("00:13:92", "Ruckus", {}),
    ("00:25:C4", "Ruckus", {}),
    ("00:18:0A", "Cisco Meraki", {}),
    ("88:15:44", "Cisco Meraki", {}),
    ("00:17:F2", "Apple", {6: "Apple device information", 10: "Apple Wi-Fi capabilities"}),
    ("00:10:18", "Broadcom", {2: "Broadcom capabilities (e.g. turbo QAM)"}),
    ("00:90:4C", "Broadcom (Epigram)", {4: "VHT on 2.4 GHz (TurboQAM)", 0x33: "Pre-standard HT caps",
                                        0x34: "Pre-standard HT info"}),
    ("00:03:7F", "Qualcomm Atheros", {1: "Atheros Advanced Capabilities", 4: "Atheros extended caps"}),
    ("8C:FD:F0", "Qualcomm", {1: "Qualcomm capabilities"}),
    ("00:0C:E7", "MediaTek", {0: "MediaTek capabilities"}),
    ("00:0C:43", "MediaTek (Ralink)", {3: "Ralink capabilities"}),
    ("00:E0:4C", "Realtek", {2: "Realtek capabilities"}),
    ("00:19:77", "Aerohive (Extreme)", {}),
):
    vendor(_oui, None, _name)(_generic(_name, _notes))


@dataclass(frozen=True, slots=True)
class MicrosoftOtherIE(IEBody):
    vendor_type: int
    description: str


MS_TYPES = {0x08: "Microsoft NDIS extension", 0x11: "Network cost (Windows hotspot)", 0x12: "Tethering identifier"}


for _t, _d in MS_TYPES.items():
    def _ms(data: bytes, t: int = _t, d: str = _d) -> MicrosoftOtherIE:
        return MicrosoftOtherIE(t, d)
    vendor("00:50:F2", _t, f"Microsoft: {_d}")(_ms)
