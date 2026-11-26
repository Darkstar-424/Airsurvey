"""Information Element registry and top-level parser.

Parsers register themselves with a decorator keyed by element ID, extension ID
(element 255) or vendor OUI + type (element 221). Each parser receives the body
bytes *after* the dispatch key and returns an :class:`IEBody` dataclass.
"""

from __future__ import annotations

import struct
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import TypeVar

from .util import IEError, oui_str


@dataclass(frozen=True, slots=True)
class IEBody:
    """Base class for decoded element bodies."""


ParserFn = Callable[[bytes], IEBody]
P = TypeVar("P", bound=ParserFn)
T = TypeVar("T", bound=IEBody)


@dataclass(frozen=True, slots=True)
class IESpec:
    """A registered element parser."""

    name: str
    parser: ParserFn


_ELEMENTS: dict[int, IESpec] = {}
_EXTENSIONS: dict[int, IESpec] = {}
_VENDORS: dict[tuple[str, int | None], IESpec] = {}

#: Element names for IDs we recognise but do not decode in depth.
ELEMENT_NAMES: dict[int, str] = {
    0: "SSID", 1: "Supported Rates", 3: "DS Parameter Set", 5: "TIM", 6: "IBSS Parameter Set",
    7: "Country", 11: "BSS Load", 32: "Power Constraint", 33: "Power Capability",
    35: "TPC Report", 37: "Channel Switch Announcement", 40: "Quiet", 42: "ERP",
    45: "HT Capabilities", 46: "QoS Capability", 48: "RSN", 50: "Extended Supported Rates",
    51: "AP Channel Report", 54: "Mobility Domain", 55: "Fast BSS Transition", 59: "Supported Operating Classes",
    60: "Extended Channel Switch Announcement", 61: "HT Operation", 62: "Secondary Channel Offset",
    66: "Measurement Pilot Transmission", 70: "RM Enabled Capabilities", 71: "Multiple BSSID",
    72: "20/40 BSS Coexistence", 74: "Overlapping BSS Scan Parameters", 76: "Management MIC",
    84: "SSID List", 107: "Interworking", 108: "Advertisement Protocol", 111: "Roaming Consortium",
    113: "Mesh Configuration", 114: "Mesh ID", 127: "Extended Capabilities", 133: "Cisco CCX1 CKIP / AP Name",
    150: "Cisco Unknown 150", 191: "VHT Capabilities", 192: "VHT Operation",
    195: "VHT Transmit Power Envelope", 199: "Operating Mode Notification", 201: "Reduced Neighbor Report",
    221: "Vendor Specific", 244: "RSN Extension", 255: "Element Extension",
}
EXTENSION_NAMES: dict[int, str] = {
    35: "HE Capabilities", 36: "HE Operation", 37: "UORA Parameter Set", 38: "MU EDCA Parameter Set",
    39: "Spatial Reuse Parameter Set", 41: "NDP Feedback Report", 42: "BSS Color Change Announcement",
    55: "Multiple BSSID Configuration", 59: "HE 6 GHz Band Capabilities", 106: "EHT Operation",
    107: "Multi-Link", 108: "EHT Capabilities", 110: "TID-To-Link Mapping",
}

#: Vendor OUIs commonly seen in vendor-specific IEs (identification even without OUI DB).
KNOWN_VENDOR_OUIS: dict[str, str] = {
    "00:50:F2": "Microsoft", "50:6F:9A": "Wi-Fi Alliance", "00:0F:AC": "IEEE 802.11",
    "00:40:96": "Cisco", "00:00:0C": "Cisco", "00:18:0A": "Cisco Meraki", "88:15:44": "Cisco Meraki",
    "00:0B:86": "Aruba (HPE)", "00:1A:1E": "Aruba (HPE)",
    "00:15:6D": "Ubiquiti", "00:27:22": "Ubiquiti", "24:A4:3C": "Ubiquiti", "DC:9F:DB": "Ubiquiti",
    "00:13:92": "Ruckus", "00:25:C4": "Ruckus",
    "00:17:F2": "Apple", "00:03:93": "Apple",
    "00:10:18": "Broadcom", "00:90:4C": "Broadcom (Epigram)",
    "00:03:7F": "Qualcomm Atheros", "8C:FD:F0": "Qualcomm",
    "00:0C:E7": "MediaTek", "00:0C:43": "MediaTek (Ralink)",
    "00:E0:4C": "Realtek", "00:0C:42": "MikroTik", "00:19:77": "Aerohive (Extreme)",
    "00:26:86": "Quantenna", "00:A0:F8": "Zebra/Symbol",
}


def element(eid: int, name: str | None = None) -> Callable[[P], P]:
    """Register a parser for element ``eid``."""
    def deco(fn: P) -> P:
        _ELEMENTS[eid] = IESpec(name or ELEMENT_NAMES.get(eid, f"Element {eid}"), fn)
        return fn
    return deco


def extension(ext_id: int, name: str | None = None) -> Callable[[P], P]:
    """Register a parser for extension element ``ext_id`` (element 255)."""
    def deco(fn: P) -> P:
        _EXTENSIONS[ext_id] = IESpec(name or EXTENSION_NAMES.get(ext_id, f"Extension {ext_id}"), fn)
        return fn
    return deco


def vendor(oui: str, vtype: int | None, name: str) -> Callable[[P], P]:
    """Register a parser for vendor element ``oui`` / ``vtype``.

    With ``vtype=None`` the parser handles every type for that OUI and receives
    the body after the OUI (type byte included); otherwise after the type byte.
    """
    def deco(fn: P) -> P:
        _VENDORS[(oui.upper(), vtype)] = IESpec(name, fn)
        return fn
    return deco


@dataclass(slots=True)
class InformationElement:
    """One element as found in a beacon/probe response."""

    offset: int
    eid: int
    length: int
    name: str
    data: bytes
    ext_id: int | None = None
    oui: str | None = None
    vendor_type: int | None = None
    vendor_name: str | None = None
    body: IEBody | None = None
    error: str | None = None

    @property
    def label(self) -> str:
        """Short ID label, e.g. ``"48"``, ``"255/35"`` or ``"221 00:50:F2/4"``."""
        if self.ext_id is not None:
            return f"{self.eid}/{self.ext_id}"
        if self.oui is not None:
            t = "" if self.vendor_type is None else f"/{self.vendor_type}"
            return f"{self.eid} {self.oui}{t}"
        return str(self.eid)

    @property
    def raw(self) -> bytes:
        """The complete element including ID and length bytes."""
        return bytes((self.eid, self.length)) + self.data


def _run(spec: IESpec, payload: bytes) -> tuple[IEBody | None, str | None]:
    try:
        return spec.parser(payload), None
    except (IEError, IndexError, struct.error, ValueError) as exc:
        return None, f"{type(exc).__name__}: {exc}"


def parse_ies(blob: bytes) -> list[InformationElement]:
    """Parse a raw IE blob into a list of elements (never raises)."""
    out: list[InformationElement] = []
    pos = 0
    n = len(blob)
    while pos + 2 <= n:
        eid, length = blob[pos], blob[pos + 1]
        data = blob[pos + 2:pos + 2 + length]
        ie = InformationElement(pos, eid, length, ELEMENT_NAMES.get(eid, f"Element {eid}"), data)
        if len(data) < length:
            ie.error = f"truncated element: declared {length}, have {len(data)}"
            out.append(ie)
            break
        if eid == 255 and data:
            ie.ext_id = data[0]
            ext_spec = _EXTENSIONS.get(data[0])
            ie.name = EXTENSION_NAMES.get(data[0], f"Extension {data[0]}")
            if ext_spec is not None:
                ie.name = ext_spec.name
                ie.body, ie.error = _run(ext_spec, data[1:])
        elif eid == 221 and len(data) >= 3:
            oui = oui_str(data[:3])
            ie.oui = oui
            ie.vendor_type = data[3] if len(data) >= 4 else None
            ie.vendor_name = KNOWN_VENDOR_OUIS.get(oui)
            spec = _VENDORS.get((oui, ie.vendor_type))
            if spec is not None:
                ie.name = spec.name
                ie.body, ie.error = _run(spec, data[4:])
            elif (spec := _VENDORS.get((oui, None))) is not None:
                ie.name = spec.name
                ie.body, ie.error = _run(spec, data[3:])
            else:
                ie.name = f"Vendor Specific ({ie.vendor_name or oui})"
        else:
            spec = _ELEMENTS.get(eid)
            if spec is not None:
                ie.name = spec.name
                ie.body, ie.error = _run(spec, data)
        out.append(ie)
        pos += 2 + length
    if 0 < n - pos < 2:
        out.append(InformationElement(pos, blob[pos], 0, "Trailing byte", b"", error="trailing garbage"))
    return out


class IESet:
    """Typed lookup over parsed elements."""

    def __init__(self, elements: Iterable[InformationElement]) -> None:
        self.elements = list(elements)

    def first(self, cls: type[T]) -> T | None:
        """First decoded body of type ``cls``."""
        for ie in self.elements:
            if isinstance(ie.body, cls):
                return ie.body
        return None

    def all(self, cls: type[T]) -> list[T]:
        """All decoded bodies of type ``cls``."""
        return [ie.body for ie in self.elements if isinstance(ie.body, cls)]

    def has_eid(self, eid: int, ext_id: int | None = None) -> bool:
        """True if an element with this ID (and extension ID) is present."""
        return any(ie.eid == eid and (ext_id is None or ie.ext_id == ext_id) for ie in self.elements)

    def vendor_ouis(self) -> list[str]:
        """Distinct OUIs of vendor-specific elements, in order."""
        seen: list[str] = []
        for ie in self.elements:
            if ie.oui and ie.oui not in seen:
                seen.append(ie.oui)
        return seen
