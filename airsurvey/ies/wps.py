"""Wi-Fi Protected Setup IE (Microsoft OUI type 4), big-endian TLV attributes."""

from __future__ import annotations

from dataclasses import dataclass, field

from .registry import IEBody, vendor
from .util import Reader, safe_text, set_bits

ATTR_NAMES: dict[int, str] = {
    0x1008: "Config Methods", 0x1011: "Device Name", 0x1012: "Device Password ID",
    0x1021: "Manufacturer", 0x1023: "Model Name", 0x1024: "Model Number", 0x103B: "Response Type",
    0x103C: "RF Bands", 0x1041: "Selected Registrar", 0x1042: "Serial Number", 0x1044: "WPS State",
    0x1047: "UUID-E", 0x1049: "Vendor Extension", 0x104A: "Version", 0x1053: "Selected Registrar Config Methods",
    0x1054: "Primary Device Type", 0x1057: "AP Setup Locked",
}
CONFIG_METHODS: dict[int, str] = {
    0: "USBA", 1: "Ethernet", 2: "Label", 3: "Display", 4: "External NFC Token", 5: "Integrated NFC Token",
    6: "NFC Interface", 7: "Push Button", 8: "Keypad", 9: "Virtual Push Button", 10: "Physical Push Button",
    13: "Virtual Display PIN", 14: "Physical Display PIN",
}
DEVICE_CATEGORIES: dict[int, str] = {
    1: "Computer", 2: "Input Device", 3: "Printer/Scanner/Fax", 4: "Camera", 5: "Storage",
    6: "Network Infrastructure", 7: "Display", 8: "Multimedia", 9: "Gaming", 10: "Telephone",
    11: "Audio", 12: "Docking Device", 255: "Others",
}
NETINFRA_SUB: dict[int, str] = {1: "AP", 2: "Router", 3: "Switch", 4: "Gateway", 5: "Bridge"}
PASSWORD_IDS: dict[int, str] = {0: "Default (PIN)", 1: "User-specified", 2: "Machine-specified",
                                3: "Rekey", 4: "PushButton", 5: "Registrar-specified"}
RESPONSE_TYPES: dict[int, str] = {0: "Enrollee (Info only)", 1: "Enrollee", 2: "Registrar", 3: "AP"}
WFA_VENDOR_EXT = bytes.fromhex("00372a")


@dataclass(frozen=True, slots=True)
class WpsIE(IEBody):
    version: str | None = None
    state: str | None = None
    configured: bool | None = None
    ap_setup_locked: bool | None = None
    selected_registrar: bool | None = None
    device_password_id: str | None = None
    response_type: str | None = None
    uuid: str | None = None
    manufacturer: str | None = None
    model_name: str | None = None
    model_number: str | None = None
    serial_number: str | None = None
    device_name: str | None = None
    primary_device_type: str | None = None
    config_methods: list[str] = field(default_factory=list)
    rf_bands: list[str] = field(default_factory=list)
    attributes: list[str] = field(default_factory=list)


def _version(byte: int) -> str:
    return f"{byte >> 4}.{byte & 0x0F}"


@vendor("00:50:F2", 4, "WPS (Wi-Fi Protected Setup)")
def parse_wps(data: bytes) -> WpsIE:
    r = Reader(data)
    vals: dict[str, object] = {}
    attrs: list[str] = []
    while r.has(4):
        t, ln = r.u16be(), r.u16be()
        v = r.take(min(ln, r.remaining()))
        attrs.append(ATTR_NAMES.get(t, f"0x{t:04X}"))
        if t == 0x104A and v:
            vals.setdefault("version", _version(v[0]))
        elif t == 0x1044 and v:
            vals["state"] = {1: "Unconfigured", 2: "Configured"}.get(v[0], f"Unknown ({v[0]})")
            vals["configured"] = v[0] == 2
        elif t == 0x1057 and v:
            vals["ap_setup_locked"] = v[0] == 1
        elif t == 0x1041 and v:
            vals["selected_registrar"] = v[0] == 1
        elif t == 0x1012 and len(v) >= 2:
            pid = int.from_bytes(v[:2], "big")
            vals["device_password_id"] = PASSWORD_IDS.get(pid, f"0x{pid:04X}")
        elif t == 0x103B and v:
            vals["response_type"] = RESPONSE_TYPES.get(v[0], str(v[0]))
        elif t == 0x1047 and len(v) == 16:
            h = v.hex()
            vals["uuid"] = f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"
        elif t == 0x1021:
            vals["manufacturer"] = safe_text(v)
        elif t == 0x1023:
            vals["model_name"] = safe_text(v)
        elif t == 0x1024:
            vals["model_number"] = safe_text(v)
        elif t == 0x1042:
            vals["serial_number"] = safe_text(v)
        elif t == 0x1011:
            vals["device_name"] = safe_text(v)
        elif t == 0x1054 and len(v) == 8:
            cat = int.from_bytes(v[:2], "big")
            sub = int.from_bytes(v[6:8], "big")
            cat_name = DEVICE_CATEGORIES.get(cat, f"Category {cat}")
            sub_name = NETINFRA_SUB.get(sub, f"sub {sub}") if cat == 6 else f"sub {sub}"
            vals["primary_device_type"] = f"{cat_name} / {sub_name}"
        elif t in (0x1008, 0x1053) and len(v) >= 2:
            methods = set_bits(int.from_bytes(v[:2], "big"), CONFIG_METHODS)
            if t == 0x1008 or "config_methods" not in vals:
                vals["config_methods"] = methods
        elif t == 0x103C and v:
            vals["rf_bands"] = set_bits(v[0], {0: "2.4 GHz", 1: "5 GHz", 2: "60 GHz"})
        elif t == 0x1049 and len(v) >= 3 and v[:3] == WFA_VENDOR_EXT:
            subr = Reader(v[3:])
            while subr.has(2):
                sid, sln = subr.u8(), subr.u8()
                sval = subr.take(min(sln, subr.remaining()))
                if sid == 0x00 and sval:
                    vals["version"] = _version(sval[0])
    return WpsIE(
        version=_str(vals.get("version")), state=_str(vals.get("state")),
        configured=_bool(vals.get("configured")), ap_setup_locked=_bool(vals.get("ap_setup_locked")),
        selected_registrar=_bool(vals.get("selected_registrar")),
        device_password_id=_str(vals.get("device_password_id")), response_type=_str(vals.get("response_type")),
        uuid=_str(vals.get("uuid")), manufacturer=_str(vals.get("manufacturer")),
        model_name=_str(vals.get("model_name")), model_number=_str(vals.get("model_number")),
        serial_number=_str(vals.get("serial_number")), device_name=_str(vals.get("device_name")),
        primary_device_type=_str(vals.get("primary_device_type")),
        config_methods=_list(vals.get("config_methods")), rf_bands=_list(vals.get("rf_bands")),
        attributes=attrs,
    )


def _str(v: object) -> str | None:
    return v if isinstance(v, str) else None


def _bool(v: object) -> bool | None:
    return v if isinstance(v, bool) else None


def _list(v: object) -> list[str]:
    return [str(x) for x in v] if isinstance(v, list) else []
