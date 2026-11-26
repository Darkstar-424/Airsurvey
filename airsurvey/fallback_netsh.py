"""Fallback backend that parses ``netsh wlan`` output (reduced detail).

Used when the ctypes path is unavailable. netsh labels are localized by the
Windows display language; these parsers understand the English output.
"""

from __future__ import annotations

import re
import subprocess
import sys
from datetime import UTC, datetime

from .errors import AccessDeniedError, NoAdapterError, NotWindowsError
from .models import AvailableNetwork, ConnectionInfo, InterfaceInfo, RawBss, ScanResult

UNAVAILABLE_FIELDS = [
    "Information Elements (raw IE hex and every IE-derived field)",
    "Exact RSSI (estimated from signal %)",
    "Beacon interval and capability bits",
    "TSF-based AP uptime",
    "Channel width / center segments (assumed 20 MHz)",
    "HT/VHT/HE/EHT capability detail and max PHY rate",
    "WPS, PMF, AKM and cipher suite detail",
    "802.11k/r/v, Hotspot 2.0, country, power, WMM and vendor IEs",
]
CREATE_NO_WINDOW = 0x08000000
_LINE = re.compile(r"^(?P<indent>\s*)(?P<key>[^:]+?)\s*:\s?(?P<value>.*)$")
_MAC = re.compile(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}")


def run_command(args: list[str], timeout: float = 15.0) -> str:
    """Run a console command and return its decoded stdout (Windows OEM code page)."""
    if sys.platform != "win32":
        raise NotWindowsError()
    proc = subprocess.run(args, capture_output=True, timeout=timeout, check=False,
                          creationflags=CREATE_NO_WINDOW)
    for enc in ("utf-8", "oem", "mbcs"):
        try:
            return proc.stdout.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return proc.stdout.decode("latin-1")


def quality_to_dbm(pct: int) -> int:
    """Windows' documented linear mapping: 0% = -100 dBm, 100% = -50 dBm."""
    return round(max(0, min(100, pct)) / 2 - 100)


def parse_networks(text: str) -> list[RawBss]:
    """Parse ``netsh wlan show networks mode=bssid``."""
    out: list[RawBss] = []
    ssid = ""
    net: dict[str, str] = {}
    cur: RawBss | None = None
    for line in text.splitlines():
        m = _LINE.match(line)
        if not m:
            continue
        key = m["key"].strip().lower()
        value = m["value"].strip()
        if re.fullmatch(r"ssid \d+", key):
            ssid, net, cur = value, {}, None
            continue
        if re.fullmatch(r"bssid \d+", key) and _MAC.search(value):
            mac_found = _MAC.search(value)
            assert mac_found is not None
            cur = RawBss(bssid=mac_found.group(0).lower().replace("-", ":"), ssid_bytes=ssid.encode("utf-8"),
                         rssi=-100, link_quality=0, center_freq_khz=None, ies=None,
                         hints={k: v for k, v in net.items()})
            out.append(cur)
            continue
        if cur is None:
            if key in ("authentication", "encryption", "network type"):
                net[{"authentication": "auth", "encryption": "cipher", "network type": "type"}[key]] = value
            continue
        if key == "signal":
            pct = int(re.sub(r"\D", "", value) or 0)
            cur.link_quality = pct
            cur.rssi = quality_to_dbm(pct)
        elif key == "radio type":
            cur.hints["radio"] = value
        elif key == "band":
            cur.hints["band"] = value
        elif key == "channel":
            cur.hints["channel"] = value.split()[0] if value else ""
        elif key.startswith("connected stations"):
            cur.hints["stations"] = value
        elif key.startswith("channel utilization"):
            cur.hints["utilization"] = value
        elif key.startswith("basic rates"):
            cur.hints["rates_basic"] = value
        elif key.startswith("other rates"):
            cur.hints["rates_other"] = value
    return out


def parse_kv_sections(text: str, header_key: str) -> list[dict[str, str]]:
    """Split netsh ``key : value`` output into sections starting at ``header_key``."""
    sections: list[dict[str, str]] = []
    cur: dict[str, str] | None = None
    last_key = ""
    for line in text.splitlines():
        m = _LINE.match(line)
        if m:
            key = m["key"].strip().lower()
            if key == header_key:
                cur = {}
                sections.append(cur)
            if cur is not None:
                cur[key] = m["value"].strip()
                last_key = key
        elif cur is not None and line.strip() and last_key:
            cur[last_key] = (cur[last_key] + " | " + line.strip()).strip(" |")
    return sections


def parse_interfaces(text: str) -> list[dict[str, str]]:
    """Parse ``netsh wlan show interfaces`` into one dict per interface."""
    return parse_kv_sections(text, "name")


def _rate(v: str | None) -> float | None:
    try:
        return float(v) if v else None
    except ValueError:
        return None


def connection_from_section(sec: dict[str, str], iface: InterfaceInfo) -> ConnectionInfo:
    """Build a :class:`ConnectionInfo` from one ``show interfaces`` section."""
    sig = sec.get("signal", "")
    pct = int(re.sub(r"\D", "", sig)) if re.search(r"\d", sig) else None
    ch = sec.get("channel", "")
    rssi = sec.get("rssi")
    return ConnectionInfo(
        interface=iface, state=sec.get("state", "unknown"), ssid=sec.get("ssid"),
        bssid=(sec.get("ap bssid") or sec.get("bssid") or "").lower() or None, profile=sec.get("profile"),
        channel=int(ch) if ch.isdigit() else None,
        rssi=int(rssi) if rssi and rssi.lstrip("-").isdigit() else (quality_to_dbm(pct) if pct is not None else None),
        signal_quality=pct, rx_rate_mbps=_rate(sec.get("receive rate (mbps)")),
        tx_rate_mbps=_rate(sec.get("transmit rate (mbps)")), phy=sec.get("radio type"),
        auth=sec.get("authentication"), cipher=sec.get("cipher"),
    )


class NetshBackend:
    """Reduced-detail backend built on ``netsh wlan``."""

    name = "netsh"

    def __init__(self) -> None:
        if sys.platform != "win32":
            raise NotWindowsError()
        self._sections: list[dict[str, str]] = []
        self.unavailable_fields: list[str] = list(UNAVAILABLE_FIELDS)

    def interfaces(self) -> list[InterfaceInfo]:
        self._sections = parse_interfaces(run_command(["netsh", "wlan", "show", "interfaces"]))
        return [InterfaceInfo(guid=sec.get("guid", sec.get("name", "")), description=sec.get("description", ""),
                              state=sec.get("state", "unknown"),
                              supported_phys=[sec["radio type"]] if sec.get("radio type") else [])
                for sec in self._sections]

    def scan(self, interface: InterfaceInfo | None = None, timeout: float = 6.0) -> ScanResult:
        ifaces = self.interfaces()
        if not ifaces:
            raise NoAdapterError("netsh reports no wireless interfaces.")
        iface = interface or ifaces[0]
        args = ["netsh", "wlan", "show", "networks", "mode=bssid"]
        names = [sec.get("name", "") for sec in self._sections if sec.get("description") == iface.description]
        if names and names[0]:
            args.append(f"interface={names[0]}")
        text = run_command(args)
        low = text.lower()
        if "location" in low and ("permission" in low or "denied" in low):
            raise AccessDeniedError("netsh reported that location permission is required.")
        bss = parse_networks(text)
        nets = [AvailableNetwork(ssid=b.ssid_bytes.decode("utf-8", "replace"), profile_name="", bss_count=1,
                                 connectable=True, signal_quality=b.link_quality,
                                 security_enabled=b.hints.get("auth", "").lower() != "open",
                                 auth=b.hints.get("auth", ""), cipher=b.hints.get("cipher", ""),
                                 connected=False, has_profile=False) for b in bss]
        warnings = ["Fallback mode (netsh): reduced detail. netsh cannot trigger a scan; results come from "
                    "Windows' background scans."]
        return ScanResult(datetime.now(UTC), iface, bss, nets, "netsh", warnings, list(UNAVAILABLE_FIELDS))

    def connection(self, interface: InterfaceInfo | None = None) -> ConnectionInfo | None:
        from .netinfo import driver_info, ip_info_for

        ifaces = self.interfaces()
        if not ifaces:
            return None
        iface = interface or ifaces[0]
        for sec in self._sections:
            if sec.get("description") == iface.description or len(self._sections) == 1:
                info = connection_from_section(sec, iface)
                info.ip = ip_info_for(iface.description)
                info.driver = driver_info(iface.description)
                return info
        return None

    def close(self) -> None:
        return None
