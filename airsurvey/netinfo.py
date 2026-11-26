"""IP configuration (psutil + ``ipconfig /all``) and driver info (``netsh wlan show drivers``)."""

from __future__ import annotations

import re
import sys

from .models import DriverInfo, IpInfo

_KV = re.compile(r"^\s+(?P<key>[^:]+?)[ .]*:\s?(?P<value>.*)$")


def parse_ipconfig(text: str) -> list[dict[str, list[str]]]:
    """Parse ``ipconfig /all`` into adapter sections (values are lists for multi-line keys)."""
    sections: list[dict[str, list[str]]] = []
    cur: dict[str, list[str]] | None = None
    last = ""
    for line in text.splitlines():
        if not line.strip():
            continue
        if not line.startswith(" ") and line.rstrip().endswith(":"):
            header = line.rstrip()[:-1]
            cur = {"__header__": [header]}
            sections.append(cur)
            last = ""
            continue
        if cur is None:
            continue
        m = _KV.match(line)
        if m and not line.startswith(" " * 20):
            last = m["key"].strip(" .").lower()
            cur.setdefault(last, []).append(m["value"].strip())
        elif last:
            cur[last].append(line.strip())
    return sections


def _clean_ip(v: str) -> str:
    return re.sub(r"\((preferred|tentative|deprecated|duplicate)\)", "", v, flags=re.I).strip()


def ip_from_ipconfig(text: str, description: str) -> IpInfo:
    """Extract IP info for the adapter whose Description matches ``description``."""
    for sec in parse_ipconfig(text):
        if sec.get("description", [""])[0].strip().lower() != description.strip().lower():
            continue
        header = sec["__header__"][0]
        name = header.split(" adapter ", 1)[1] if " adapter " in header else header
        gw = [g for g in sec.get("default gateway", []) if g]
        return IpInfo(
            adapter_name=name,
            ipv4=[_clean_ip(v) for v in sec.get("ipv4 address", [])],
            ipv6=[_clean_ip(v) for k in ("ipv6 address", "link-local ipv6 address") for v in sec.get(k, [])],
            gateway=gw, dns=[d for d in sec.get("dns servers", []) if d],
            mac=(sec.get("physical address", [None])[0] or None), dhcp_server=(sec.get("dhcp server", [None])[0]),
        )
    return IpInfo()


def ip_info_for(description: str) -> IpInfo:
    """IP configuration for a Wi-Fi adapter (psutil addresses, ipconfig for gateway/DNS)."""
    info = IpInfo()
    if sys.platform == "win32":
        from .fallback_netsh import run_command

        try:
            info = ip_from_ipconfig(run_command(["ipconfig", "/all"]), description)
        except (OSError, TimeoutError):
            info = IpInfo()
    try:
        import psutil
    except ImportError:
        return info
    if info.adapter_name:
        addrs = psutil.net_if_addrs().get(info.adapter_name, [])
        import socket

        v4 = [a.address for a in addrs if a.family == socket.AF_INET]
        v6 = [a.address for a in addrs if a.family == socket.AF_INET6]
        info.ipv4 = v4 or info.ipv4
        info.ipv6 = v6 or info.ipv6
    return info


def parse_drivers(text: str) -> list[DriverInfo]:
    """Parse ``netsh wlan show drivers``."""
    from .fallback_netsh import parse_kv_sections

    out: list[DriverInfo] = []
    for sec in parse_kv_sections(text, "interface name"):
        radios = sec.get("radio types supported", "").split()
        auth = sec.get("authentication and cipher supported in infrastructure mode", "")
        bands_raw = sec.get("number of supported bands", "")
        bands = re.findall(r"(2\.4|5|6) GHz", bands_raw)
        out.append(DriverInfo(
            name=sec.get("driver"), vendor=sec.get("vendor"), version=sec.get("version"), date=sec.get("date"),
            radio_types=radios, wpa3_supported=("wpa3" in auth.lower()) if auth else None,
            bands=[f"{b} GHz" for b in bands],
        ))
    return out


def driver_info(description: str) -> DriverInfo:
    """Driver details for the adapter named ``description`` (Windows only)."""
    if sys.platform != "win32":
        return DriverInfo()
    from .fallback_netsh import run_command

    try:
        drivers = parse_drivers(run_command(["netsh", "wlan", "show", "drivers"]))
    except (OSError, TimeoutError):
        return DriverInfo()
    for d in drivers:
        if d.name and d.name.strip().lower() == description.strip().lower():
            return d
    return drivers[0] if drivers else DriverInfo()
