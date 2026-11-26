"""Column definitions shared by the GUI table, CLI tables and CSV export."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .models import BssRecord


@dataclass(frozen=True, slots=True)
class Column:
    key: str
    title: str
    getter: Callable[[BssRecord], Any]
    default: bool = True
    numeric: bool = False
    width: int = 90


def _yn(v: bool | None) -> str:
    return "" if v is None else ("yes" if v else "no")


def _uptime(s: float | None) -> str:
    if s is None:
        return ""
    d, rem = divmod(int(s), 86400)
    h, rem = divmod(rem, 3600)
    return f"{d}d {h:02d}h {rem // 60:02d}m"


def _ts(dt: datetime) -> str:
    return dt.astimezone().strftime("%H:%M:%S")


def _wps(r: BssRecord) -> str:
    w = r.security.wps
    if w is None:
        return ""
    state = "locked" if w.ap_setup_locked else (w.state or "on")
    return f"{state} v{w.version}" if w.version else state


COLUMNS: list[Column] = [
    Column("ssid", "SSID", lambda r: r.ssid_display, width=170),
    Column("bssid", "BSSID", lambda r: r.bssid, width=130),
    Column("vendor", "Vendor", lambda r: r.vendor or ("(randomized)" if r.locally_administered else ""), width=150),
    Column("rssi", "RSSI", lambda r: r.rssi, numeric=True, default=False, width=60),
    Column("signal", "Signal", lambda r: r.rssi, numeric=True, width=80),
    Column("quality", "Quality %", lambda r: r.link_quality, numeric=True, width=70),
    Column("channel", "Ch", lambda r: r.channel.primary, numeric=True, width=45),
    Column("band", "Band", lambda r: str(r.band), width=65),
    Column("width", "Width", lambda r: r.channel.width_label, width=75),
    Column("freq", "Freq MHz", lambda r: r.channel.freq_mhz, numeric=True, default=False, width=70),
    Column("center", "Center ch", lambda r: r.channel.center_channel, numeric=True, default=False),
    Column("generation", "Gen", lambda r: r.phy.generation, width=70),
    Column("standards", "802.11", lambda r: "/".join(r.phy.standards), default=False),
    Column("security", "Security", lambda r: r.security.mode, width=140),
    Column("grade", "Grade", lambda r: r.security.grade, default=False, width=50),
    Column("pmf", "PMF", lambda r: r.security.pmf, default=False, width=70),
    Column("akm", "AKM", lambda r: ", ".join(r.security.akms), default=False, width=150),
    Column("pairwise", "Pairwise", lambda r: ", ".join(r.security.pairwise_ciphers), default=False),
    Column("group_cipher", "Group cipher", lambda r: r.security.group_cipher or "", default=False),
    Column("wps", "WPS", _wps, width=90),
    Column("max_rate", "Max rate", lambda r: r.rates.max_phy_rate_mbps, numeric=True, width=75),
    Column("streams", "SS", lambda r: r.rates.streams, numeric=True, width=40),
    Column("stations", "Clients", lambda r: r.bss_load.station_count if r.bss_load else None, numeric=True,
           width=60),
    Column("utilization", "Util %", lambda r: r.bss_load.channel_utilization_pct if r.bss_load else None,
           numeric=True, width=55),
    Column("roaming", "k/r/v", lambda r: "".join(c if f else "-" for c, f in (
        ("k", r.roaming.k_802_11k), ("r", r.roaming.r_802_11r), ("v", r.roaming.v_802_11v))), width=50),
    Column("hs20", "Passpoint", lambda r: _yn(r.interworking.hotspot20) if r.interworking.hotspot20 else "",
           default=False),
    Column("bss_color", "BSS color", lambda r: r.he.bss_color if r.he else None, numeric=True, default=False),
    Column("mlo", "MLO", lambda r: "yes" if r.eht and r.eht.mlo else "", default=False, width=45),
    Column("country", "Country", lambda r: r.country.code if r.country else "", default=False, width=60),
    Column("ap_name", "AP name", lambda r: r.ap_name or "", default=False, width=120),
    Column("ap_group", "AP#", lambda r: r.ap_group, numeric=True, default=False, width=45),
    Column("system", "System#", lambda r: r.system_group, numeric=True, default=False, width=60),
    Column("beacon", "Beacon TU", lambda r: r.beacon_interval_tu, numeric=True, default=False),
    Column("uptime", "Uptime", lambda r: _uptime(r.uptime_s), default=False, width=95),
    Column("distance", "Dist ~m", lambda r: r.distance_m, numeric=True, width=60),
    Column("rssi_min", "Min", lambda r: r.stats.rssi_min, numeric=True, default=False, width=45),
    Column("rssi_max", "Max", lambda r: r.stats.rssi_max, numeric=True, default=False, width=45),
    Column("rssi_avg", "Avg", lambda r: r.stats.rssi_avg, numeric=True, default=False, width=50),
    Column("first_seen", "First seen", lambda r: _ts(r.stats.first_seen), default=False),
    Column("last_seen", "Last seen", lambda r: _ts(r.stats.last_seen), width=75),
    Column("times_seen", "Seen", lambda r: r.stats.times_seen, numeric=True, width=50),
    Column("randomized", "LA MAC", lambda r: "yes" if r.locally_administered else "", default=False, width=55),
    Column("source", "Source", lambda r: r.source, default=False, width=60),
]
BY_KEY = {c.key: c for c in COLUMNS}
CSV_KEYS = [c.key for c in COLUMNS if c.key != "signal"]
CLI_KEYS = ["ssid", "bssid", "vendor", "rssi", "channel", "band", "width", "generation", "security", "grade",
            "wps", "max_rate", "stations", "utilization", "roaming"]


def row(rec: BssRecord, keys: list[str]) -> dict[str, Any]:
    """Values for ``keys`` from ``rec``."""
    return {k: BY_KEY[k].getter(rec) for k in keys}
