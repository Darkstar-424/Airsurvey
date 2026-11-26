"""Session state: accumulate scans into BSS records with history, run analytics."""

from __future__ import annotations

import dataclasses
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from .analytics import AnalyticsReport, AnalyticsSettings, analyze
from .builder import MAX_SANE_TSF_US, build_record
from .models import AvailableNetwork, BssRecord, ConnectionInfo, InterfaceInfo, RawBss, RoamEvent, ScanResult
from .oui import OuiDatabase, default_database
from .wlan import ScanBackend


@dataclass(slots=True)
class SurveySnapshot:
    """Everything a UI needs after one scan."""

    timestamp: datetime
    scan_no: int
    records: list[BssRecord]
    analytics: AnalyticsReport
    connection: ConnectionInfo | None
    interface: InterfaceInfo | None
    source: str
    warnings: list[str] = field(default_factory=list)
    unavailable_fields: list[str] = field(default_factory=list)
    networks: list[AvailableNetwork] = field(default_factory=list)


def _same_beacon(old: BssRecord, raw: RawBss) -> bool:
    return (old.raw_ies == (raw.ies or b"") and old.ssid.encode("utf-8", "replace") == raw.ssid_bytes
            and old.channel.freq_mhz == (raw.center_freq_khz // 1000 if raw.center_freq_khz else old.channel.freq_mhz)
            and (old.capability.raw if old.capability else None) == raw.capability)


class SurveyState:
    """Accumulates scan results; keeps per-BSSID statistics and RSSI history."""

    def __init__(self, oui: OuiDatabase | None = None, settings: AnalyticsSettings | None = None,
                 max_age_s: float = 60.0) -> None:
        self.oui = oui or default_database()
        self.settings = settings or AnalyticsSettings()
        self.max_age = timedelta(seconds=max_age_s)
        self.records: dict[str, BssRecord] = {}
        self.scan_no = 0

    def ingest(self, result: ScanResult) -> list[BssRecord]:
        """Merge one scan; returns records seen within ``max_age``."""
        ts = result.timestamp
        self.scan_no += 1
        for raw in result.bss:
            old = self.records.get(raw.bssid)
            if old is not None and _same_beacon(old, raw):
                tsf = raw.timestamp
                rec = dataclasses.replace(
                    old, rssi=raw.rssi, link_quality=raw.link_quality, tsf_us=tsf,
                    uptime_s=tsf / 1e6 if tsf and 0 < tsf < MAX_SANE_TSF_US else None)
            else:
                rec = build_record(raw, self.oui, source=result.source, now=ts)
                if old is not None:
                    rec.stats = old.stats
            rec.stats.add(ts, raw.rssi)
            self.records[raw.bssid] = rec
        return self.active(ts)

    def active(self, now: datetime | None = None) -> list[BssRecord]:
        now = now or datetime.now(UTC)
        return sorted((r for r in self.records.values() if now - r.stats.last_seen <= self.max_age),
                      key=lambda r: -r.rssi)

    def analyze(self, records: list[BssRecord]) -> AnalyticsReport:
        return analyze(records, self.settings)


class ConnectionTracker:
    """Detects roaming (BSSID changes) of the current connection."""

    def __init__(self) -> None:
        self.events: list[RoamEvent] = []
        self.last_bssid: str | None = None
        self.last_ssid: str | None = None

    def update(self, conn: ConnectionInfo | None, ts: datetime) -> None:
        bssid = conn.bssid if conn and conn.state == "connected" else None
        if bssid != self.last_bssid and (bssid or self.last_bssid):
            if self.last_bssid is not None or self.events:
                self.events.append(RoamEvent(ts, self.last_bssid, bssid, conn.ssid if conn else self.last_ssid,
                                             conn.rssi if conn else None))
            self.last_bssid = bssid
            self.last_ssid = conn.ssid if conn else None
        if conn is not None:
            conn.roam_events = list(self.events[-200:])


class Surveyor:
    """Backend + state: one call per scan cycle."""

    def __init__(self, backend: ScanBackend, interface: InterfaceInfo | None = None,
                 settings: AnalyticsSettings | None = None, oui: OuiDatabase | None = None,
                 max_age_s: float = 60.0) -> None:
        self.backend = backend
        self.interface = interface
        self.state = SurveyState(oui, settings, max_age_s)
        self.tracker = ConnectionTracker()

    def scan_once(self, timeout: float = 6.0, with_connection: bool = True,
                  on_result: Callable[[ScanResult], None] | None = None) -> SurveySnapshot:
        """Scan, decode, analyze. ``on_result`` receives the raw result first (e.g. for session logging)."""
        result = self.backend.scan(self.interface, timeout)
        if on_result is not None:
            on_result(result)
        if self.interface is None:
            self.interface = result.interface
        records = self.state.ingest(result)
        report = self.state.analyze(records)
        conn = None
        warnings = list(result.warnings)
        if with_connection:
            try:
                conn = self.backend.connection(self.interface)
            except Exception as exc:  # noqa: BLE001 - connection info is best effort
                warnings.append(f"Connection info unavailable: {exc}")
            self.tracker.update(conn, result.timestamp)
        return SurveySnapshot(result.timestamp, self.state.scan_no, records, report, conn, result.interface,
                              result.source, warnings, list(result.unavailable_fields), list(result.networks))
