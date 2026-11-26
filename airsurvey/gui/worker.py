"""Background scanning worker (lives in a QThread; the UI thread never blocks on wlanapi)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from PySide6.QtCore import QObject, QTimer, Signal, Slot

from ..analytics import AnalyticsSettings
from ..errors import AirSurveyError
from ..models import InterfaceInfo, ScanResult
from ..storage import SessionStore
from ..survey import Surveyor, SurveySnapshot
from ..wlan import ScanBackend, open_backend


@dataclass(slots=True)
class GuiSnapshot:
    """A snapshot plus copies of mutable history (safe to read on the UI thread)."""

    snap: SurveySnapshot
    history: dict[str, list[tuple[float, int]]] = field(default_factory=dict)
    conn_history: list[tuple[float, int]] = field(default_factory=list)
    session_scans: int = 0


class ScanWorker(QObject):
    """Owns the backend and survey state; driven by queued signals from the UI."""

    snapshot_ready = Signal(object)
    failed = Signal(object)
    interfaces_ready = Signal(list)
    backend_ready = Signal(str, list)
    session_changed = Signal(str)

    def __init__(self, mode: str = "auto") -> None:
        super().__init__()
        self.mode = mode
        self.backend: ScanBackend | None = None
        self.surveyor: Surveyor | None = None
        self.timer: QTimer | None = None
        self.interval_ms = 5000
        self.location: str | None = None
        self.settings = AnalyticsSettings()
        self.store: SessionStore | None = None
        self.session_id: int | None = None
        self.session_scans = 0
        self.conn_history: list[tuple[float, int]] = []
        self._busy = False

    @Slot()
    def initialize(self) -> None:
        """Open the backend (runs in the worker thread)."""
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.scan_now)
        try:
            self.backend, warnings = open_backend(self.mode)
            self.surveyor = Surveyor(self.backend, None, self.settings,
                                     max_age_s=max(60.0, 3 * self.interval_ms / 1000))
            self.backend_ready.emit(self.backend.name, warnings)
            self.interfaces_ready.emit(self.backend.interfaces())
        except AirSurveyError as exc:
            self.failed.emit(exc)
        except Exception as exc:  # noqa: BLE001 - surface any startup failure in the UI
            self.failed.emit(AirSurveyError(f"Failed to initialise scanner: {exc}"))

    @Slot(float)
    def start(self, interval_s: float) -> None:
        self.interval_ms = int(interval_s * 1000)
        if self.surveyor is not None:
            self.surveyor.state.max_age = timedelta(seconds=max(60.0, 3 * interval_s))
        if self.timer is not None:
            self.timer.start(self.interval_ms)
        self.scan_now()

    @Slot()
    def stop(self) -> None:
        if self.timer is not None:
            self.timer.stop()

    @Slot(object)
    def set_interface(self, iface: InterfaceInfo | None) -> None:
        if self.surveyor is not None:
            self.surveyor.interface = iface
            self.surveyor.state.records.clear()

    @Slot(object)
    def set_settings(self, settings: AnalyticsSettings) -> None:
        self.settings = settings
        if self.surveyor is not None:
            self.surveyor.state.settings = settings

    @Slot(str)
    def set_location(self, tag: str) -> None:
        self.location = tag.strip() or None

    @Slot(str, str)
    def open_session(self, path: str, name: str) -> None:
        self.close_session()
        try:
            self.store = SessionStore(Path(path))
            adapter = self.surveyor.interface.description if self.surveyor and self.surveyor.interface else None
            self.session_id = self.store.start_session(name, adapter, self.backend.name if self.backend else None)
            self.session_scans = 0
            self.session_changed.emit(f"Logging to {path} (session {self.session_id})")
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(AirSurveyError(f"Could not open session database: {exc}"))

    @Slot()
    def close_session(self) -> None:
        if self.store is not None and self.session_id is not None:
            self.store.end_session(self.session_id)
            self.store.close()
            self.session_changed.emit("")
        self.store = None
        self.session_id = None

    def _log(self, result: ScanResult) -> None:
        if self.store is not None and self.session_id is not None:
            self.store.log_scan(self.session_id, result, self.location)
            self.session_scans += 1

    @Slot()
    def scan_now(self) -> None:
        if self.surveyor is None or self._busy:
            return
        self._busy = True
        try:
            snap = self.surveyor.scan_once(timeout=min(8.0, max(3.0, self.interval_ms / 1000)), on_result=self._log)
            if snap.connection is not None and snap.connection.rssi is not None:
                self.conn_history.append((snap.timestamp.timestamp(), snap.connection.rssi))
                self.conn_history = self.conn_history[-3600:]
            hist = {r.bssid: list(r.stats.history) for r in snap.records}
            self.snapshot_ready.emit(GuiSnapshot(snap, hist, list(self.conn_history), self.session_scans))
        except AirSurveyError as exc:
            self.failed.emit(exc)
        except Exception as exc:  # noqa: BLE001 - keep the worker alive
            self.failed.emit(AirSurveyError(f"Scan failed: {exc}"))
        finally:
            self._busy = False

    @Slot()
    def shutdown(self) -> None:
        self.stop()
        self.close_session()
        if self.backend is not None:
            self.backend.close()
            self.backend = None
