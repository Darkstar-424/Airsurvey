"""AirSurvey main window."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QItemSelection, QModelIndex, QPoint, QSettings, Qt, QThread, Signal
from PySide6.QtGui import QAction, QCloseEvent
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDockWidget,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTableView,
    QTabWidget,
    QToolBar,
    QVBoxLayout,
    QWidget,
)

from .. import __version__
from ..analytics import AnalyticsSettings
from ..errors import LOCATION_GUIDANCE, AccessDeniedError, AirSurveyError, NotWindowsError
from ..export import csv_string, snapshot_json, write_html
from ..models import BssRecord, InterfaceInfo
from ..radio import Band
from ..survey import SurveySnapshot
from ..wlan.location import open_location_settings
from .charts import ChannelGraph, SignalHistory
from .detail import DetailPanel
from .dialogs import CompareDialog, ReplayDialog, SettingsDialog, pick_session
from .panels import AnalyticsPanel, ConnectionPanel, Dashboard
from .table import (
    RECORD_ROLE,
    SECURITY_FILTERS,
    BssFilterProxy,
    BssTableModel,
    SecurityBadgeDelegate,
    SignalBarsDelegate,
)
from .theme import apply_theme
from .worker import GuiSnapshot, ScanWorker


class Banner(QFrame):
    """Dismissable message bar (used for location-permission guidance and errors)."""

    def __init__(self) -> None:
        super().__init__()
        self.setStyleSheet("Banner { background: #fff3cd; border: 1px solid #e0c36b; border-radius: 6px; }"
                           "QLabel { color: #5c4500; }")
        lay = QHBoxLayout(self)
        self.text = QLabel()
        self.text.setWordWrap(True)
        self.text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.settings_btn = QPushButton("Open Location settings")
        self.settings_btn.clicked.connect(open_location_settings)
        close = QPushButton("Dismiss")
        close.clicked.connect(self.hide)
        lay.addWidget(self.text, 1)
        lay.addWidget(self.settings_btn)
        lay.addWidget(close)
        self.hide()

    def show_message(self, text: str, location: bool = False) -> None:
        self.text.setText(text)
        self.settings_btn.setVisible(location)
        self.show()


class MainWindow(QMainWindow):
    request_start = Signal(float)
    request_stop = Signal()
    request_scan = Signal()
    request_interface = Signal(object)
    request_settings = Signal(object)
    request_location = Signal(str)
    request_open_session = Signal(str, str)
    request_close_session = Signal()
    request_shutdown = Signal()

    def __init__(self, mode: str = "auto") -> None:
        super().__init__()
        self.setWindowTitle(f"AirSurvey {__version__}")
        self.resize(1500, 900)
        self.qs = QSettings("AirSurvey", "AirSurvey")
        self.dark: bool = bool(self.qs.value("dark", False, type=bool))
        self.settings = AnalyticsSettings(float(str(self.qs.value("tx_power", 20.0))),
                                          float(str(self.qs.value("path_loss", 3.0))))
        self.snapshot: SurveySnapshot | None = None
        self.replaying = False
        self.scanning = False

        self.model = BssTableModel()
        self.proxy = BssFilterProxy()
        self.proxy.setSourceModel(self.model)
        self._build_ui()
        self._build_worker(mode)
        apply_theme(self._app(), self.dark)
        self._apply_plot_theme()

    # ---------------------------------------------------------------- UI
    @staticmethod
    def _app() -> QApplication:
        app = QApplication.instance()
        assert isinstance(app, QApplication)
        return app

    def _build_ui(self) -> None:
        tb = QToolBar("Scan")
        tb.setMovable(False)
        self.addToolBar(tb)
        self.iface_combo = QComboBox()
        self.iface_combo.setMinimumWidth(260)
        self.iface_combo.currentIndexChanged.connect(self._iface_changed)
        tb.addWidget(QLabel(" Adapter: "))
        tb.addWidget(self.iface_combo)
        self.start_act = QAction("▶ Start", self)
        self.start_act.triggered.connect(self.toggle_scan)
        tb.addAction(self.start_act)
        scan_act = QAction("Scan now", self)
        scan_act.triggered.connect(self.request_scan.emit)
        tb.addAction(scan_act)
        tb.addWidget(QLabel("  Interval: "))
        self.interval = QSpinBox()
        self.interval.setRange(1, 60)
        self.interval.setSuffix(" s")
        self.interval.setValue(int(str(self.qs.value("interval", 5))))
        self.interval.valueChanged.connect(self._interval_changed)
        tb.addWidget(self.interval)
        tb.addWidget(QLabel("  Location tag: "))
        self.location = QLineEdit()
        self.location.setPlaceholderText("e.g. Kitchen")
        self.location.setMaximumWidth(150)
        self.location.editingFinished.connect(lambda: self.request_location.emit(self.location.text()))
        tb.addWidget(self.location)
        self.log_act = QAction("● Log session…", self)
        self.log_act.setCheckable(True)
        self.log_act.toggled.connect(self._toggle_logging)
        tb.addAction(self.log_act)

        menu = self.menuBar()
        filem = menu.addMenu("&File")
        for text, fn in (("Export CSV…", self.export_csv), ("Export JSON…", self.export_json),
                         ("Export HTML report…", self.export_html)):
            a = QAction(text, self)
            a.triggered.connect(fn)
            filem.addAction(a)
        filem.addSeparator()
        for text, fn in (("Replay session…", self.replay_session), ("Compare sessions…", self.compare_sessions)):
            a = QAction(text, self)
            a.triggered.connect(fn)
            filem.addAction(a)
        filem.addSeparator()
        a = QAction("Update OUI database from file…", self)
        a.triggered.connect(self.update_oui)
        filem.addAction(a)
        filem.addSeparator()
        a = QAction("Quit", self)
        a.triggered.connect(self.close)
        filem.addAction(a)
        viewm = menu.addMenu("&View")
        self.dark_act = QAction("Dark theme", self)
        self.dark_act.setCheckable(True)
        self.dark_act.setChecked(self.dark)
        self.dark_act.toggled.connect(self.set_dark)
        viewm.addAction(self.dark_act)
        self.columns_menu = viewm.addMenu("Columns")
        a = QAction("Analytics settings…", self)
        a.triggered.connect(self.edit_settings)
        viewm.addAction(a)
        helpm = menu.addMenu("&Help")
        a = QAction("Location permission help", self)
        a.triggered.connect(lambda: QMessageBox.information(self, "Location permission", LOCATION_GUIDANCE))
        helpm.addAction(a)
        a = QAction("About AirSurvey", self)
        a.triggered.connect(lambda: QMessageBox.about(
            self, "AirSurvey", f"AirSurvey {__version__}\nPassive Wi-Fi survey using the Windows Native Wifi API.\n"
                               "Read-only: listens to beacons/probe responses only."))
        helpm.addAction(a)

        central = QWidget()
        lay = QVBoxLayout(central)
        lay.setContentsMargins(6, 6, 6, 6)
        self.banner = Banner()
        lay.addWidget(self.banner)
        lay.addLayout(self._filters())
        self.tabs = QTabWidget()
        self.table = QTableView()
        self.table.setModel(self.proxy)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(self.model.column_index("signal"), Qt.SortOrder.DescendingOrder)
        self.table.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableView.SelectionMode.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(24)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.table.horizontalHeader().setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.horizontalHeader().customContextMenuRequested.connect(self._header_menu)
        self.table.setItemDelegateForColumn(self.model.column_index("signal"), SignalBarsDelegate(self.table))
        self.table.setItemDelegateForColumn(self.model.column_index("security"), SecurityBadgeDelegate(self.table))
        self.table.selectionModel().selectionChanged.connect(self._selection_changed)
        self.table.doubleClicked.connect(self._double_clicked)
        for i, c in enumerate(self.model.columns):
            self.table.setColumnWidth(i, c.width)
        self._restore_columns()
        self.tabs.addTab(self.table, "Networks")
        self.channels = ChannelGraph()
        self.tabs.addTab(self.channels, "Channels")
        self.history = SignalHistory()
        self.tabs.addTab(self.history, "Signal over time")
        self.dashboard = Dashboard()
        self.tabs.addTab(self.dashboard, "Dashboard")
        self.analytics = AnalyticsPanel()
        self.tabs.addTab(self.analytics, "Analytics")
        self.conn_panel = ConnectionPanel()
        self.tabs.addTab(self.conn_panel, "My connection")
        lay.addWidget(self.tabs, 1)
        self.setCentralWidget(central)

        self.detail = DetailPanel()
        dock = QDockWidget("Details", self)
        dock.setObjectName("details")
        dock.setWidget(self.detail)
        dock.setMinimumWidth(420)
        self.addDockWidget(Qt.DockWidgetArea.RightDockWidgetArea, dock)
        viewm.addAction(dock.toggleViewAction())

        self.status = QLabel("Starting…")
        self.statusBar().addWidget(self.status, 1)
        self.session_label = QLabel("")
        self.statusBar().addPermanentWidget(self.session_label)
        self._build_columns_menu()

    def _filters(self) -> QHBoxLayout:
        row = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search SSID, BSSID, vendor, AP name…")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._filters_changed)
        row.addWidget(self.search, 2)
        self.band_boxes: dict[Band, QCheckBox] = {}
        for b in (Band.GHZ_2_4, Band.GHZ_5, Band.GHZ_6):
            cb = QCheckBox(str(b))
            cb.setChecked(True)
            cb.toggled.connect(self._filters_changed)
            self.band_boxes[b] = cb
            row.addWidget(cb)
        row.addWidget(QLabel("Ch"))
        self.chan = QSpinBox()
        self.chan.setRange(0, 233)
        self.chan.setSpecialValueText("any")
        self.chan.valueChanged.connect(self._filters_changed)
        row.addWidget(self.chan)
        self.sec = QComboBox()
        for k, v in SECURITY_FILTERS.items():
            self.sec.addItem(v, k)
        self.sec.currentIndexChanged.connect(self._filters_changed)
        row.addWidget(self.sec)
        self.vendor = QLineEdit()
        self.vendor.setPlaceholderText("Vendor")
        self.vendor.setMaximumWidth(130)
        self.vendor.textChanged.connect(self._filters_changed)
        row.addWidget(self.vendor)
        row.addWidget(QLabel("Min RSSI"))
        self.min_rssi = QSpinBox()
        self.min_rssi.setRange(-100, -20)
        self.min_rssi.setValue(-100)
        self.min_rssi.setSuffix(" dBm")
        self.min_rssi.valueChanged.connect(self._filters_changed)
        row.addWidget(self.min_rssi)
        self.hidden = QComboBox()
        self.hidden.addItem("Hidden: show", "all")
        self.hidden.addItem("Hidden: hide", "hide")
        self.hidden.addItem("Hidden: only", "only")
        self.hidden.currentIndexChanged.connect(self._filters_changed)
        row.addWidget(self.hidden)
        self.count = QLabel("")
        row.addWidget(self.count)
        return row

    def _build_columns_menu(self) -> None:
        self.columns_menu.clear()
        for i, c in enumerate(self.model.columns):
            a = QAction(c.title, self)
            a.setCheckable(True)
            a.setChecked(not self.table.isColumnHidden(i))
            a.toggled.connect(lambda on, idx=i: self._set_column(idx, on))
            self.columns_menu.addAction(a)

    def _header_menu(self, pos: QPoint) -> None:
        self._build_columns_menu()
        self.columns_menu.exec(self.table.horizontalHeader().mapToGlobal(pos))

    def _set_column(self, idx: int, visible: bool) -> None:
        self.table.setColumnHidden(idx, not visible)
        hidden = [c.key for i, c in enumerate(self.model.columns) if self.table.isColumnHidden(i)]
        self.qs.setValue("hidden_columns", json.dumps(hidden))

    def _restore_columns(self) -> None:
        raw = self.qs.value("hidden_columns", None)
        try:
            hidden = set(json.loads(str(raw))) if raw else {c.key for c in self.model.columns if not c.default}
        except ValueError:
            hidden = {c.key for c in self.model.columns if not c.default}
        for i, c in enumerate(self.model.columns):
            self.table.setColumnHidden(i, c.key in hidden)

    # ---------------------------------------------------------------- worker
    def _build_worker(self, mode: str) -> None:
        self.thread_ = QThread(self)
        self.worker = ScanWorker(mode)
        self.worker.moveToThread(self.thread_)
        self.thread_.started.connect(self.worker.initialize)
        self.worker.snapshot_ready.connect(self.on_snapshot)
        self.worker.failed.connect(self.on_error)
        self.worker.interfaces_ready.connect(self.on_interfaces)
        self.worker.backend_ready.connect(self.on_backend)
        self.worker.session_changed.connect(self.session_label.setText)
        self.request_start.connect(self.worker.start)
        self.request_stop.connect(self.worker.stop)
        self.request_scan.connect(self.worker.scan_now)
        self.request_interface.connect(self.worker.set_interface)
        self.request_settings.connect(self.worker.set_settings)
        self.request_location.connect(self.worker.set_location)
        self.request_open_session.connect(self.worker.open_session)
        self.request_close_session.connect(self.worker.close_session)
        self.request_shutdown.connect(self.worker.shutdown)
        self.thread_.start()

    def on_backend(self, name: str, warnings: list[str]) -> None:
        self.request_settings.emit(self.settings)
        self.status.setText(f"Backend: {name}")
        if warnings and name != "demo":
            self.banner.show_message("\n".join(warnings))
        self.toggle_scan()

    def on_interfaces(self, ifaces: list[InterfaceInfo]) -> None:
        self.iface_combo.blockSignals(True)
        self.iface_combo.clear()
        for i in ifaces:
            radio = "" if i.radio_on is not False else " (radio off)"
            self.iface_combo.addItem(f"{i.description}{radio}", i)
        self.iface_combo.blockSignals(False)
        if not ifaces:
            self.banner.show_message("No Wi-Fi adapter found. Check that the adapter is installed and enabled.")

    def _iface_changed(self, _idx: int) -> None:
        iface = self.iface_combo.currentData()
        if isinstance(iface, InterfaceInfo):
            self.request_interface.emit(iface)
            self.model.update([])

    def on_error(self, exc: object) -> None:
        if isinstance(exc, AccessDeniedError):
            self.banner.show_message(str(exc), location=True)
        elif isinstance(exc, NotWindowsError):
            self.banner.show_message(f"{exc}\nRestart with:  airsurvey gui --demo")
        else:
            self.banner.show_message(str(exc))
        self.status.setText(f"Error: {str(exc).splitlines()[0]}")
        if isinstance(exc, (NotWindowsError, AccessDeniedError)) or (
                isinstance(exc, AirSurveyError) and self.snapshot is None and self.scanning):
            self._set_scanning(False)

    def toggle_scan(self) -> None:
        self._set_scanning(not self.scanning)

    def _set_scanning(self, on: bool) -> None:
        self.scanning = on
        if on:
            self.replaying = False
            self.request_start.emit(float(self.interval.value()))
            self.start_act.setText("■ Stop")
        else:
            self.request_stop.emit()
            self.start_act.setText("▶ Start")

    def _interval_changed(self, v: int) -> None:
        self.qs.setValue("interval", v)
        if self.scanning:
            self.request_start.emit(float(v))

    def _toggle_logging(self, on: bool) -> None:
        if not on:
            self.request_close_session.emit()
            self.log_act.setText("● Log session…")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Session database", str(Path.home() / "airsurvey.db"),
                                              "AirSurvey sessions (*.db)")
        if not path:
            self.log_act.blockSignals(True)
            self.log_act.setChecked(False)
            self.log_act.blockSignals(False)
            return
        self.request_location.emit(self.location.text())
        self.request_open_session.emit(path, datetime.now().strftime("Survey %Y-%m-%d %H:%M"))
        self.log_act.setText("■ Stop logging")

    # ---------------------------------------------------------------- data
    def on_snapshot(self, gs: GuiSnapshot) -> None:
        if self.replaying and gs.snap.source != "replay":
            return
        snap = gs.snap
        self.snapshot = snap
        self.model.connected_bssid = snap.connection.bssid if snap.connection else None
        self.model.update(snap.records)
        self.proxy.refresh()
        self.count.setText(f"{self.proxy.rowCount()} / {len(snap.records)} shown")
        self.channels.update_records(self._visible_records())
        self.history.update_data(snap.records, gs.history)
        self.dashboard.update_snapshot(snap)
        self.analytics.update_snapshot(snap)
        if snap.source != "replay":
            self.conn_panel.update_connection(snap.connection, gs.conn_history)
        sel = self._selected()
        if sel is not None:
            fresh = next((r for r in snap.records if r.bssid == sel.bssid), None)
            if fresh is not None:
                self.detail.show_record(fresh)
        crit = sum(1 for f in snap.analytics.rogue if f.severity == "critical")
        msg = (f"{snap.source} · scan #{snap.scan_no} · {len(snap.records)} BSS · "
               f"{snap.timestamp.astimezone():%H:%M:%S}")
        if crit:
            msg += f" · ⚠ {crit} critical finding(s) — see Analytics"
        if gs.session_scans:
            msg += f" · logged {gs.session_scans} scans"
        if snap.warnings:
            msg += " · " + snap.warnings[0]
        self.status.setText(msg)
        if snap.unavailable_fields and not self.banner.isVisible():
            self.banner.show_message("Reduced-detail mode — unavailable: " + "; ".join(snap.unavailable_fields))

    def _visible_records(self) -> list[BssRecord]:
        out = []
        for row in range(self.proxy.rowCount()):
            rec = self.proxy.index(row, 0).data(RECORD_ROLE)
            if isinstance(rec, BssRecord):
                out.append(rec)
        return out

    def _filters_changed(self) -> None:
        self.proxy.bands = {b for b, cb in self.band_boxes.items() if cb.isChecked()} | {Band.UNKNOWN}
        self.proxy.channel = self.chan.value() or None
        self.proxy.security = str(self.sec.currentData() or "") or None
        self.proxy.vendor = self.vendor.text().strip()
        self.proxy.min_rssi = self.min_rssi.value()
        self.proxy.hidden_mode = str(self.hidden.currentData())
        self.proxy.text = self.search.text().strip()
        self.proxy.refresh()
        if self.snapshot is not None:
            self.count.setText(f"{self.proxy.rowCount()} / {len(self.snapshot.records)} shown")
            self.channels.update_records(self._visible_records())

    def _selected(self) -> BssRecord | None:
        idx = self.table.selectionModel().selectedRows()
        if not idx:
            return None
        rec = idx[0].data(RECORD_ROLE)
        return rec if isinstance(rec, BssRecord) else None

    def _selection_changed(self, _a: QItemSelection, _b: QItemSelection) -> None:
        rec = self._selected()
        self.detail.show_record(rec)
        self.channels.select(rec.bssid if rec else None)

    def _double_clicked(self, index: QModelIndex) -> None:
        rec = index.data(RECORD_ROLE)
        if isinstance(rec, BssRecord):
            self.history.check(rec.bssid)
            self.tabs.setCurrentWidget(self.history)

    # ---------------------------------------------------------------- actions
    def set_dark(self, on: bool) -> None:
        self.dark = on
        self.qs.setValue("dark", on)
        apply_theme(self._app(), on)
        for w in self.findChildren(QWidget):
            if w.styleSheet():
                w.setStyleSheet(w.styleSheet())  # re-polish so palette() references update
        self._apply_plot_theme()

    def _apply_plot_theme(self) -> None:
        for w in (self.channels, self.history, self.dashboard, self.conn_panel):
            w.set_theme(self.dark)

    def edit_settings(self) -> None:
        dlg = SettingsDialog(self.settings, self)
        if dlg.exec():
            self.settings = dlg.value()
            self.qs.setValue("tx_power", self.settings.tx_power_dbm)
            self.qs.setValue("path_loss", self.settings.path_loss_exponent)
            self.request_settings.emit(self.settings)

    def _records_for_export(self) -> list[BssRecord]:
        return self._visible_records() if self.snapshot else []

    def _save_path(self, title: str, default: str, filt: str) -> Path | None:
        path, _ = QFileDialog.getSaveFileName(self, title, str(Path.home() / default), filt)
        return Path(path) if path else None

    def export_csv(self) -> None:
        p = self._save_path("Export CSV", "airsurvey.csv", "CSV (*.csv)")
        if p:
            p.write_text(csv_string(self._records_for_export()), encoding="utf-8")
            self.status.setText(f"Exported {p}")

    def export_json(self) -> None:
        p = self._save_path("Export JSON", "airsurvey.json", "JSON (*.json)")
        if p and self.snapshot:
            doc = snapshot_json(self._records_for_export(), self.snapshot.analytics,
                                meta={"timestamp": self.snapshot.timestamp.isoformat(), "source": self.snapshot.source})
            p.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            self.status.setText(f"Exported {p}")

    def export_html(self) -> None:
        p = self._save_path("Export HTML report", "airsurvey-report.html", "HTML (*.html)")
        if p and self.snapshot:
            write_html(self._records_for_export(), self.snapshot.analytics, p, connection=self.snapshot.connection,
                       notes=self.snapshot.warnings)
            self.status.setText(f"Exported {p}")

    def replay_session(self) -> None:
        picked = pick_session(self, "Open session to replay")
        if picked is None:
            return
        self._set_scanning(False)
        self.replaying = True
        dlg = ReplayDialog(picked[0], picked[1], self.settings, self)
        dlg.snapshot.connect(self.on_snapshot)
        dlg.finished.connect(lambda _: setattr(self, "replaying", False))
        dlg.show()

    def compare_sessions(self) -> None:
        a = pick_session(self, "Session A")
        if a is None:
            return
        b = pick_session(self, "Session B")
        if b is None:
            return
        CompareDialog(a, b, self).exec()

    def update_oui(self) -> None:
        from ..oui import update_from_file

        path, _ = QFileDialog.getOpenFileName(self, "IEEE oui.csv / mam.csv / oui36.csv or Wireshark manuf", "",
                                              "OUI files (*.csv *.txt manuf);;All files (*)")
        if not path:
            return
        try:
            dest, n = update_from_file(Path(path))
        except (ValueError, OSError) as exc:
            QMessageBox.warning(self, "OUI update failed", str(exc))
            return
        QMessageBox.information(self, "OUI database updated",
                                f"Installed {n} entries to {dest}.\nRestart AirSurvey to apply.")

    def closeEvent(self, event: QCloseEvent) -> None:
        self.request_shutdown.emit()
        self.thread_.quit()
        self.thread_.wait(5000)
        super().closeEvent(event)
