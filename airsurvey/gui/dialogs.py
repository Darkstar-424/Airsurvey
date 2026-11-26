"""Settings, session replay and session comparison dialogs."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSlider,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from ..analytics import AnalyticsSettings
from ..models import ScanResult
from ..storage import SessionStore, compare_sessions, location_summary
from ..survey import SurveySnapshot, SurveyState


class SettingsDialog(QDialog):
    def __init__(self, settings: AnalyticsSettings, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Analytics settings")
        form = QFormLayout(self)
        self.tx = QDoubleSpinBox()
        self.tx.setRange(-10, 36)
        self.tx.setSuffix(" dBm")
        self.tx.setValue(settings.tx_power_dbm)
        self.n = QDoubleSpinBox()
        self.n.setRange(1.5, 6.0)
        self.n.setSingleStep(0.1)
        self.n.setValue(settings.path_loss_exponent)
        self.adv = QCheckBox("Use TX power from TPC Report IE when advertised")
        self.adv.setChecked(settings.use_advertised_tx_power)
        form.addRow("Assumed AP TX power:", self.tx)
        form.addRow("Path-loss exponent (2 open … 4+ dense):", self.n)
        form.addRow(self.adv)
        form.addRow(QLabel("Distance is a rough log-distance path-loss estimate, not a measurement."))
        bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        bb.accepted.connect(self.accept)
        bb.rejected.connect(self.reject)
        form.addRow(bb)

    def value(self) -> AnalyticsSettings:
        return AnalyticsSettings(self.tx.value(), self.n.value(), self.adv.isChecked())


def pick_session(parent: QWidget, title: str) -> tuple[Path, int] | None:
    """Ask for a session DB file and a session within it."""
    path, _ = QFileDialog.getOpenFileName(parent, title, "", "AirSurvey sessions (*.db *.sqlite);;All files (*)")
    if not path:
        return None
    with SessionStore(path) as store:
        sessions = store.sessions()
    if not sessions:
        return None
    if len(sessions) == 1:
        return Path(path), sessions[0].id
    dlg = QDialog(parent)
    dlg.setWindowTitle("Choose session")
    lay = QVBoxLayout(dlg)
    combo = QComboBox()
    for s in sessions:
        combo.addItem(f"#{s.id} {s.name} — {s.scans} scans, {s.bssids} BSSIDs"
                      + (f", {', '.join(s.locations)}" if s.locations else ""), s.id)
    lay.addWidget(combo)
    bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
    bb.accepted.connect(dlg.accept)
    bb.rejected.connect(dlg.reject)
    lay.addWidget(bb)
    if dlg.exec() != QDialog.DialogCode.Accepted:
        return None
    return Path(path), int(combo.currentData())


class ReplayDialog(QDialog):
    """Step through a logged session; emits snapshots to the main window."""

    snapshot = Signal(object)

    def __init__(self, path: Path, session_id: int, settings: AnalyticsSettings, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle(f"Replay — {path.name} session {session_id}")
        self.settings = settings
        with SessionStore(path) as store:
            self.frames: list[tuple[str | None, ScanResult]] = list(store.iter_scans(session_id))
            self.locations = location_summary(store, session_id)
        lay = QVBoxLayout(self)
        self.label = QLabel()
        lay.addWidget(self.label)
        self.slider = QSlider(Qt.Orientation.Horizontal)
        self.slider.setRange(0, max(0, len(self.frames) - 1))
        self.slider.valueChanged.connect(self._goto)
        lay.addWidget(self.slider)
        row = QHBoxLayout()
        self.play = QPushButton("▶ Play")
        self.play.setCheckable(True)
        self.play.toggled.connect(self._toggle)
        self.cumulative = QCheckBox("Cumulative (everything seen so far)")
        self.cumulative.setChecked(True)
        self.cumulative.toggled.connect(lambda _: self._goto(self.slider.value(), force=True))
        row.addWidget(self.play)
        row.addWidget(self.cumulative)
        row.addStretch(1)
        lay.addLayout(row)
        loc = QTableWidget(len(self.locations), 3)
        loc.setHorizontalHeaderLabels(["Location", "Scans", "BSSIDs seen"])
        for i, st in enumerate(self.locations):
            for j, v in enumerate((st.location, st.scans, st.bss_seen)):
                loc.setItem(i, j, QTableWidgetItem(str(v)))
        loc.horizontalHeader().setStretchLastSection(True)
        lay.addWidget(QLabel("Readings by location tag:"))
        lay.addWidget(loc)
        self.timer = QTimer(self)
        self.timer.setInterval(400)
        self.timer.timeout.connect(self._step)
        self.state = SurveyState(settings=settings, max_age_s=10**9)
        self.frame_pos = -1
        self.resize(560, 360)
        if self.frames:
            QTimer.singleShot(0, lambda: self._goto(0, force=True))

    def _toggle(self, on: bool) -> None:
        self.play.setText("⏸ Pause" if on else "▶ Play")
        (self.timer.start if on else self.timer.stop)()

    def _step(self) -> None:
        if self.slider.value() >= self.slider.maximum():
            self.play.setChecked(False)
        else:
            self.slider.setValue(self.slider.value() + 1)

    def _goto(self, idx: int, force: bool = False) -> None:
        if not self.frames:
            return
        cumulative = self.cumulative.isChecked()
        if force or idx < self.frame_pos or not cumulative:
            self.state = SurveyState(settings=self.settings, max_age_s=10**9 if cumulative else 1)
            start = 0 if cumulative else idx
            self.frame_pos = start - 1
        for i in range(self.frame_pos + 1, idx + 1):
            self.state.ingest(self.frames[i][1])
        self.frame_pos = idx
        loc, res = self.frames[idx]
        records = self.state.active(res.timestamp)
        report = self.state.analyze(records)
        self.label.setText(f"Scan {idx + 1}/{len(self.frames)} · {res.timestamp.astimezone():%Y-%m-%d %H:%M:%S}"
                           f" · {len(res.bss)} BSS" + (f" · location: {loc}" if loc else ""))
        snap = SurveySnapshot(datetime.now(UTC), idx + 1, records, report, None, res.interface, "replay",
                              [f"Replaying session (scan {idx + 1}/{len(self.frames)})"])
        hist = {r.bssid: list(r.stats.history) for r in records}
        from .worker import GuiSnapshot
        self.snapshot.emit(GuiSnapshot(snap, hist))


class CompareDialog(QDialog):
    """Average RSSI per BSSID across two sessions."""

    def __init__(self, a: tuple[Path, int], b: tuple[Path, int], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Compare sessions")
        with SessionStore(a[0]) as sa, SessionStore(b[0]) as sb:
            cmp = compare_sessions(sa, a[1], b[1], sb)
        lay = QVBoxLayout(self)
        lay.addWidget(QLabel(f"A: {a[0].name} #{a[1]}    B: {b[0].name} #{b[1]}"))
        tabs = QTabWidget()
        both = QTableWidget(len(cmp.both), 5)
        both.setHorizontalHeaderLabels(["SSID", "BSSID", "A avg dBm", "B avg dBm", "Δ dB"])
        for i, d in enumerate(cmp.both):
            for j, v in enumerate((d.ssid, d.bssid, d.rssi_a, d.rssi_b, d.delta)):
                it = QTableWidgetItem("" if v is None else str(v))
                if j == 4 and d.delta:
                    it.setForeground(Qt.GlobalColor.darkGreen if d.delta > 0 else Qt.GlobalColor.red)
                both.setItem(i, j, it)
        tabs.addTab(both, f"In both ({len(cmp.both)})")
        for label, items in (("Only in A", cmp.only_a), ("Only in B", cmp.only_b)):
            t = QTableWidget(len(items), 3)
            t.setHorizontalHeaderLabels(["SSID", "BSSID", "Avg dBm"])
            for i, d in enumerate(items):
                for j, v in enumerate((d.ssid, d.bssid, d.rssi_a if d.rssi_a is not None else d.rssi_b)):
                    t.setItem(i, j, QTableWidgetItem(str(v)))
            tabs.addTab(t, f"{label} ({len(items)})")
        for i in range(tabs.count()):
            w = tabs.widget(i)
            if isinstance(w, QTableWidget):
                w.setSortingEnabled(True)
                w.horizontalHeader().setStretchLastSection(True)
        lay.addWidget(tabs)
        self.resize(720, 480)
