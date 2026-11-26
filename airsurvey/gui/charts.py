"""pyqtgraph charts: channel 'hills' per band and signal-over-time."""

from __future__ import annotations

import os
import time

os.environ.setdefault("PYQTGRAPH_QT_LIB", "PySide6")

import pyqtgraph as pg
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from ..export.svg import hill_points
from ..models import BssRecord
from ..radio import Band, all_channels, channel_to_freq
from .theme import color_for, plot_colors

BANDS = (Band.GHZ_2_4, Band.GHZ_5, Band.GHZ_6)


class ChannelPlot(pg.PlotWidget):  # type: ignore[misc]
    """One band's channel graph."""

    def __init__(self, band: Band) -> None:
        super().__init__()
        self.band = band
        self.setMenuEnabled(False)
        self.setMouseEnabled(x=True, y=False)
        self.setLabel("left", "RSSI", units="dBm")
        self.setYRange(-100, -20, padding=0)
        self.showGrid(x=False, y=True, alpha=0.2)
        chans = all_channels(band)
        lo = (channel_to_freq(chans[0], band) or 0) - 15
        hi = (channel_to_freq(chans[-1], band) or 0) + 15
        self.setXRange(lo, hi, padding=0)
        step = 1 if band is Band.GHZ_2_4 else (2 if band is Band.GHZ_5 else 4)
        ticks = [((channel_to_freq(c, band) or 0), str(c)) for c in chans[::step]]
        self.getAxis("bottom").setTicks([ticks, []])
        self.setTitle(str(band))
        self.selected: str | None = None
        self.empty = pg.TextItem("", anchor=(0.5, 0.5))
        self.addItem(self.empty)
        self.empty.setPos((lo + hi) / 2, -60)

    def draw(self, records: list[BssRecord], show_labels: bool) -> None:
        self.clear()
        recs = [r for r in records if r.band is self.band and r.channel.center_freq_mhz]
        if not recs:
            self.addItem(self.empty)
            self.empty.setText("No networks in this band" if self.band is not Band.GHZ_6
                               else "No 6 GHz networks (or adapter lacks 6 GHz support)")
            return
        for r in sorted(recs, key=lambda r: r.rssi):
            c = color_for(r.ssid_display)
            pts = hill_points(float(r.channel.center_freq_mhz or 0), float(r.channel.width_mhz), float(r.rssi))
            xs = [p[0] for p in pts]
            ys = [p[1] for p in pts]
            fill = QColor(c)
            fill.setAlpha(110 if r.bssid == self.selected else 40)
            width = 3 if r.bssid == self.selected else 1.4
            curve = pg.PlotCurveItem(xs, ys, pen=pg.mkPen(c, width=width), fillLevel=-100, brush=fill)
            curve.setToolTip(f"{r.ssid_display}\n{r.bssid}\nch {r.channel.primary} · {r.channel.width_label}"
                             f" · {r.rssi} dBm")
            self.addItem(curve)
            if show_labels:
                t = pg.TextItem(r.ssid_display[:20], color=c, anchor=(0.5, 1.0))
                t.setPos(float(r.channel.center_freq_mhz or 0), r.rssi + 0.5)
                self.addItem(t)


class ChannelGraph(QWidget):
    """Three stacked band plots."""

    def __init__(self) -> None:
        super().__init__()
        lay = QVBoxLayout(self)
        top = QHBoxLayout()
        self.labels = QCheckBox("SSID labels")
        self.labels.setChecked(True)
        self.labels.toggled.connect(lambda _: self.redraw())
        top.addWidget(QLabel("Curve width = channel width, height = RSSI. Click a network in the table to highlight."))
        top.addStretch(1)
        top.addWidget(self.labels)
        lay.addLayout(top)
        split = QSplitter(Qt.Orientation.Vertical)
        self.plots = {b: ChannelPlot(b) for b in BANDS}
        for p in self.plots.values():
            split.addWidget(p)
        lay.addWidget(split, 1)
        self.records: list[BssRecord] = []

    def set_theme(self, dark: bool) -> None:
        bg, fg = plot_colors(dark)
        for p in self.plots.values():
            p.setBackground(bg)
            for ax in ("left", "bottom"):
                p.getAxis(ax).setTextPen(fg)
                p.getAxis(ax).setPen(fg)
            p.setTitle(str(p.band), color=fg)
        self.redraw()

    def update_records(self, records: list[BssRecord]) -> None:
        self.records = records
        self.redraw()

    def select(self, bssid: str | None) -> None:
        for p in self.plots.values():
            p.selected = bssid
        self.redraw()

    def redraw(self) -> None:
        for p in self.plots.values():
            p.draw(self.records, self.labels.isChecked())


RESOLUTIONS = [1, 2, 5, 10, 30, 60]
WINDOWS = [("5 min", 300), ("15 min", 900), ("1 hour", 3600), ("All", 10**9)]


def bucketize(points: list[tuple[float, int]], resolution: int) -> tuple[list[float], list[float]]:
    """Average samples into ``resolution``-second buckets."""
    if resolution <= 1:
        return [p[0] for p in points], [float(p[1]) for p in points]
    buckets: dict[int, list[int]] = {}
    for ts, v in points:
        buckets.setdefault(int(ts // resolution), []).append(v)
    keys = sorted(buckets)
    return [k * resolution + resolution / 2 for k in keys], [sum(buckets[k]) / len(buckets[k]) for k in keys]


class SignalHistory(QWidget):
    """RSSI over time for user-selected networks."""

    selection_changed = Signal()

    def __init__(self) -> None:
        super().__init__()
        lay = QHBoxLayout(self)
        left = QVBoxLayout()
        self.list = QListWidget()
        self.list.itemChanged.connect(lambda _: self.redraw())
        self.auto = QCheckBox("Auto: strongest 6")
        self.auto.setChecked(True)
        self.auto.toggled.connect(lambda _: self.redraw())
        self.res = QComboBox()
        for r in RESOLUTIONS:
            self.res.addItem(f"{r} s resolution", r)
        self.res.setCurrentIndex(0)
        self.res.currentIndexChanged.connect(lambda _: self.redraw())
        self.window_combo = QComboBox()
        for label, secs in WINDOWS:
            self.window_combo.addItem(label, secs)
        self.window_combo.setCurrentIndex(1)
        self.window_combo.currentIndexChanged.connect(lambda _: self.redraw())
        left.addWidget(QLabel("Networks"))
        left.addWidget(self.list, 1)
        left.addWidget(self.auto)
        left.addWidget(self.res)
        left.addWidget(self.window_combo)
        holder = QWidget()
        holder.setLayout(left)
        holder.setMaximumWidth(280)
        lay.addWidget(holder)
        self.plot = pg.PlotWidget(axisItems={"bottom": pg.DateAxisItem()})
        self.plot.setLabel("left", "RSSI", units="dBm")
        self.plot.setYRange(-100, -20)
        self.plot.showGrid(x=True, y=True, alpha=0.2)
        self.plot.addLegend(offset=(10, 10))
        lay.addWidget(self.plot, 1)
        self.history: dict[str, list[tuple[float, int]]] = {}
        self.names: dict[str, str] = {}
        self.order: list[str] = []

    def set_theme(self, dark: bool) -> None:
        bg, fg = plot_colors(dark)
        self.plot.setBackground(bg)
        for ax in ("left", "bottom"):
            self.plot.getAxis(ax).setTextPen(fg)

    def check(self, bssid: str) -> None:
        """Add ``bssid`` to the manual selection."""
        self.auto.setChecked(False)
        for i in range(self.list.count()):
            it = self.list.item(i)
            if it.data(Qt.ItemDataRole.UserRole) == bssid:
                it.setCheckState(Qt.CheckState.Checked)

    def update_data(self, records: list[BssRecord], history: dict[str, list[tuple[float, int]]]) -> None:
        self.history.update(history)
        self.order = [r.bssid for r in sorted(records, key=lambda r: -r.rssi)]
        for r in records:
            self.names[r.bssid] = f"{r.ssid_display} ({r.bssid[-8:]}, ch {r.channel.primary})"
        existing = {self.list.item(i).data(Qt.ItemDataRole.UserRole): self.list.item(i)
                    for i in range(self.list.count())}
        self.list.blockSignals(True)
        for b in self.order:
            if b in existing:
                existing[b].setText(self.names[b])
            else:
                it = QListWidgetItem(self.names[b])
                it.setData(Qt.ItemDataRole.UserRole, b)
                it.setFlags(it.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                it.setCheckState(Qt.CheckState.Unchecked)
                self.list.addItem(it)
        self.list.blockSignals(False)
        self.redraw()

    def selected(self) -> list[str]:
        if self.auto.isChecked():
            return self.order[:6]
        return [str(self.list.item(i).data(Qt.ItemDataRole.UserRole)) for i in range(self.list.count())
                if self.list.item(i).checkState() == Qt.CheckState.Checked]

    def redraw(self) -> None:
        self.plot.clear()
        cutoff = time.time() - int(self.window_combo.currentData())
        res = int(self.res.currentData())
        for b in self.selected():
            pts = [p for p in self.history.get(b, []) if p[0] >= cutoff]
            if not pts:
                continue
            xs, ys = bucketize(pts, res)
            c = color_for(b)
            self.plot.plot(xs, ys, pen=pg.mkPen(c, width=2), symbol="o", symbolSize=4, symbolBrush=c,
                           name=self.names.get(b, b))
