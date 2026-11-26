"""Dashboard, analytics/findings and connection panels."""

from __future__ import annotations

import os

os.environ.setdefault("PYQTGRAPH_QT_LIB", "PySide6")

import pyqtgraph as pg
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QFormLayout,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QTableWidget,
    QTableWidgetItem,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..models import ConnectionInfo
from ..survey import SurveySnapshot
from .theme import GRADE_COLORS, SEVERITY_COLORS, color_for, plot_colors


class Tile(QFrame):
    def __init__(self, title: str) -> None:
        super().__init__()
        self.setFrameShape(QFrame.Shape.StyledPanel)
        lay = QVBoxLayout(self)
        self.caption = QLabel(title)
        self.caption.setStyleSheet("color: palette(placeholder-text);")
        self.value = QLabel("—")
        self.value.setStyleSheet("font-size: 24px; font-weight: 600;")
        self.sub = QLabel("")
        self.sub.setStyleSheet("color: palette(placeholder-text); font-size: 11px;")
        for w in (self.caption, self.value, self.sub):
            lay.addWidget(w)

    def set(self, value: object, sub: str = "") -> None:
        self.value.setText(str(value))
        self.sub.setText(sub)


class BarChart(pg.PlotWidget):  # type: ignore[misc]
    """Horizontal category bar chart."""

    def __init__(self, title: str) -> None:
        super().__init__()
        self.setTitle(title)
        self.setMenuEnabled(False)
        self.setMouseEnabled(False, False)
        self.hideButtons()
        self.setMinimumHeight(240)
        self.getAxis("left").setWidth(150)

    def set_data(self, data: dict[str, int], colors: dict[str, str] | None = None) -> None:
        self.clear()
        items = list(data.items())[:10][::-1]
        if not items:
            return
        brushes = [QColor(colors[k]) if colors and k in colors else color_for(k) for k, _ in items]
        bars = pg.BarGraphItem(x0=0, y=list(range(len(items))), height=0.7, width=[v for _, v in items],
                               brushes=brushes, pens=[pg.mkPen(None)] * len(items))
        self.addItem(bars)
        self.getAxis("left").setTicks([[(i, k[:24]) for i, (k, _) in enumerate(items)]])
        self.setYRange(-0.6, len(items) - 0.4)
        self.setXRange(0, max(v for _, v in items) * 1.15)


class Dashboard(QWidget):
    def __init__(self) -> None:
        super().__init__()
        lay = QVBoxLayout(self)
        tiles = QGridLayout()
        self.tiles = {k: Tile(t) for k, t in (
            ("bss", "AP radios (BSSIDs)"), ("aps", "Physical APs (est.)"), ("ssids", "SSIDs"),
            ("hidden", "Hidden"), ("systems", "Multi-AP systems"), ("b24", "Best 2.4 GHz channel"),
            ("b5", "Best 5 GHz channel"), ("b6", "Best 6 GHz channel"))}
        for i, t in enumerate(self.tiles.values()):
            tiles.addWidget(t, i // 4, i % 4)
        lay.addLayout(tiles)
        charts = QGridLayout()
        self.charts = {k: BarChart(t) for k, t in (("band", "By band"), ("security", "By security"),
                                                   ("generation", "By Wi-Fi generation"), ("grade", "By grade"))}
        for i, c in enumerate(self.charts.values()):
            charts.addWidget(c, i // 2, i % 2)
        lay.addLayout(charts, 1)
        bottom = QHBoxLayout()
        self.congested = QTableWidget(0, 4)
        self.congested.setHorizontalHeaderLabels(["Band", "Channel", "Score", "APs"])
        self.weak = QTableWidget(0, 4)
        self.weak.setHorizontalHeaderLabels(["Grade", "SSID", "BSSID", "Security"])
        for tbl in (self.congested, self.weak):
            tbl.verticalHeader().setVisible(False)
            tbl.horizontalHeader().setStretchLastSection(True)
            tbl.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        g1, g2 = QGroupBox("Most congested channels"), QGroupBox("Weakest security")
        QVBoxLayout(g1).addWidget(self.congested)
        QVBoxLayout(g2).addWidget(self.weak)
        bottom.addWidget(g1)
        bottom.addWidget(g2)
        lay.addLayout(bottom, 1)

    def set_theme(self, dark: bool) -> None:
        bg, fg = plot_colors(dark)
        for c in self.charts.values():
            c.setBackground(bg)
            c.getAxis("left").setTextPen(fg)
            c.getAxis("bottom").setTextPen(fg)

    def update_snapshot(self, snap: SurveySnapshot) -> None:
        a = snap.analytics
        s = a.summary
        self.tiles["bss"].set(s.total_bss)
        self.tiles["aps"].set(len(a.physical_aps))
        self.tiles["ssids"].set(s.total_ssids)
        self.tiles["hidden"].set(s.hidden)
        self.tiles["systems"].set(len(a.systems), ", ".join(x.ssid for x in a.systems[:3]))
        for key, band in (("b24", "2.4 GHz"), ("b5", "5 GHz"), ("b6", "6 GHz")):
            best = next((v for b, v in a.best_channels.items() if str(b) == band), None)
            self.tiles[key].set(best.channel if best else "—",
                                f"score {best.score}{' · DFS' if best.dfs else ''}" if best else "no data")
        self.charts["band"].set_data(s.by_band)
        self.charts["security"].set_data(s.by_security)
        self.charts["generation"].set_data(s.by_generation)
        self.charts["grade"].set_data(s.by_grade, GRADE_COLORS)
        self.congested.setRowCount(len(s.most_congested))
        for i, (band, ch, score) in enumerate(s.most_congested):
            aps = next((c.ap_count for b, lst in a.channel_scores.items() if str(b) == band for c in lst
                        if c.channel == ch), 0)
            for j, v in enumerate((band, ch, score, aps)):
                self.congested.setItem(i, j, QTableWidgetItem(str(v)))
        self.weak.setRowCount(len(s.weakest_security))
        for i, (ssid, bssid, mode, grade) in enumerate(s.weakest_security):
            g = QTableWidgetItem(grade)
            g.setForeground(QColor(GRADE_COLORS.get(grade, "#888")))
            self.weak.setItem(i, 0, g)
            for j, v in enumerate((ssid, bssid, mode), 1):
                self.weak.setItem(i, j, QTableWidgetItem(v))


class AnalyticsPanel(QWidget):
    """Findings, channel recommendations, physical APs and multi-AP systems."""

    def __init__(self) -> None:
        super().__init__()
        lay = QVBoxLayout(self)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Item", "Detail"])
        self.tree.setColumnWidth(0, 340)
        lay.addWidget(self.tree)
        self._open: set[str] = {"Rogue / evil-twin heuristics", "Interference", "Channel recommendations"}

    def update_snapshot(self, snap: SurveySnapshot) -> None:
        for i in range(self.tree.topLevelItemCount()):
            it = self.tree.topLevelItem(i)
            if it is not None:
                key = it.text(0).split(" (")[0]
                (self._open.add if it.isExpanded() else self._open.discard)(key)
        self.tree.clear()
        a = snap.analytics

        def section(name: str, count: int) -> QTreeWidgetItem:
            it = QTreeWidgetItem([f"{name} ({count})", ""])
            self.tree.addTopLevelItem(it)
            it.setExpanded(name in self._open)
            return it

        for name, findings in (("Rogue / evil-twin heuristics", a.rogue), ("Interference", a.interference)):
            sec = section(name, len(findings))
            for f in findings:
                it = QTreeWidgetItem([f"{f.severity.upper()} · {f.category}", f.message])
                it.setForeground(0, QColor(SEVERITY_COLORS.get(f.severity, "#888")))
                it.setToolTip(1, f.message + "\n" + ", ".join(f.bssids))
                sec.addChild(it)
        sec = section("Channel recommendations", len([v for v in a.best_channels.values() if v]))
        for band, best in a.best_channels.items():
            if best is None:
                sec.addChild(QTreeWidgetItem([str(band), "no networks seen in this band"]))
                continue
            it = QTreeWidgetItem([f"{band}: channel {best.channel}",
                                  f"congestion score {best.score} · {best.ap_count} co-channel / {best.overlapping} "
                                  f"overlapping AP(s){' · DFS' if best.dfs else ''}"])
            sec.addChild(it)
            for cs in sorted((c for c in a.channel_scores[band] if c.recommended_candidate),
                             key=lambda c: c.score)[:12]:
                it.addChild(QTreeWidgetItem([f"ch {cs.channel}", f"score {cs.score} · co {cs.ap_count} · overlap "
                                                                 f"{cs.overlapping} · strongest {cs.strongest_rssi}"]))
        sec = section("Multi-AP / mesh systems", len(a.systems))
        for s in a.systems:
            it = QTreeWidgetItem([f"{s.ssid} — {s.vendor or 'unknown vendor'}",
                                  f"{len(s.ap_groups)} APs · {len(s.bssids)} BSSIDs · {', '.join(s.roaming)}"])
            for b in s.bssids:
                it.addChild(QTreeWidgetItem([b, ""]))
            sec.addChild(it)
        sec = section("Physical APs (grouped BSSIDs)", len(a.physical_aps))
        for ap in a.physical_aps:
            if len(ap.bssids) < 2:
                continue
            it = QTreeWidgetItem([f"AP #{ap.group_id} {ap.ap_name or ''} — {ap.vendor or '?'}",
                                  f"{', '.join(ap.ssids)} · {', '.join(ap.bands)}"])
            for b in ap.bssids:
                it.addChild(QTreeWidgetItem([b, ""]))
            sec.addChild(it)
        if snap.unavailable_fields:
            sec = section("Unavailable in this mode", len(snap.unavailable_fields))
            for field_name in snap.unavailable_fields:
                sec.addChild(QTreeWidgetItem([field_name, ""]))


class ConnectionPanel(QWidget):
    def __init__(self) -> None:
        super().__init__()
        lay = QHBoxLayout(self)
        left = QVBoxLayout()
        box = QGroupBox("Current connection")
        self.form = QFormLayout(box)
        self.fields: dict[str, QLabel] = {}
        for key in ("SSID", "BSSID", "Profile", "State", "Channel", "RSSI", "Signal", "Rx / Tx rate", "PHY",
                    "Auth / cipher", "802.1X", "Adapter", "Interface name", "IPv4", "IPv6", "Gateway", "DNS",
                    "DHCP server", "MAC", "Driver", "Driver version", "Radio types", "Bands", "Supported PHYs",
                    "WPA3 support"):
            lbl = QLabel("—")
            lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            lbl.setWordWrap(True)
            self.fields[key] = lbl
            self.form.addRow(f"{key}:", lbl)
        left.addWidget(box)
        left.addStretch(1)
        holder = QWidget()
        holder.setLayout(left)
        holder.setMaximumWidth(520)
        lay.addWidget(holder)
        right = QVBoxLayout()
        self.plot = pg.PlotWidget(axisItems={"bottom": pg.DateAxisItem()})
        self.plot.setTitle("Connection RSSI")
        self.plot.setYRange(-100, -20)
        self.plot.showGrid(x=True, y=True, alpha=0.2)
        right.addWidget(self.plot, 2)
        g = QGroupBox("Roaming events")
        self.roams = QTableWidget(0, 5)
        self.roams.setHorizontalHeaderLabels(["Time", "From", "To", "SSID", "RSSI"])
        self.roams.horizontalHeader().setStretchLastSection(True)
        self.roams.verticalHeader().setVisible(False)
        QVBoxLayout(g).addWidget(self.roams)
        right.addWidget(g, 1)
        lay.addLayout(right, 1)

    def set_theme(self, dark: bool) -> None:
        bg, fg = plot_colors(dark)
        self.plot.setBackground(bg)
        self.plot.setTitle("Connection RSSI", color=fg)

    def update_connection(self, c: ConnectionInfo | None, history: list[tuple[float, int]]) -> None:
        def j(v: list[str]) -> str:
            return ", ".join(v) if v else "—"

        if c is None:
            for lbl in self.fields.values():
                lbl.setText("—")
            self.fields["State"].setText("unavailable")
            return
        vals = {
            "SSID": c.ssid, "BSSID": c.bssid, "Profile": c.profile, "State": c.state, "Channel": c.channel,
            "RSSI": f"{c.rssi} dBm" if c.rssi is not None else None,
            "Signal": f"{c.signal_quality}%" if c.signal_quality is not None else None,
            "Rx / Tx rate": f"{c.rx_rate_mbps:g} / {c.tx_rate_mbps:g} Mbps" if c.rx_rate_mbps is not None
            and c.tx_rate_mbps is not None else None,
            "PHY": c.phy, "Auth / cipher": f"{c.auth or '—'} / {c.cipher or '—'}",
            "802.1X": None if c.onex_enabled is None else ("yes" if c.onex_enabled else "no"),
            "Adapter": c.interface.description, "Interface name": c.ip.adapter_name, "IPv4": j(c.ip.ipv4),
            "IPv6": j(c.ip.ipv6), "Gateway": j(c.ip.gateway), "DNS": j(c.ip.dns), "DHCP server": c.ip.dhcp_server,
            "MAC": c.ip.mac, "Driver": f"{c.driver.name or '—'} ({c.driver.vendor or '—'})",
            "Driver version": f"{c.driver.version or '—'} {c.driver.date or ''}",
            "Radio types": " ".join(c.driver.radio_types) or None, "Bands": j(c.driver.bands),
            "Supported PHYs": j(c.interface.supported_phys),
            "WPA3 support": None if c.driver.wpa3_supported is None else ("yes" if c.driver.wpa3_supported else "no"),
        }
        for k, lbl in self.fields.items():
            v = vals.get(k)
            lbl.setText("—" if v in (None, "") else str(v))
        self.plot.clear()
        if history:
            self.plot.plot([h[0] for h in history], [h[1] for h in history], pen=pg.mkPen("#2a9d8f", width=2))
        self.roams.setRowCount(len(c.roam_events))
        for i, ev in enumerate(reversed(c.roam_events)):
            for col, v in enumerate((ev.timestamp.astimezone().strftime("%H:%M:%S"), ev.from_bssid or "—",
                                     ev.to_bssid or "(disconnected)", ev.ssid or "", ev.rssi)):
                self.roams.setItem(i, col, QTableWidgetItem("" if v is None else str(v)))
