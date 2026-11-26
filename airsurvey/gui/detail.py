"""Detail pane: decoded fields tree, per-element IE tree and raw hex dump."""

from __future__ import annotations

from typing import Any

from PySide6.QtGui import QFont, QGuiApplication
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..ies.util import hexdump
from ..models import BssRecord
from ..serialize import fmt, tree


def _fill(parent: QTreeWidgetItem | QTreeWidget, nodes: list[tuple[str, str, list[Any]]]) -> None:
    for label, value, children in nodes:
        item = QTreeWidgetItem([label, value])
        item.setToolTip(1, value)
        if isinstance(parent, QTreeWidget):
            parent.addTopLevelItem(item)
        else:
            parent.addChild(item)
        if children:
            _fill(item, children)


def sections(rec: BssRecord) -> list[tuple[str, Any]]:
    """Grouped detail sections for a record."""
    overview = [
        ("SSID", rec.ssid_display), ("BSSID", rec.bssid), ("Vendor", rec.vendor),
        ("Locally administered MAC", rec.locally_administered), ("AP name", rec.ap_name),
        ("RSSI", f"{rec.rssi} dBm"), ("Link quality", f"{rec.link_quality}%"),
        ("Estimated distance", f"~{rec.distance_m} m (estimate)" if rec.distance_m else None),
        ("Physical AP group", rec.ap_group), ("Multi-AP system", rec.system_group),
        ("Beacon interval", f"{rec.beacon_interval_tu} TU ({(rec.beacon_interval_tu or 0) * 1.024:.1f} ms)"
         if rec.beacon_interval_tu else None),
        ("TSF", rec.tsf_us), ("AP uptime (from TSF)", _uptime(rec.uptime_s)),
        ("In regulatory domain", rec.in_reg_domain), ("Source", rec.source),
        ("IEs available", rec.ie_available),
    ]
    out: list[tuple[str, Any]] = [("Overview", overview), ("Channel", rec.channel), ("PHY", rec.phy),
                                  ("Security", rec.security), ("Rates", rec.rates)]
    for name, obj in (("WPS", rec.security.wps), ("Capability info", rec.capability), ("HT (802.11n)", rec.ht),
                      ("VHT (802.11ac)", rec.vht), ("HE (802.11ax)", rec.he), ("EHT (802.11be)", rec.eht),
                      ("Roaming (802.11k/r/v)", rec.roaming), ("Interworking / Hotspot 2.0", rec.interworking),
                      ("BSS Load", rec.bss_load), ("Country", rec.country), ("Power", rec.power),
                      ("WMM / QoS", rec.wmm)):
        if obj is not None:
            out.append((name, obj))
    if rec.vendor_ies:
        out.append(("Vendor IEs", rec.vendor_ies))
    st = rec.stats
    stats = [("First seen", st.first_seen), ("Last seen", st.last_seen), ("Times seen", st.times_seen),
             ("RSSI min / avg / max", f"{st.rssi_min} / {st.rssi_avg} / {st.rssi_max}")]
    out.append(("Statistics", stats))
    if rec.notes:
        out.append(("Notes", [(f"[{i}]", n) for i, n in enumerate(rec.notes)]))
    return out


def _uptime(s: float | None) -> str | None:
    if s is None:
        return None
    d, rem = divmod(int(s), 86400)
    h, rem = divmod(rem, 3600)
    return f"{d} d {h} h {rem // 60} min (estimate; some APs randomize TSF)"


class DetailPanel(QWidget):
    def __init__(self) -> None:
        super().__init__()
        lay = QVBoxLayout(self)
        self.title = QLabel("Select a network")
        self.title.setStyleSheet("font-weight: 600; font-size: 13px;")
        lay.addWidget(self.title)
        self.tabs = QTabWidget()
        self.fields = QTreeWidget()
        self.fields.setHeaderLabels(["Field", "Value"])
        self.fields.setColumnWidth(0, 210)
        self.ies = QTreeWidget()
        self.ies.setHeaderLabels(["Element", "Value"])
        self.ies.setColumnWidth(0, 260)
        self.hex = QPlainTextEdit()
        self.hex.setReadOnly(True)
        mono = QFont("Consolas")
        mono.setStyleHint(QFont.StyleHint.Monospace)
        self.hex.setFont(mono)
        self.tabs.addTab(self.fields, "Decoded")
        self.tabs.addTab(self.ies, "Information Elements")
        self.tabs.addTab(self.hex, "Raw hex")
        lay.addWidget(self.tabs, 1)
        btns = QHBoxLayout()
        self.copy_btn = QPushButton("Copy raw IEs (hex)")
        self.copy_btn.clicked.connect(self._copy)
        btns.addStretch(1)
        btns.addWidget(self.copy_btn)
        lay.addLayout(btns)
        self.record: BssRecord | None = None
        self._expanded: set[str] = {"Overview", "Channel", "Security"}

    def _copy(self) -> None:
        if self.record is not None:
            QGuiApplication.clipboard().setText(self.record.raw_ies.hex())

    def show_record(self, rec: BssRecord | None) -> None:
        if rec is not None and self.record is not None and rec.bssid == self.record.bssid \
                and rec.raw_ies == self.record.raw_ies:
            self.record = rec
            top = self.fields.topLevelItem(0)
            if top is not None:
                for i in range(top.childCount()):
                    ch = top.child(i)
                    if ch is not None and ch.text(0) == "RSSI":
                        ch.setText(1, f"{rec.rssi} dBm")
            return
        for i in range(self.fields.topLevelItemCount()):
            it = self.fields.topLevelItem(i)
            if it is not None:
                (self._expanded.add if it.isExpanded() else self._expanded.discard)(it.text(0))
        self.record = rec
        self.fields.clear()
        self.ies.clear()
        self.hex.clear()
        if rec is None:
            self.title.setText("Select a network")
            return
        self.title.setText(f"{rec.ssid_display} — {rec.bssid}")
        for name, obj in sections(rec):
            item = QTreeWidgetItem([name, ""])
            self.fields.addTopLevelItem(item)
            if isinstance(obj, list) and obj and isinstance(obj[0], tuple):
                for k, v in obj:
                    child = QTreeWidgetItem([k, fmt(v)])
                    child.setToolTip(1, fmt(v))
                    item.addChild(child)
            else:
                _fill(item, tree(obj))
            item.setExpanded(name in self._expanded)
        if not rec.elements:
            self.ies.addTopLevelItem(QTreeWidgetItem(["(no Information Elements)",
                                                      "driver/fallback mode did not provide IEs"]))
        dump: list[str] = []
        for ie in rec.elements:
            head = QTreeWidgetItem([f"{ie.label}  {ie.name}", f"len {ie.length}" + (f" · {ie.error}" if ie.error
                                                                                     else "")])
            self.ies.addTopLevelItem(head)
            if ie.vendor_name:
                head.addChild(QTreeWidgetItem(["vendor", ie.vendor_name]))
            if ie.body is not None:
                _fill(head, tree(ie.body))
            head.addChild(QTreeWidgetItem(["hex", ie.data.hex(" ")]))
            dump.append(f"── {ie.label} {ie.name} (offset {ie.offset}, length {ie.length})")
            dump.append(hexdump(ie.raw, ie.offset))
        self.hex.setPlainText("\n".join(dump) if dump else "No IE data")
