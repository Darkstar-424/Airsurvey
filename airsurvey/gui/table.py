"""Networks table: model, filter proxy and painting delegates."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPersistentModelIndex, QRectF, QSortFilterProxyModel, Qt
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import QStyle, QStyledItemDelegate, QStyleOptionViewItem

from ..analytics.interference import _family
from ..columns import COLUMNS, Column
from ..models import BssRecord
from ..radio import Band
from .theme import GRADE_COLORS, rssi_color

RECORD_ROLE = Qt.ItemDataRole.UserRole + 1
SORT_ROLE = Qt.ItemDataRole.UserRole + 2
Index = QModelIndex | QPersistentModelIndex


class BssTableModel(QAbstractTableModel):
    """One row per BSSID; rows are updated in place so selection survives refreshes."""

    def __init__(self) -> None:
        super().__init__()
        self.columns: list[Column] = list(COLUMNS)
        self.rows: list[BssRecord] = []
        self.connected_bssid: str | None = None

    def rowCount(self, parent: Index = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent: Index = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.columns)

    def column_index(self, key: str) -> int:
        return next(i for i, c in enumerate(self.columns) if c.key == key)

    def record(self, row: int) -> BssRecord:
        return self.rows[row]

    def headerData(self, section: int, orientation: Qt.Orientation,
                   role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self.columns[section].title
        return None

    def data(self, index: Index, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        rec = self.rows[index.row()]
        col = self.columns[index.column()]
        if role == RECORD_ROLE:
            return rec
        value = col.getter(rec)
        if role == Qt.ItemDataRole.DisplayRole:
            if col.key == "signal":
                return f"{rec.rssi} dBm"
            if col.key == "security":
                return rec.security.mode
            return "" if value is None else (f"{value:g}" if isinstance(value, float) else str(value))
        if role == SORT_ROLE:
            if value is None:
                return -1e9 if col.numeric else ""
            return value if col.numeric else str(value).lower()
        if role == Qt.ItemDataRole.ForegroundRole:
            if col.key == "rssi":
                return rssi_color(rec.rssi)
            if col.key == "grade":
                return QColor(GRADE_COLORS.get(rec.security.grade, "#888"))
            if col.key == "ssid" and rec.hidden:
                return QColor("#8a8f93")
        if role == Qt.ItemDataRole.FontRole and col.key == "ssid" and rec.bssid == self.connected_bssid:
            from PySide6.QtGui import QFont
            f = QFont()
            f.setBold(True)
            return f
        if role == Qt.ItemDataRole.ToolTipRole:
            if col.key in ("security", "grade", "wps"):
                return "\n".join(rec.security.findings)
            if col.key == "ssid":
                tip = f"{rec.ssid_display}\n{rec.bssid}"
                if rec.bssid == self.connected_bssid:
                    tip += "\n(connected)"
                return tip + ("\n" + "\n".join(rec.notes) if rec.notes else "")
            if col.key == "distance":
                return "Rough log-distance path-loss estimate (configurable in Settings)"
        if role == Qt.ItemDataRole.TextAlignmentRole and col.numeric:
            return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        return None

    def update(self, records: list[BssRecord]) -> None:
        """Diff-update rows by BSSID."""
        new = {r.bssid: r for r in records}
        for row in reversed(range(len(self.rows))):
            if self.rows[row].bssid not in new:
                self.beginRemoveRows(QModelIndex(), row, row)
                del self.rows[row]
                self.endRemoveRows()
        pos = {r.bssid: i for i, r in enumerate(self.rows)}
        for b, r in new.items():
            if b in pos:
                self.rows[pos[b]] = r
        if self.rows:
            self.dataChanged.emit(self.index(0, 0), self.index(len(self.rows) - 1, len(self.columns) - 1))
        added = [r for b, r in new.items() if b not in pos]
        if added:
            self.beginInsertRows(QModelIndex(), len(self.rows), len(self.rows) + len(added) - 1)
            self.rows.extend(added)
            self.endInsertRows()


SECURITY_FILTERS = {"": "Any security", "open": "Open", "wep": "WEP", "wpa1": "WPA (v1)", "wpa2": "WPA2",
                    "wpa3": "WPA3", "owe": "OWE", "personal": "Personal (PSK/SAE)", "enterprise": "Enterprise",
                    "wps": "WPS enabled", "weak": "Grade D/F"}


def match_security(r: BssRecord, key: str) -> bool:
    """Security filter predicate."""
    s = r.security
    return {
        "open": s.mode.startswith("Open"), "wep": s.mode == "WEP", "wpa1": "WPA" in s.protocols,
        "wpa2": "WPA2" in s.protocols, "wpa3": "WPA3" in s.protocols, "owe": s.mode.startswith("OWE"),
        "personal": _family(s.mode) == "personal", "enterprise": _family(s.mode) == "enterprise",
        "wps": s.wps is not None, "weak": s.grade in ("D", "F"),
    }.get(key, True)


class BssFilterProxy(QSortFilterProxyModel):
    """Band / channel / security / vendor / RSSI / hidden / text filters."""

    def __init__(self) -> None:
        super().__init__()
        self.bands: set[Band] = {Band.GHZ_2_4, Band.GHZ_5, Band.GHZ_6, Band.UNKNOWN}
        self.channel: int | None = None
        self.security: str | None = None
        self.vendor: str = ""
        self.min_rssi: int = -100
        self.hidden_mode: str = "all"  # all | hide | only
        self.text: str = ""
        self.setSortRole(SORT_ROLE)
        self.setDynamicSortFilter(True)

    def refresh(self) -> None:
        if hasattr(self, "beginFilterChange"):  # Qt >= 6.9
            self.beginFilterChange()
            self.endFilterChange()
        else:
            self.invalidateFilter()

    def filterAcceptsRow(self, source_row: int, source_parent: Index) -> bool:
        model = self.sourceModel()
        assert isinstance(model, BssTableModel)
        r = model.record(source_row)
        if r.band not in self.bands or r.rssi < self.min_rssi:
            return False
        if self.channel is not None and self.channel not in (r.channel.subchannels or [r.channel.primary or 0]):
            return False
        if self.security and not match_security(r, self.security):
            return False
        if self.vendor and self.vendor.lower() not in (r.vendor or "").lower():
            return False
        if self.hidden_mode == "hide" and r.hidden:
            return False
        if self.hidden_mode == "only" and not r.hidden:
            return False
        if self.text:
            t = self.text.lower()
            hay = " ".join([r.ssid_display, r.bssid, r.vendor or "", r.ap_name or "", r.security.mode,
                            r.phy.generation]).lower()
            if t not in hay:
                return False
        return True


class SignalBarsDelegate(QStyledItemDelegate):
    """Five signal bars plus the dBm value."""

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index: Index) -> None:
        rec = index.data(RECORD_ROLE)
        if not isinstance(rec, BssRecord):
            super().paint(painter, option, index)
            return
        painter.save()
        rect = option.rect
        if option.state & QStyle.StateFlag.State_Selected:
            painter.fillRect(rect, option.palette.highlight())
        level = max(0, min(5, int((rec.rssi + 95) / 10) + 1)) if rec.rssi > -95 else 0
        color = rssi_color(rec.rssi)
        bw, gap, x0 = 4, 2, rect.x() + 4
        h = rect.height() - 8
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        for i in range(5):
            bh = h * (i + 1) / 5
            r = QRectF(x0 + i * (bw + gap), rect.y() + 4 + (h - bh), bw, bh)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(color if i < level else QColor(128, 128, 128, 70))
            painter.drawRoundedRect(r, 1, 1)
        painter.setPen(option.palette.text().color())
        painter.drawText(rect.adjusted(5 * (bw + gap) + 8, 0, 0, 0),
                         int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft), f"{rec.rssi}")
        painter.restore()


class SecurityBadgeDelegate(QStyledItemDelegate):
    """Colored pill with the grade letter and short security mode."""

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index: Index) -> None:
        rec = index.data(RECORD_ROLE)
        if not isinstance(rec, BssRecord):
            super().paint(painter, option, index)
            return
        painter.save()
        rect = option.rect
        if option.state & QStyle.StateFlag.State_Selected:
            painter.fillRect(rect, option.palette.highlight())
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        color = QColor(GRADE_COLORS.get(rec.security.grade, "#888888"))
        fm = painter.fontMetrics()
        text = rec.security.short
        w = fm.horizontalAdvance(text) + fm.horizontalAdvance("W") + 18
        pill = QRectF(rect.x() + 3, rect.y() + 3, min(w, rect.width() - 6), rect.height() - 6)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(color)
        painter.drawRoundedRect(pill, pill.height() / 2, pill.height() / 2)
        painter.setPen(QColor("white"))
        painter.drawText(pill, int(Qt.AlignmentFlag.AlignCenter), f"{rec.security.grade}  {text}")
        painter.restore()
