"""Light/dark themes (Fusion palette) and shared colors."""

from __future__ import annotations

import hashlib

from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication

GRADE_COLORS = {"A": "#2a9d8f", "B": "#6a994e", "C": "#e9a23b", "D": "#e76f51", "F": "#c1121f", "?": "#888888"}
SEVERITY_COLORS = {"critical": "#c1121f", "warning": "#d17a00", "info": "#2a9d8f"}
PALETTE = ["#2a9d8f", "#e76f51", "#3a86ff", "#e9c46a", "#8338ec", "#ff006e", "#fb5607", "#6a994e", "#bc4749",
           "#118ab2", "#9c6644", "#06d6a0", "#ef476f", "#7209b7", "#f4a261", "#4361ee"]


def color_for(key: str) -> QColor:
    """Stable color per SSID/BSSID."""
    return QColor(PALETTE[int(hashlib.md5(key.encode(), usedforsecurity=False).hexdigest(), 16) % len(PALETTE)])


def rssi_color(rssi: int) -> QColor:
    if rssi >= -60:
        return QColor("#2a9d8f")
    if rssi >= -70:
        return QColor("#6a994e")
    if rssi >= -80:
        return QColor("#e9a23b")
    return QColor("#c1121f")


def apply_theme(app: QApplication, dark: bool) -> None:
    """Switch the application palette."""
    app.setStyle("Fusion")
    if not dark:
        app.setPalette(app.style().standardPalette())
        return
    p = QPalette()
    base, alt, text = QColor(30, 33, 36), QColor(38, 42, 46), QColor(225, 228, 230)
    p.setColor(QPalette.ColorRole.Window, QColor(36, 39, 43))
    p.setColor(QPalette.ColorRole.WindowText, text)
    p.setColor(QPalette.ColorRole.Base, base)
    p.setColor(QPalette.ColorRole.AlternateBase, alt)
    p.setColor(QPalette.ColorRole.ToolTipBase, alt)
    p.setColor(QPalette.ColorRole.ToolTipText, text)
    p.setColor(QPalette.ColorRole.Text, text)
    p.setColor(QPalette.ColorRole.Button, QColor(45, 49, 54))
    p.setColor(QPalette.ColorRole.ButtonText, text)
    p.setColor(QPalette.ColorRole.BrightText, QColor("#ff6b6b"))
    p.setColor(QPalette.ColorRole.Link, QColor("#4cc9f0"))
    p.setColor(QPalette.ColorRole.Highlight, QColor("#2a9d8f"))
    p.setColor(QPalette.ColorRole.HighlightedText, QColor(255, 255, 255))
    p.setColor(QPalette.ColorRole.PlaceholderText, QColor(140, 146, 150))
    for role in (QPalette.ColorRole.Text, QPalette.ColorRole.WindowText, QPalette.ColorRole.ButtonText):
        p.setColor(QPalette.ColorGroup.Disabled, role, QColor(120, 124, 128))
    app.setPalette(p)


def plot_colors(dark: bool) -> tuple[str, str]:
    """(background, foreground) for pyqtgraph."""
    return ("#1e2124", "#d0d4d6") if dark else ("#ffffff", "#333333")
