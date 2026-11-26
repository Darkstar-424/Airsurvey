"""Dependency-free inline SVG charts for the HTML report."""

from __future__ import annotations

import hashlib
import math
from html import escape

from ..models import BssRecord
from ..radio import Band, all_channels, channel_to_freq

PALETTE = ["#2a9d8f", "#e76f51", "#264653", "#e9c46a", "#8338ec", "#3a86ff", "#ff006e", "#fb5607", "#6a994e",
           "#bc4749", "#118ab2", "#9c6644"]


def color_for(key: str) -> str:
    """Stable color for an SSID."""
    return PALETTE[int(hashlib.md5(key.encode(), usedforsecurity=False).hexdigest(), 16) % len(PALETTE)]


def hill_points(center_mhz: float, width_mhz: float, rssi: float, floor: float = -100,
                samples: int = 24) -> list[tuple[float, float]]:
    """Rounded-trapezoid outline for one BSS in (MHz, dBm) space."""
    half = width_mhz / 2
    pts = []
    for i in range(samples + 1):
        t = -1 + 2 * i / samples
        shape = 1.0 if abs(t) <= 0.7 else math.cos((abs(t) - 0.7) / 0.3 * math.pi / 2) ** 2
        pts.append((center_mhz + t * half, floor + (rssi - floor) * shape))
    return pts


def channel_hills_svg(records: list[BssRecord], band: Band, width: int = 900, height: int = 260) -> str:
    """Classic channel 'hills' graph for one band."""
    recs = [r for r in records if r.band is band and r.channel.center_freq_mhz]
    chans = all_channels(band)
    if not chans:
        return ""
    lo = (channel_to_freq(chans[0], band) or 0) - 20
    hi = (channel_to_freq(chans[-1], band) or 0) + 20
    pad_l, pad_b, pad_t = 40, 30, 10
    pw, ph = width - pad_l - 10, height - pad_b - pad_t

    def x(mhz: float) -> float:
        return pad_l + (mhz - lo) / (hi - lo) * pw

    def y(dbm: float) -> float:
        return pad_t + (1 - (dbm + 100) / 80) * ph

    parts = [f'<svg viewBox="0 0 {width} {height}" xmlns="http://www.w3.org/2000/svg" class="chart">']
    for dbm in range(-90, -10, 10):
        parts.append(f'<line x1="{pad_l}" x2="{width - 10}" y1="{y(dbm):.1f}" y2="{y(dbm):.1f}" class="grid"/>'
                     f'<text x="4" y="{y(dbm) + 4:.1f}" class="axis">{dbm}</text>')
    step = 1 if band is Band.GHZ_2_4 else (4 if band is Band.GHZ_5 else 16)
    for ch in chans[::max(1, step if band is Band.GHZ_2_4 else 2)]:
        f = channel_to_freq(ch, band) or 0
        parts.append(f'<text x="{x(f):.1f}" y="{height - 10}" class="axis" text-anchor="middle">{ch}</text>')
    for r in sorted(recs, key=lambda r: r.rssi):
        c = color_for(r.ssid_display)
        pts = hill_points(float(r.channel.center_freq_mhz or 0), float(r.channel.width_mhz), float(r.rssi))
        path = " ".join(f"{x(px):.1f},{y(py):.1f}" for px, py in pts)
        parts.append(f'<polygon points="{path}" fill="{c}" fill-opacity="0.18" stroke="{c}" stroke-width="1.5">'
                     f'<title>{escape(r.ssid_display)} {r.bssid} ch {r.channel.primary} {r.channel.width_label} '
                     f'{r.rssi} dBm</title></polygon>')
        cx = x(float(r.channel.center_freq_mhz or 0))
        parts.append(f'<text x="{cx:.1f}" y="{y(r.rssi) - 4:.1f}" class="label" text-anchor="middle" '
                     f'fill="{c}">{escape(r.ssid_display[:18])}</text>')
    parts.append("</svg>")
    return "".join(parts)


def bar_chart_svg(data: dict[str, int], width: int = 420, bar_h: int = 22) -> str:
    """Horizontal bar chart."""
    if not data:
        return "<p class='muted'>No data</p>"
    mx = max(data.values()) or 1
    label_w = 190
    h = bar_h * len(data) + 10
    parts = [f'<svg viewBox="0 0 {width} {h}" xmlns="http://www.w3.org/2000/svg" class="chart">']
    for i, (k, v) in enumerate(data.items()):
        yy = 5 + i * bar_h
        w = (width - label_w - 40) * v / mx
        parts.append(f'<text x="{label_w - 6}" y="{yy + bar_h * 0.65:.1f}" class="axis" text-anchor="end">'
                     f'{escape(k[:30])}</text><rect x="{label_w}" y="{yy + 3}" width="{w:.1f}" '
                     f'height="{bar_h - 6}" rx="3" fill="{color_for(k)}"/><text x="{label_w + w + 4:.1f}" '
                     f'y="{yy + bar_h * 0.65:.1f}" class="axis">{v}</text>')
    parts.append("</svg>")
    return "".join(parts)
