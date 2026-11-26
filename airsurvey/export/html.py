"""Self-contained HTML report (Jinja2 + inline SVG charts)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from .. import __version__
from ..analytics import AnalyticsReport
from ..columns import BY_KEY
from ..models import BssRecord, ConnectionInfo
from ..radio import Band
from .svg import bar_chart_svg, channel_hills_svg

TABLE_KEYS = ["ssid", "bssid", "vendor", "rssi", "channel", "band", "width", "generation", "security", "grade",
              "pmf", "wps", "max_rate", "stations", "utilization", "roaming", "ap_group", "distance"]


def render_report(records: list[BssRecord], report: AnalyticsReport, *, title: str = "AirSurvey report",
                  connection: ConnectionInfo | None = None, notes: list[str] | None = None) -> str:
    """Render the report to an HTML string."""
    env = Environment(loader=PackageLoader("airsurvey.export", "templates"),
                      autoescape=select_autoescape(["html", "j2"]))
    tpl = env.get_template("report.html.j2")
    bands = [b for b in (Band.GHZ_2_4, Band.GHZ_5, Band.GHZ_6) if any(r.band is b for r in records)]
    return tpl.render(
        title=title, version=__version__, generated=datetime.now(UTC).astimezone().strftime("%Y-%m-%d %H:%M"),
        records=sorted(records, key=lambda r: -r.rssi), report=report, s=report.summary, connection=connection,
        columns=[BY_KEY[k] for k in TABLE_KEYS], notes=notes or [],
        hills={str(b): channel_hills_svg(records, b) for b in bands},
        best={str(b): v for b, v in report.best_channels.items()},
        charts={"Band": bar_chart_svg(report.summary.by_band),
                "Security": bar_chart_svg(report.summary.by_security),
                "Wi-Fi generation": bar_chart_svg(report.summary.by_generation),
                "Security grade": bar_chart_svg(report.summary.by_grade),
                "Vendor": bar_chart_svg(report.summary.by_vendor)},
        findings=report.rogue + report.interference,
    )


def write_html(records: list[BssRecord], report: AnalyticsReport, path: Path, *, title: str = "AirSurvey report",
               connection: ConnectionInfo | None = None, notes: list[str] | None = None) -> None:
    """Write the HTML report to ``path``."""
    path.write_text(render_report(records, report, title=title, connection=connection, notes=notes),
                    encoding="utf-8")
