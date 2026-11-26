"""CSV, JSON and JSON-lines export."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any, TextIO

from ..analytics import AnalyticsReport
from ..columns import BY_KEY, CSV_KEYS, row
from ..models import BssRecord
from ..serialize import record_to_json, to_jsonable


def write_csv(records: list[BssRecord], out: TextIO, keys: list[str] | None = None) -> None:
    """Write one row per BSS."""
    keys = keys or CSV_KEYS
    w = csv.writer(out, lineterminator="\n")
    w.writerow([BY_KEY[k].title for k in keys])
    for rec in records:
        vals = row(rec, keys)
        w.writerow(["" if vals[k] is None else vals[k] for k in keys])


def csv_string(records: list[BssRecord], keys: list[str] | None = None) -> str:
    buf = io.StringIO()
    write_csv(records, buf, keys)
    return buf.getvalue()


def snapshot_json(records: list[BssRecord], report: AnalyticsReport | None = None, *, full: bool = True,
                  meta: dict[str, Any] | None = None) -> dict[str, Any]:
    """JSON document for a scan (records + optional analytics)."""
    doc: dict[str, Any] = {"meta": meta or {}, "networks": [record_to_json(r, include_elements=full) for r in records]}
    if report is not None:
        doc["analytics"] = to_jsonable(report)
    return doc


def write_json(records: list[BssRecord], path: Path, report: AnalyticsReport | None = None,
               meta: dict[str, Any] | None = None) -> None:
    path.write_text(json.dumps(snapshot_json(records, report, meta=meta), indent=2), encoding="utf-8")


def jsonl_line(records: list[BssRecord], ts: str, location: str | None = None) -> str:
    """Compact one-line record of a scan for continuous logs."""
    nets = [{k: v for k, v in row(r, ["ssid", "bssid", "vendor", "rssi", "quality", "channel", "band", "width",
                                     "generation", "security", "grade", "stations", "utilization"]).items()}
            for r in records]
    return json.dumps({"ts": ts, "location": location, "count": len(nets), "networks": nets}, ensure_ascii=False)
