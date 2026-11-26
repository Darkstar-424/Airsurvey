"""Convert models to JSON-friendly structures."""

from __future__ import annotations

import dataclasses
from collections import deque
from datetime import datetime
from enum import Enum
from typing import Any

from .ies.registry import InformationElement
from .models import BssRecord


def to_jsonable(obj: Any) -> Any:
    """Recursively convert dataclasses, enums, bytes and datetimes."""
    if isinstance(obj, InformationElement):
        return {"offset": obj.offset, "id": obj.label, "name": obj.name, "length": obj.length,
                "hex": obj.data.hex(), "decoded": to_jsonable(obj.body), "error": obj.error}
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {f.name: to_jsonable(getattr(obj, f.name)) for f in dataclasses.fields(obj)}
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, (bytes, bytearray)):
        return obj.hex()
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {str(k): to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set, frozenset, deque)):
        return [to_jsonable(v) for v in obj]
    return obj


def record_to_json(rec: BssRecord, include_elements: bool = True, include_history: bool = False) -> dict[str, Any]:
    """Full JSON for one BSS record."""
    data: dict[str, Any] = to_jsonable(rec)
    data["ssid_display"] = rec.ssid_display
    data["stats"]["rssi_avg"] = rec.stats.rssi_avg
    if not include_history:
        data["stats"].pop("history", None)
    if not include_elements:
        data.pop("elements", None)
    return data


def tree(obj: Any, label: str = "") -> list[tuple[str, str, list[Any]]]:
    """Build a (label, value, children) tree for the GUI detail pane."""
    out: list[tuple[str, str, list[Any]]] = []
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        for f in dataclasses.fields(obj):
            v = getattr(obj, f.name)
            name = f.name.replace("_", " ")
            if dataclasses.is_dataclass(v) or (isinstance(v, list) and v and dataclasses.is_dataclass(v[0])):
                out.append((name, "", tree(v)))
            else:
                out.append((name, fmt(v), []))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.append((f"[{i}]", "" if dataclasses.is_dataclass(v) else fmt(v), tree(v) if dataclasses.is_dataclass(v)
                        else []))
    return out


def fmt(v: Any) -> str:
    """Human formatting for a scalar or list."""
    if v is None:
        return "—"
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, Enum):
        return str(v.value)
    if isinstance(v, (bytes, bytearray)):
        return v.hex() if len(v) <= 32 else v[:32].hex() + "…"
    if isinstance(v, datetime):
        return v.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    if isinstance(v, float):
        return f"{v:g}"
    if isinstance(v, (list, tuple, set)):
        return ", ".join(fmt(x) for x in v) if v else "—"
    return str(v)
