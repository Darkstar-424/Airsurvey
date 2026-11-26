"""OUI database loader.

Accepts the IEEE registry CSVs (``oui.csv`` MA-L, ``mam.csv`` MA-M, ``oui36.csv``
MA-S; columns ``Registry,Assignment,Organization Name,Organization Address``)
and Wireshark ``manuf`` files. A user copy in the data directory overrides the
bundled sample.
"""

from __future__ import annotations

import csv
import os
import shutil
import sys
from functools import lru_cache
from importlib import resources
from pathlib import Path


def user_data_dir() -> Path:
    """Per-user data directory (``%LOCALAPPDATA%\\AirSurvey`` on Windows)."""
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "AirSurvey"


def is_locally_administered(mac: str) -> bool:
    """True if the U/L bit is set (randomized / virtual MAC)."""
    return bool(int(mac[:2], 16) & 0x02)


def is_multicast(mac: str) -> bool:
    return bool(int(mac[:2], 16) & 0x01)


def _norm(mac: str) -> str:
    return "".join(ch for ch in mac.upper() if ch in "0123456789ABCDEF")


class OuiDatabase:
    """Prefix -> organization lookup with longest-prefix match (24/28/36 bit)."""

    def __init__(self) -> None:
        self._by_len: dict[int, dict[str, str]] = {6: {}, 7: {}, 9: {}}

    def __len__(self) -> int:
        return sum(len(d) for d in self._by_len.values())

    def add(self, prefix_hex: str, org: str) -> None:
        """Add a prefix given as 6, 7 or 9 hex digits."""
        p = _norm(prefix_hex)
        if len(p) in self._by_len and org:
            self._by_len[len(p)][p] = org.strip()

    def lookup(self, mac: str) -> str | None:
        """Vendor for a MAC address, or ``None``.

        Locally administered addresses are reported as such since their OUI is not registered.
        """
        m = _norm(mac)
        for n in (9, 7, 6):
            hit = self._by_len[n].get(m[:n])
            if hit:
                return hit
        return None

    def load_file(self, path: Path) -> int:
        """Load an IEEE CSV or Wireshark manuf file; returns entries added."""
        before = len(self)
        text = path.read_text(encoding="utf-8", errors="replace")
        first = text.lstrip().splitlines()[0] if text.strip() else ""
        if first.lower().startswith("registry") or first.count(",") >= 2:
            self._load_csv(text)
        else:
            self._load_manuf(text)
        return len(self) - before

    def _load_csv(self, text: str) -> None:
        reader = csv.reader(text.splitlines())
        for row in reader:
            if len(row) < 3 or row[0].lower() == "registry":
                continue
            self.add(row[1], row[2])

    def _load_manuf(self, text: str) -> None:
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split("\t") if "\t" in line else line.split(None, 2)
            if len(parts) < 2:
                continue
            prefix = parts[0]
            org = parts[2] if len(parts) > 2 and parts[2].strip() else parts[1]
            bits = 24
            if "/" in prefix:
                prefix, b = prefix.split("/", 1)
                bits = int(b)
            hexdigits = _norm(prefix)[: {24: 6, 28: 7, 36: 9}.get(bits, 6)]
            self.add(hexdigits, org)


def bundled_csv() -> Path:
    """Path of the bundled sample OUI CSV."""
    return Path(str(resources.files("airsurvey.oui").joinpath("data/oui.csv")))


def user_csv() -> Path:
    return user_data_dir() / "oui.csv"


@lru_cache(maxsize=1)
def default_database() -> OuiDatabase:
    """Bundled database merged with the user's updated copy (if any)."""
    db = OuiDatabase()
    db.load_file(bundled_csv())
    extra = user_data_dir() / "oui"
    for p in [user_csv(), *(sorted(extra.glob("*")) if extra.is_dir() else [])]:
        if p.is_file():
            db.load_file(p)
    return db


def update_from_file(source: Path) -> tuple[Path, int]:
    """Install an IEEE CSV or manuf file as the user's OUI database.

    Returns the installed path and the number of entries it contains.
    """
    probe = OuiDatabase()
    count = probe.load_file(source)
    if count == 0:
        raise ValueError(f"{source} contains no recognisable OUI entries")
    dest_dir = user_data_dir() / "oui"
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / source.name
    shutil.copyfile(source, dest)
    default_database.cache_clear()
    return dest, count
