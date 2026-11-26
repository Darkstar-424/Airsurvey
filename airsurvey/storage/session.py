"""Session store.

Raw scan data is logged (fixed fields + IE blob, deduplicated per BSSID), so a
replayed session is decoded by exactly the same code as a live one — including
parser improvements made after the survey.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..models import InterfaceInfo, RawBss, ScanResult

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    started TEXT NOT NULL,
    ended TEXT,
    adapter TEXT,
    source TEXT,
    notes TEXT
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    ts TEXT NOT NULL,
    location TEXT,
    bss_count INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS beacons (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    bssid TEXT NOT NULL,
    digest TEXT NOT NULL,
    ssid BLOB NOT NULL,
    freq_khz INTEGER,
    phy_id INTEGER,
    bss_type INTEGER,
    phy_type INTEGER,
    in_reg_domain INTEGER,
    beacon_period INTEGER,
    capability INTEGER,
    rates TEXT,
    ies BLOB,
    hints TEXT,
    UNIQUE(session_id, bssid, digest)
);
CREATE TABLE IF NOT EXISTS observations (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    beacon_id INTEGER NOT NULL REFERENCES beacons(id) ON DELETE CASCADE,
    rssi INTEGER NOT NULL,
    link_quality INTEGER NOT NULL,
    tsf INTEGER
);
CREATE INDEX IF NOT EXISTS ix_obs_scan ON observations(scan_id);
CREATE INDEX IF NOT EXISTS ix_scans_session ON scans(session_id);
"""


@dataclass(slots=True)
class SessionInfo:
    id: int
    name: str
    started: datetime
    ended: datetime | None
    adapter: str | None
    source: str | None
    scans: int
    bssids: int
    locations: list[str]


def _digest(raw: RawBss) -> str:
    h = hashlib.sha1(usedforsecurity=False)
    for part in (raw.ssid_bytes, raw.ies or b"", str(raw.center_freq_khz).encode(), str(raw.capability).encode(),
                 json.dumps(raw.hints, sort_keys=True).encode()):
        h.update(part)
        h.update(b"\x00")
    return h.hexdigest()


class SessionStore:
    """SQLite-backed survey log."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(self.path), check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript(SCHEMA)
        self._beacon_cache: dict[tuple[int, str, str], int] = {}

    def close(self) -> None:
        self.db.close()

    def __enter__(self) -> SessionStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def start_session(self, name: str, adapter: str | None = None, source: str | None = None,
                      notes: str | None = None) -> int:
        cur = self.db.execute("INSERT INTO sessions(name, started, adapter, source, notes) VALUES (?,?,?,?,?)",
                              (name, datetime.now(UTC).isoformat(), adapter, source, notes))
        self.db.commit()
        assert cur.lastrowid is not None
        return int(cur.lastrowid)

    def end_session(self, session_id: int) -> None:
        self.db.execute("UPDATE sessions SET ended=? WHERE id=?", (datetime.now(UTC).isoformat(), session_id))
        self.db.commit()

    def _beacon_id(self, session_id: int, raw: RawBss) -> int:
        d = _digest(raw)
        key = (session_id, raw.bssid, d)
        if key in self._beacon_cache:
            return self._beacon_cache[key]
        row = self.db.execute("SELECT id FROM beacons WHERE session_id=? AND bssid=? AND digest=?", key).fetchone()
        if row is None:
            cur = self.db.execute(
                "INSERT INTO beacons(session_id,bssid,digest,ssid,freq_khz,phy_id,bss_type,phy_type,in_reg_domain,"
                "beacon_period,capability,rates,ies,hints) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (session_id, raw.bssid, d, raw.ssid_bytes, raw.center_freq_khz, raw.phy_id, raw.bss_type,
                 raw.phy_type, int(raw.in_reg_domain), raw.beacon_period, raw.capability,
                 json.dumps(raw.rates_raw), raw.ies, json.dumps(raw.hints)))
            assert cur.lastrowid is not None
            bid = int(cur.lastrowid)
        else:
            bid = int(row[0])
        self._beacon_cache[key] = bid
        return bid

    def log_scan(self, session_id: int, result: ScanResult, location: str | None = None) -> int:
        """Append one scan (raw BSS entries) to the session."""
        cur = self.db.execute("INSERT INTO scans(session_id, ts, location, bss_count) VALUES (?,?,?,?)",
                              (session_id, result.timestamp.isoformat(), location or None, len(result.bss)))
        assert cur.lastrowid is not None
        scan_id = int(cur.lastrowid)
        self.db.executemany(
            "INSERT INTO observations(scan_id, beacon_id, rssi, link_quality, tsf) VALUES (?,?,?,?,?)",
            [(scan_id, self._beacon_id(session_id, r), r.rssi, r.link_quality, r.timestamp) for r in result.bss])
        self.db.commit()
        return scan_id

    def sessions(self) -> list[SessionInfo]:
        out = []
        for row in self.db.execute("SELECT id,name,started,ended,adapter,source FROM sessions ORDER BY id"):
            sid = int(row[0])
            scans = self.db.execute("SELECT COUNT(*) FROM scans WHERE session_id=?", (sid,)).fetchone()[0]
            bss = self.db.execute("SELECT COUNT(DISTINCT bssid) FROM beacons WHERE session_id=?",
                                  (sid,)).fetchone()[0]
            locs = [r[0] for r in self.db.execute(
                "SELECT DISTINCT location FROM scans WHERE session_id=? AND location IS NOT NULL ORDER BY location",
                (sid,))]
            out.append(SessionInfo(sid, row[1], datetime.fromisoformat(row[2]),
                                   datetime.fromisoformat(row[3]) if row[3] else None, row[4], row[5],
                                   int(scans), int(bss), locs))
        return out

    def session(self, session_id: int) -> SessionInfo:
        for s in self.sessions():
            if s.id == session_id:
                return s
        raise KeyError(f"No session {session_id} in {self.path}")

    def iter_scans(self, session_id: int) -> Iterator[tuple[str | None, ScanResult]]:
        """Yield (location tag, ScanResult) for every logged scan, in order."""
        info = self.session(session_id)
        iface = InterfaceInfo(guid="", description=info.adapter or "replay", state="replay")
        beacons: dict[int, tuple[Any, ...]] = {}
        for row in self.db.execute(
                "SELECT id,bssid,ssid,freq_khz,phy_id,bss_type,phy_type,in_reg_domain,beacon_period,capability,"
                "rates,ies,hints FROM beacons WHERE session_id=?", (session_id,)):
            beacons[int(row[0])] = row
        scans = self.db.execute("SELECT id, ts, location FROM scans WHERE session_id=? ORDER BY id",
                                (session_id,)).fetchall()
        for scan_id, ts, loc in scans:
            raws = []
            for bid, rssi, lq, tsf in self.db.execute(
                    "SELECT beacon_id, rssi, link_quality, tsf FROM observations WHERE scan_id=?", (scan_id,)):
                b = beacons[int(bid)]
                raws.append(RawBss(
                    bssid=str(b[1]), ssid_bytes=bytes(b[2]), rssi=int(rssi), link_quality=int(lq),
                    center_freq_khz=b[3], phy_id=int(b[4] or 0), bss_type=int(b[5] or 1),
                    phy_type=int(b[6] or 0), in_reg_domain=bool(b[7]), beacon_period=b[8],
                    timestamp=tsf, capability=b[9], rates_raw=json.loads(str(b[10] or "[]")),
                    ies=bytes(b[11]) if b[11] is not None else None,
                    hints=json.loads(str(b[12] or "{}")),
                ))
            yield loc, ScanResult(datetime.fromisoformat(ts), iface, raws, source=info.source or "replay")


@dataclass(slots=True)
class LocationStats:
    location: str
    scans: int
    bss_seen: int
    avg_rssi: dict[str, float] = field(default_factory=dict)
    ssid: dict[str, str] = field(default_factory=dict)


def location_summary(store: SessionStore, session_id: int) -> list[LocationStats]:
    """Average RSSI per BSSID for each location tag."""
    sums: dict[str, dict[str, list[int]]] = defaultdict(lambda: defaultdict(list))
    counts: dict[str, int] = defaultdict(int)
    names: dict[str, str] = {}
    for loc, result in store.iter_scans(session_id):
        tag = loc or "(untagged)"
        counts[tag] += 1
        for r in result.bss:
            sums[tag][r.bssid].append(r.rssi)
            names[r.bssid] = r.ssid_bytes.decode("utf-8", "replace") or "<Hidden>"
    return [LocationStats(tag, counts[tag], len(per), {b: round(sum(v) / len(v), 1) for b, v in per.items()},
                          {b: names[b] for b in per}) for tag, per in sums.items()]


@dataclass(slots=True)
class BssDelta:
    bssid: str
    ssid: str
    rssi_a: float | None
    rssi_b: float | None

    @property
    def delta(self) -> float | None:
        if self.rssi_a is None or self.rssi_b is None:
            return None
        return round(self.rssi_b - self.rssi_a, 1)


@dataclass(slots=True)
class SessionComparison:
    a: int
    b: int
    only_a: list[BssDelta]
    only_b: list[BssDelta]
    both: list[BssDelta]


def _averages(store: SessionStore, sid: int) -> tuple[dict[str, float], dict[str, str]]:
    acc: dict[str, list[int]] = defaultdict(list)
    names: dict[str, str] = {}
    for _, result in store.iter_scans(sid):
        for r in result.bss:
            acc[r.bssid].append(r.rssi)
            names[r.bssid] = r.ssid_bytes.decode("utf-8", "replace") or "<Hidden>"
    return {b: round(sum(v) / len(v), 1) for b, v in acc.items()}, names


def compare_sessions(store_a: SessionStore, a: int, b: int, store_b: SessionStore | None = None) -> SessionComparison:
    """Compare average RSSI per BSSID between two sessions (possibly in different files)."""
    avg_a, names_a = _averages(store_a, a)
    avg_b, names_b = _averages(store_b or store_a, b)
    names = {**names_a, **names_b}
    only_a = [BssDelta(x, names[x], avg_a[x], None) for x in sorted(set(avg_a) - set(avg_b))]
    only_b = [BssDelta(x, names[x], None, avg_b[x]) for x in sorted(set(avg_b) - set(avg_a))]
    both = sorted((BssDelta(x, names[x], avg_a[x], avg_b[x]) for x in set(avg_a) & set(avg_b)),
                  key=lambda d: -(abs(d.delta or 0)))
    return SessionComparison(a, b, only_a, only_b, both)
