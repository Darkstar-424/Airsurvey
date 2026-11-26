from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from airsurvey.builder import build_record
from airsurvey.models import BssRecord, RawBss
from airsurvey.oui import default_database


def make_raw(ies: bytes, freq_khz: int, cap: int, bssid: str = "00:11:22:33:44:55", rssi: int = -55,
             ssid: bytes = b"") -> RawBss:
    return RawBss(bssid=bssid, ssid_bytes=ssid, rssi=rssi, link_quality=2 * (rssi + 100), center_freq_khz=freq_khz,
                  phy_type=0, beacon_period=100, timestamp=3 * 86400 * 10**6, capability=cap, ies=ies)


def make_record(ies: bytes, freq_khz: int, cap: int, **kw: object) -> BssRecord:
    raw = make_raw(ies, freq_khz, cap, **kw)  # type: ignore[arg-type]
    if not raw.ssid_bytes:
        from airsurvey.ies import IESet, parse_ies
        from airsurvey.ies.basic import SsidIE
        s = IESet(parse_ies(ies)).first(SsidIE)
        raw.ssid_bytes = s.raw if s else b""
    rec = build_record(raw, default_database())
    rec.stats.add(rec.stats.first_seen, raw.rssi)
    return rec


@pytest.fixture
def record_factory():  # type: ignore[no-untyped-def]
    return make_record
