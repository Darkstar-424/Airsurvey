"""Analytics on synthetic scan data."""

from __future__ import annotations

import pytest
from conftest import make_record
from fixtures import ENTERPRISE, OWE_HIDDEN, OWE_OPEN, WIFI7, WPA2_PSK, WPA3_TRANSITION

from airsurvey.analytics import AnalyticsSettings, analyze, estimate_distance_m
from airsurvey.analytics.congestion import best_channel, channel_scores
from airsurvey.analytics.grouping import same_physical_ap
from airsurvey.radio import Band
from airsurvey.survey import Surveyor
from airsurvey.wlan.demo import DemoBackend, build_ies


def test_same_physical_ap_heuristic() -> None:
    assert same_physical_ap("00:00:0c:10:20:30", "00:00:0c:10:20:3f")
    assert same_physical_ap("00:00:0c:10:20:30", "02:00:0c:10:20:30")  # LA-bit virtual BSSID
    assert not same_physical_ap("00:00:0c:10:20:30", "00:00:0c:10:40:50")
    assert not same_physical_ap("00:00:0c:10:20:30", "10:00:0c:10:20:30")


def test_distance_model() -> None:
    near = estimate_distance_m(-40, 5180, 20, 3.0)
    far = estimate_distance_m(-80, 5180, 20, 3.0)
    assert near < far
    # Free space (n=2) at 2.4 GHz: 20 dBm TX, -40 dBm RX => 60 dB loss => ~10 m
    assert estimate_distance_m(-40, 2437, 20, 2.0) == pytest.approx(9.8, abs=0.3)
    with pytest.raises(ValueError):
        estimate_distance_m(-40, 0)


def test_grouping_mld_and_owe_and_systems() -> None:
    recs = [
        make_record(WIFI7, 6135000, 0x0411, bssid="f4:f2:6d:77:00:01"),
        make_record(WIFI7, 6135000, 0x0411, bssid="aa:f2:6d:99:00:01"),  # same MLD MAC -> same AP
        make_record(OWE_OPEN, 5220000, 0x0401, bssid="02:11:22:33:44:55"),
        make_record(OWE_HIDDEN, 5220000, 0x0411, bssid="02:11:22:33:44:56"),
        make_record(WPA3_TRANSITION, 5180000, 0x0411, bssid="24:a4:3c:01:01:10"),
        make_record(WPA3_TRANSITION, 5180000, 0x0411, bssid="24:a4:3c:01:02:10"),
    ]
    report = analyze(recs)
    assert recs[0].ap_group == recs[1].ap_group
    assert recs[2].ap_group == recs[3].ap_group
    assert recs[4].ap_group != recs[5].ap_group
    assert [s.ssid for s in report.systems] == ["Office"]
    assert recs[4].system_group == recs[5].system_group is not None
    assert set(report.systems[0].roaming) == {"802.11k", "802.11r", "802.11v"}


def test_congestion_prefers_clear_channel() -> None:
    recs = [make_record(WPA2_PSK, 2437000, 0x0411, bssid=f"00:00:00:00:{i:02x}:00", rssi=-45) for i in range(4)]
    recs.append(make_record(WPA2_PSK, 2412000, 0x0411, bssid="00:00:00:00:99:00", rssi=-80))
    scores = channel_scores(recs, Band.GHZ_2_4)
    by_ch = {s.channel: s for s in scores}
    assert by_ch[6].ap_count == 4 and by_ch[6].score > by_ch[1].score > by_ch[11].score
    assert by_ch[8].overlapping == 4 and by_ch[11].score == 0.0
    best = best_channel(scores)
    assert best is not None and best.channel == 11


def test_dfs_penalty_and_5ghz_candidates() -> None:
    recs = [make_record(WPA3_TRANSITION, 5180000, 0x0411)]  # occupies 36-48
    best = best_channel(channel_scores(recs, Band.GHZ_5))
    assert best is not None and best.channel not in (36, 40, 44, 48) and not best.dfs


def test_evil_twin_and_interference() -> None:
    corp = [make_record(ENTERPRISE, 5745000, 0x0411, bssid=f"00:00:0c:aa:{i:02x}:00") for i in range(3)]
    twin_ies = bytes([0, 8]) + b"CorpWLAN" + bytes([1, 1, 0x82, 3, 1, 3])
    twin = make_record(twin_ies, 2422000, 0x0401, bssid="14:cc:20:66:77:88", rssi=-50)
    report = analyze([*corp, twin])
    crit = [f for f in report.rogue if f.severity == "critical"]
    assert crit and "14:cc:20:66:77:88" in crit[0].bssids and "evil twin" in crit[0].message
    assert any(f.category == "adjacent-channel" and "channel 3" in f.message for f in report.interference)


def test_owe_pair_is_not_flagged_as_evil_twin() -> None:
    a = make_record(OWE_OPEN, 5220000, 0x0401, bssid="02:11:22:33:44:55")
    b_ies = build_ies("CafeWiFi", Band.GHZ_5, 44, 20, 5, "owe")
    b = make_record(b_ies, 5220000, 0x0411, bssid="02:11:22:33:44:56")
    assert not [f for f in analyze([a, b]).rogue if f.category == "evil-twin"]


def test_demo_survey_end_to_end() -> None:
    sv = Surveyor(DemoBackend(), settings=AnalyticsSettings(18.0, 2.8))
    for _ in range(3):
        snap = sv.scan_once()
    assert len(snap.records) >= 20
    s = snap.analytics.summary
    assert s.total_bss == len(snap.records) and "Wi-Fi 7" in s.by_generation
    assert any(f.category == "evil-twin" for f in snap.analytics.rogue)
    assert {x.ssid for x in snap.analytics.systems} >= {"CorpWLAN", "MeshHome"}
    assert all(r.distance_m is not None for r in snap.records)
    assert snap.connection is not None and snap.connection.ssid == "HomeNet"
    assert all(r.stats.times_seen >= 1 for r in snap.records)
    hn = next(r for r in snap.records if r.bssid == "50:c7:bf:11:22:30")
    assert hn.stats.times_seen == 3 and hn.stats.rssi_min <= hn.stats.rssi_avg <= hn.stats.rssi_max
