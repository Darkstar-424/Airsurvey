from __future__ import annotations

import pytest

from airsurvey.ies.security import IEEE_OUI, RsnIE, Suite
from airsurvey.radio import (
    Band,
    band_from_freq,
    channel_to_freq,
    default_center,
    freq_to_channel,
    phy_rate_mbps,
    subchannels,
)
from airsurvey.security import evaluate_from_hints, evaluate_security, grade_for


@pytest.mark.parametrize("freq,ch,band", [(2412, 1, Band.GHZ_2_4), (2437, 6, Band.GHZ_2_4), (2484, 14, Band.GHZ_2_4),
                                          (5180, 36, Band.GHZ_5), (5825, 165, Band.GHZ_5), (5955, 1, Band.GHZ_6),
                                          (5935, 2, Band.GHZ_6), (6135, 37, Band.GHZ_6), (7115, 233, Band.GHZ_6)])
def test_freq_channel_roundtrip(freq: int, ch: int, band: Band) -> None:
    assert freq_to_channel(freq) == ch
    assert band_from_freq(freq) is band
    assert channel_to_freq(ch, band) == freq


def test_default_centers() -> None:
    assert default_center(36, 80, Band.GHZ_5) == 42
    assert default_center(64, 160, Band.GHZ_5) == 50
    assert default_center(149, 80, Band.GHZ_5) == 155
    assert default_center(37, 160, Band.GHZ_6) == 47
    assert default_center(37, 80, Band.GHZ_6) == 39
    assert default_center(5, 40, Band.GHZ_6) == 3


def test_subchannels() -> None:
    assert subchannels(6, 40, Band.GHZ_2_4, None, secondary_above=False) == [2, 6]
    assert subchannels(36, 160, Band.GHZ_5, 50) == [36, 40, 44, 48, 52, 56, 60, 64]
    assert subchannels(1, 20, Band.GHZ_6, None) == [1]


@pytest.mark.parametrize("phy,width,nss,mcs,sgi,expected", [
    ("ht", 20, 1, 7, False, 65.0), ("ht", 40, 3, 7, True, 450.0), ("vht", 80, 2, 9, True, 866.7),
    ("vht", 160, 4, 9, True, 3466.7), ("he", 80, 2, 11, True, 1201.0), ("he", 160, 2, 11, True, 2401.9),
    ("eht", 320, 2, 13, True, 5764.7), ("eht", 320, 4, 13, True, 11529.4),
])
def test_phy_rates(phy: str, width: int, nss: int, mcs: int, sgi: bool, expected: float) -> None:
    assert phy_rate_mbps(phy, width, nss, mcs, sgi) == pytest.approx(expected, abs=0.2)


def _rsn(akms: list[int], pairwise: list[int] = [4], group: int = 4, caps: int = 0) -> RsnIE:  # noqa: B006
    from airsurvey.ies.security import AKMS, CIPHERS
    return RsnIE(1, Suite(IEEE_OUI, group, CIPHERS[group]), [Suite(IEEE_OUI, p, CIPHERS[p]) for p in pairwise],
                 [Suite(IEEE_OUI, a, AKMS[a]) for a in akms], caps, False, False, 1, 1, bool(caps & 0x40),
                 bool(caps & 0x80), False, False, False, 0, None)


def test_grades() -> None:
    assert grade_for(95) == "A" and grade_for(85) == "B" and grade_for(70) == "C" and grade_for(55) == "D"
    assert grade_for(10) == "F"
    assert evaluate_security(None, None, False).mode == "Open"
    assert evaluate_security(None, None, True).mode == "WEP"
    assert evaluate_security(_rsn([8], caps=0xC0), None, True).mode == "WPA3-Personal"
    assert evaluate_security(_rsn([5], caps=0xC0), None, True).mode == "WPA3-Enterprise"
    assert evaluate_security(_rsn([1, 5], caps=0x80), None, True).mode == "WPA2/WPA3-Enterprise (transition)"
    e192 = evaluate_security(_rsn([12], pairwise=[9], group=9, caps=0xC0), None, True)
    assert e192.mode == "WPA3-Enterprise 192-bit" and e192.grade == "A"
    tkip = evaluate_security(_rsn([2], pairwise=[2], group=2), None, True)
    assert tkip.mode == "WPA2-Personal" and tkip.grade == "D"
    assert any("WPA2-TKIP: outdated" in f for f in tkip.findings)
    nopmf_sae = evaluate_security(_rsn([8], caps=0x80), None, True)
    assert any("non-compliant" in f for f in nopmf_sae.findings)


def test_hint_security() -> None:
    assert evaluate_from_hints("WPA2-Personal", "CCMP").mode == "WPA2-Personal"
    assert evaluate_from_hints("WPA3-Personal", "CCMP").mode == "WPA3-Personal"
    assert evaluate_from_hints("WPA2-Enterprise", "CCMP").mode == "WPA2-Enterprise"
    assert evaluate_from_hints("Open", "None").mode == "Open"
    assert evaluate_from_hints("Open", "WEP").mode == "WEP"
    assert evaluate_from_hints("OWE", "CCMP").mode == "OWE (Enhanced Open)"
