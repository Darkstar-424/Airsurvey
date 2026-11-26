"""ctypes layouts and in-memory decoding of WLAN_BSS_LIST (runs on any OS)."""

from __future__ import annotations

import ctypes

import pytest
from fixtures import WIFI7, WPA2_PSK

from airsurvey.wlan import structs as s
from airsurvey.wlan.native import decode_available_list, decode_bss_list


@pytest.mark.parametrize("name,size", sorted(s.EXPECTED_SIZES_X64.items()))
def test_struct_sizes_match_sdk(name: str, size: int) -> None:
    assert ctypes.sizeof(getattr(s, name)) == size


def test_bss_entry_offsets() -> None:
    e = s.WLAN_BSS_ENTRY
    assert e.dot11Bssid.offset == 40
    assert e.lRssi.offset == 56
    assert e.bInRegDomain.offset == 64
    assert e.usBeaconPeriod.offset == 66
    assert e.ullTimestamp.offset == 72
    assert e.usCapabilityInformation.offset == 88
    assert e.ulChCenterFrequency.offset == 92
    assert e.wlanRateSet.offset == 96
    assert e.ulIeOffset.offset == 352
    assert s.WLAN_BSS_LIST.wlanBssEntries.offset == 8


def test_guid_roundtrip() -> None:
    text = "{1A2B3C4D-5E6F-4A1B-8C9D-0E1F2A3B4C5D}"
    assert str(s.GUID.from_string(text)) == text


def _fill_entry(e: s.WLAN_BSS_ENTRY, ssid: bytes, bssid: bytes, freq_khz: int, ie_offset: int, ie_len: int) -> None:
    e.dot11Ssid.uSSIDLength = len(ssid)
    for i, b in enumerate(ssid):
        e.dot11Ssid.ucSSID[i] = b
    for i, b in enumerate(bssid):
        e.dot11Bssid[i] = b
    e.dot11BssType = 1
    e.dot11BssPhyType = 7
    e.lRssi = -57
    e.uLinkQuality = 86
    e.bInRegDomain = 1
    e.usBeaconPeriod = 100
    e.ullTimestamp = 123_456_789_000
    e.usCapabilityInformation = 0x0411
    e.ulChCenterFrequency = freq_khz
    e.wlanRateSet.uRateSetLength = 4  # bytes
    e.wlanRateSet.usRateSet[0] = 0x8002
    e.wlanRateSet.usRateSet[1] = 0x006C
    e.ulIeOffset = ie_offset
    e.ulIeSize = ie_len


def test_decode_bss_list_from_memory() -> None:
    """Build a WLAN_BSS_LIST exactly as wlanapi lays it out (IEs after the entry array)."""
    entry_size = ctypes.sizeof(s.WLAN_BSS_ENTRY)
    header = s.WLAN_BSS_LIST.wlanBssEntries.offset
    blobs = [WPA2_PSK, WIFI7]
    ies_start = header + 2 * entry_size
    total = ies_start + sum(len(b) for b in blobs)
    buf = ctypes.create_string_buffer(total)
    base = ctypes.addressof(buf)
    lst = s.WLAN_BSS_LIST.from_address(base)
    lst.dwTotalSize = total
    lst.dwNumberOfItems = 2
    pos = ies_start
    for i, (blob, ssid, freq) in enumerate(zip(blobs, (b"HomeNet", b"Mesh7"), (2437000, 6135000), strict=True)):
        addr = base + header + i * entry_size
        e = s.WLAN_BSS_ENTRY.from_address(addr)
        _fill_entry(e, ssid, bytes([0x50, 0xC7, 0xBF, 0, 0, i]), freq, pos - (header + i * entry_size), len(blob))
        ctypes.memmove(base + pos, blob, len(blob))
        pos += len(blob)
    raws = decode_bss_list(base)
    del buf  # decoded data must be independent copies
    assert [r.ssid_bytes for r in raws] == [b"HomeNet", b"Mesh7"]
    assert raws[0].bssid == "50:c7:bf:00:00:00" and raws[1].bssid == "50:c7:bf:00:00:01"
    assert raws[0].ies == WPA2_PSK and raws[1].ies == WIFI7
    assert raws[0].rssi == -57 and raws[0].link_quality == 86 and raws[0].beacon_period == 100
    assert raws[0].timestamp == 123_456_789_000 and raws[0].capability == 0x0411
    assert raws[0].rates_raw == [0x8002, 0x006C]
    assert raws[1].center_freq_khz == 6135000


def test_decode_available_network_list() -> None:
    size = ctypes.sizeof(s.WLAN_AVAILABLE_NETWORK)
    off = s.WLAN_AVAILABLE_NETWORK_LIST.Network.offset
    buf = ctypes.create_string_buffer(off + size)
    base = ctypes.addressof(buf)
    s.WLAN_AVAILABLE_NETWORK_LIST.from_address(base).dwNumberOfItems = 1
    n = s.WLAN_AVAILABLE_NETWORK.from_address(base + off)
    n.dot11Ssid.uSSIDLength = 4
    for i, b in enumerate(b"Corp"):
        n.dot11Ssid.ucSSID[i] = b
    n.uNumberOfBssids = 3
    n.bNetworkConnectable = 1
    n.wlanSignalQuality = 77
    n.bSecurityEnabled = 1
    n.dot11DefaultAuthAlgorithm = 9
    n.dot11DefaultCipherAlgorithm = 4
    n.dwFlags = 3
    nets = decode_available_list(base)
    assert len(nets) == 1
    net = nets[0]
    assert (net.ssid, net.bss_count, net.signal_quality, net.auth, net.cipher) == ("Corp", 3, 77,
                                                                                   "WPA3-Personal (SAE)", "CCMP")
    assert net.connected and net.has_profile
