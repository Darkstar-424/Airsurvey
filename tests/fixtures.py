"""Beacon Information Element fixtures.

Each blob is a byte-exact beacon IE body as found at WLAN_BSS_ENTRY.ulIeOffset.
Payloads are written out by hand from the 802.11-2020 / 802.11ax / 802.11be and
Wi-Fi Alliance specs (only the 1-byte element length is computed), so tests
check the parser against the spec rather than against a builder. To add a real
capture, export it from the GUI detail pane ("Copy raw IEs") and paste the hex
here.
"""

from __future__ import annotations


def tlv(eid: int, hexstr: str) -> bytes:
    body = bytes.fromhex(hexstr.replace(" ", ""))
    assert len(body) < 256
    return bytes((eid, len(body))) + body


def ext(ext_id: int, hexstr: str) -> bytes:
    return tlv(255, f"{ext_id:02x}" + hexstr.replace(" ", ""))


def ssid(text: str) -> bytes:
    return tlv(0, text.encode().hex())


HT_CAPS_2SS = tlv(45, "6e00 17 ffff0000000000000000 0000 01000000 0000 00000000 00")
ZERO16 = "00" * 16

# --- WPA2-PSK home router, 2.4 GHz ch 6, HT20, WPS configured (not locked) ---------
WPS_CONFIGURED = tlv(221, (
    "0050f204"
    "104a 0001 10"
    "1044 0001 02"
    "103b 0001 03"
    "1047 0010 00112233445566778899aabbccddeeff"
    "1021 0007" + b"TP-Link".hex() +
    "1023 0006" + b"Archer".hex() +
    "1024 0004" + b"AX55".hex() +
    "1042 0004" + b"1234".hex() +
    "1054 0008 0006 0050f204 0001"
    "1011 000b" + b"Archer AX55".hex() +
    "1008 0002 0084"
    "103c 0001 01"
    "1049 0006 00372a 000120"
))
WPA2_PSK = (
    ssid("HomeNet")
    + tlv(1, "82848b960c121824")
    + tlv(3, "06")
    + tlv(5, "00010000")
    + tlv(7, "555320 010b1e")
    + tlv(42, "00")
    + tlv(50, "3048606c")
    + HT_CAPS_2SS
    + tlv(61, "06 00 0000 0000" + ZERO16)
    # RSN v1, group CCMP, 1 pairwise CCMP, 1 AKM PSK, caps 0 (no PMF)
    + tlv(48, "0100 000fac04 0100 000fac04 0100 000fac02 0000")
    # WMM parameter element: BE, BK, VI, VO
    + tlv(221, "0050f2 02 01 01 80 00 03a40000 27a40000 42435e00 62322f00")
    + WPS_CONFIGURED
)
WPA2_PSK_FREQ_KHZ = 2437000
CAP_ESS_PRIVACY_SHORTSLOT = 0x0411
CAP_ESS_OPEN = 0x0401

# --- WPA2/WPA3 transition, 5 GHz ch 36 VHT80, 11k/r/v -----------------------------
WPA3_TRANSITION = (
    ssid("Office")
    + tlv(1, "8c129824b048606c")
    + tlv(3, "24")
    # RSN: CCMP/CCMP, AKMs PSK + SAE, caps MFPC (0x0080)
    + tlv(48, "0100 000fac04 0100 000fac04 0200 000fac02 000fac08 8000")
    + tlv(70, "7300000000")
    + tlv(54, "3412 01")
    + HT_CAPS_2SS
    + tlv(61, "24 05 0000 0000" + ZERO16)
    # VHT caps: 11454 MPDU, RX LDPC, SGI80, SU bfer/bfee, MU bfer; 2SS MCS0-9
    + tlv(191, "32180800 faff 0000 faff 0000")
    # VHT op: width 1 (80), CCFS0 42, CCFS1 0
    + tlv(192, "01 2a 00 fcff")
    # Ext caps: bit2 ext ch switch, bit19 BSS transition, bit62 op mode notification
    + tlv(127, "0400080000000040")
)
WPA3_TRANSITION_FREQ_KHZ = 5180000

# --- WPA2-Enterprise + FT, Cisco AP, Passpoint, 5 GHz ch 149 ------------------------
ENTERPRISE = (
    ssid("CorpWLAN")
    + tlv(1, "8c129824b048606c")
    + tlv(3, "95")
    + tlv(7, "555320 240411 95051e")
    + tlv(11, "0c00 40 1a00")
    # RSN: CCMP/CCMP, AKMs 802.1X + FT-802.1X, caps 0x00a8 (4 PTKSA, 4 GTKSA, MFPC)
    + tlv(48, "0100 000fac04 0100 000fac04 0200 000fac01 000fac03 a800")
    + tlv(54, "abcd 01")
    + tlv(133, "00" * 10 + b"AP-FLOOR2-EAST".hex() + "0000" + "05" + "000000")
    + tlv(221, "004096 03 04")
    + HT_CAPS_2SS
    + tlv(61, "95 00 0000 0000" + ZERO16)
    # Interworking: chargeable public + internet, venue business/1, HESSID
    + tlv(107, "12 0201 001122334455")
    # Roaming consortium: 0 ANQP OIs, OI lengths 3 and 5
    + tlv(111, "00 53 506f9a 001bc504bd")
    + tlv(127, "0000080080000000")
    # Hotspot 2.0 indication, release 3
    + tlv(221, "506f9a 10 20")
)
ENTERPRISE_FREQ_KHZ = 5745000

# --- OWE transition pair, 5 GHz ch 44 ----------------------------------------------
OWE_OPEN = (
    ssid("CafeWiFi")
    + tlv(1, "8c129824b048606c")
    + tlv(3, "2c")
    + tlv(221, "506f9a 1c 021122334456 0c" + b"CafeWiFi-OWE".hex())
)
OWE_HIDDEN = (
    tlv(0, "")
    + tlv(1, "8c129824b048606c")
    + tlv(3, "2c")
    # RSN: CCMP/CCMP, AKM OWE (18), caps MFPR|MFPC
    + tlv(48, "0100 000fac04 0100 000fac04 0100 000fac12 c000")
    + tlv(221, "506f9a 1c 021122334455 08" + b"CafeWiFi".hex())
)
OWE_FREQ_KHZ = 5220000

# --- Legacy WPA/WPA2 TKIP router, WPS unconfigured ----------------------------------
LEGACY_WPS = (
    ssid("LegacyRouter")
    + tlv(1, "82848b96")
    + tlv(3, "01")
    + tlv(48, "0100 000fac02 0200 000fac02 000fac04 0100 000fac02 0000")
    + tlv(221, "0050f201 0100 0050f202 0200 0050f202 0050f204 0100 0050f202")
    + tlv(221, "0050f204 104a000110 1044000101 1057000101 1011000a" + b"OldRouter1".hex())
)
LEGACY_FREQ_KHZ = 2412000

# --- Wi-Fi 6: 5 GHz ch 100, 160 MHz, 4SS HE MCS 0-11, BSS color 21 -------------------
WIFI6 = (
    ssid("AX-Lab")
    + tlv(1, "8c129824b048606c")
    + tlv(3, "64")
    + tlv(11, "0300 1e 0000")
    + tlv(48, "0100 000fac04 0100 000fac04 0100 000fac08 c000")
    + HT_CAPS_2SS
    + tlv(61, "64 05 0000 0000" + ZERO16)
    + tlv(191, "7a198f0f aaff 0000 aaff 0000")
    + tlv(192, "01 6a 72 fcff")
    # HE caps: MAC (TWT responder, broadcast TWT), PHY (40/80+160 5G, LDPC, UL MU-MIMO,
    # SU+MU beamformer), MCS maps <=80 and 160: 4SS MCS 0-11
    + ext(35, "040010000000 0c20408002000000000000 aaff aaff aaff aaff")
    # HE op: PE 4, RTS thr 1023, BSS color 21, basic MCS
    + ext(36, "f43f00 15 fcff")
)
WIFI6_FREQ_KHZ = 5500000

# --- Wi-Fi 7: 6 GHz ch 37, 320 MHz, MLO ---------------------------------------------
WIFI7 = (
    ssid("Mesh7")
    + tlv(1, "8c129824b048606c")
    # RSN: group CCMP, pairwise CCMP + GCMP-256, AKMs SAE + SAE-EXT-KEY, MFPR|MFPC
    + tlv(48, "0100 000fac04 0200 000fac04 000fac09 0200 000fac08 000fac18 c000")
    + ext(35, "000000000000 0c00000000000000000000 faff faff faff faff")
    # HE op with 6 GHz operation info: primary 37, 160 MHz, CCFS0 39, CCFS1 47
    + ext(36, "f43f02 2a fcff 25 03 27 2f 06")
    # EHT op: info present, 320 MHz, CCFS0 47, CCFS1 31
    + ext(106, "01 22222222 04 2f 1f")
    # EHT caps: 320 MHz in 6 GHz + SU beamformer; MCS/NSS (<=80, 160, 320): 2SS up to MCS 13
    + ext(108, "0000 220000000000000000 222222 222222 222222")
    # Basic Multi-Link: link ID + MLD caps present; MLD MAC, link 1, 2 simultaneous links
    + ext(107, "1001 0a 0a1b2c3d4e5f 01 0100 00020000")
    # Reduced Neighbor Report: 1 neighbor, 13-byte TBTT info (BSSID, short SSID, params, PSD)
    + tlv(201, "000d 73 24 ff 0a1b2c3d4e60 a1b2c3d4 42 fe")
)
WIFI7_FREQ_KHZ = 6135000

ALL = {
    "wpa2_psk": (WPA2_PSK, WPA2_PSK_FREQ_KHZ, CAP_ESS_PRIVACY_SHORTSLOT),
    "wpa3_transition": (WPA3_TRANSITION, WPA3_TRANSITION_FREQ_KHZ, CAP_ESS_PRIVACY_SHORTSLOT),
    "enterprise": (ENTERPRISE, ENTERPRISE_FREQ_KHZ, CAP_ESS_PRIVACY_SHORTSLOT),
    "owe_open": (OWE_OPEN, OWE_FREQ_KHZ, CAP_ESS_OPEN),
    "owe_hidden": (OWE_HIDDEN, OWE_FREQ_KHZ, CAP_ESS_PRIVACY_SHORTSLOT),
    "legacy_wps": (LEGACY_WPS, LEGACY_FREQ_KHZ, CAP_ESS_PRIVACY_SHORTSLOT),
    "wifi6": (WIFI6, WIFI6_FREQ_KHZ, CAP_ESS_PRIVACY_SHORTSLOT),
    "wifi7": (WIFI7, WIFI7_FREQ_KHZ, CAP_ESS_PRIVACY_SHORTSLOT),
}
