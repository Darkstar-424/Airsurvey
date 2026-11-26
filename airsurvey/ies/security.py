"""RSN (element 48) and legacy WPA (Microsoft vendor IE type 1)."""

from __future__ import annotations

from dataclasses import dataclass

from .registry import IEBody, element, vendor
from .util import IEError, Reader, bit, bits_field, oui_str

CIPHERS: dict[int, str] = {
    0: "Use group cipher", 1: "WEP-40", 2: "TKIP", 4: "CCMP-128", 5: "WEP-104", 6: "BIP-CMAC-128",
    7: "Group addressed traffic not allowed", 8: "GCMP-128", 9: "GCMP-256", 10: "CCMP-256",
    11: "BIP-GMAC-128", 12: "BIP-GMAC-256", 13: "BIP-CMAC-256",
}
AKMS: dict[int, str] = {
    1: "802.1X", 2: "PSK", 3: "FT-802.1X", 4: "FT-PSK", 5: "802.1X-SHA256", 6: "PSK-SHA256",
    7: "TDLS", 8: "SAE", 9: "FT-SAE", 10: "AP-PeerKey", 11: "802.1X-Suite-B-SHA256",
    12: "802.1X-Suite-B-192", 13: "FT-802.1X-SHA384", 14: "FILS-SHA256", 15: "FILS-SHA384",
    16: "FT-FILS-SHA256", 17: "FT-FILS-SHA384", 18: "OWE", 19: "FT-PSK-SHA384", 20: "PSK-SHA384",
    22: "FT-802.1X-SHA384 (alt)", 23: "802.1X-SHA384", 24: "SAE-EXT-KEY", 25: "FT-SAE-EXT-KEY",
}
WFA_AKMS = {1: "WFA-OSEN", 2: "DPP"}
WPA_AKMS = {1: "802.1X", 2: "PSK"}

IEEE_OUI = "00:0F:AC"
MS_OUI = "00:50:F2"


@dataclass(frozen=True, slots=True)
class Suite:
    """A cipher or AKM suite selector."""

    oui: str
    type: int
    name: str

    @property
    def selector(self) -> str:
        return f"{self.oui.replace(':', '-')}:{self.type}"


def _cipher(r: Reader) -> Suite:
    oui = oui_str(r.take(3))
    t = r.u8()
    name = CIPHERS.get(t, f"Unknown cipher {t}") if oui in (IEEE_OUI, MS_OUI) else f"Vendor cipher {oui}:{t}"
    return Suite(oui, t, name)


def _akm(r: Reader, legacy: bool) -> Suite:
    oui = oui_str(r.take(3))
    t = r.u8()
    if oui == IEEE_OUI and not legacy:
        name = AKMS.get(t, f"Unknown AKM {t}")
    elif oui == MS_OUI:
        name = WPA_AKMS.get(t, f"Unknown WPA AKM {t}")
    elif oui == "50:6F:9A":
        name = WFA_AKMS.get(t, f"WFA AKM {t}")
    else:
        name = f"Vendor AKM {oui}:{t}"
    return Suite(oui, t, name)


def _suite_list(r: Reader, akm: bool, legacy: bool = False) -> list[Suite]:
    if not r.has(2):
        return []
    count = r.u16()
    return [_akm(r, legacy) if akm else _cipher(r) for _ in range(count)]


@dataclass(frozen=True, slots=True)
class RsnIE(IEBody):
    version: int
    group_cipher: Suite
    pairwise_ciphers: list[Suite]
    akm_suites: list[Suite]
    capabilities: int
    preauth: bool
    no_pairwise: bool
    ptksa_replay_counters: int
    gtksa_replay_counters: int
    mfp_required: bool
    mfp_capable: bool
    spp_amsdu_capable: bool
    extended_key_id: bool
    ocv_capable: bool
    pmkid_count: int
    group_mgmt_cipher: Suite | None

    @property
    def akm_names(self) -> list[str]:
        return [s.name for s in self.akm_suites]

    @property
    def pairwise_names(self) -> list[str]:
        return [s.name for s in self.pairwise_ciphers]


@element(48)
def parse_rsn(data: bytes) -> RsnIE:
    r = Reader(data)
    version = r.u16()
    if 0 < r.remaining() < 4:
        raise IEError("RSN group cipher suite truncated")
    default = Suite(IEEE_OUI, 4, "CCMP-128")
    group = _cipher(r) if r.has(4) else default
    pairwise = _suite_list(r, akm=False) if r.has(2) else [default]
    akms = _suite_list(r, akm=True) if r.has(2) else [Suite(IEEE_OUI, 1, "802.1X")]
    caps = r.u16() if r.has(2) else 0
    pmkids = 0
    if r.has(2):
        pmkids = r.u16()
        r.take(16 * pmkids)
    mgmt = _cipher(r) if r.has(4) else None
    if mgmt is None and bit(caps, 7):
        mgmt = Suite(IEEE_OUI, 6, "BIP-CMAC-128")
    return RsnIE(
        version, group, pairwise, akms, caps,
        bit(caps, 0), bit(caps, 1), 1 << bits_field(caps, 2, 2), 1 << bits_field(caps, 4, 2),
        bit(caps, 6), bit(caps, 7), bit(caps, 10), bit(caps, 13), bit(caps, 14), pmkids, mgmt,
    )


@dataclass(frozen=True, slots=True)
class WpaIE(IEBody):
    version: int
    group_cipher: Suite
    pairwise_ciphers: list[Suite]
    akm_suites: list[Suite]

    @property
    def akm_names(self) -> list[str]:
        return [s.name for s in self.akm_suites]

    @property
    def pairwise_names(self) -> list[str]:
        return [s.name for s in self.pairwise_ciphers]


@vendor(MS_OUI, 1, "WPA (Microsoft)")
def parse_wpa(data: bytes) -> WpaIE:
    r = Reader(data)
    version = r.u16()
    default = Suite(MS_OUI, 2, "TKIP")
    group = _cipher(r) if r.has(4) else default
    pairwise = _suite_list(r, akm=False) if r.has(2) else [default]
    akms = _suite_list(r, akm=True, legacy=True) if r.has(2) else [Suite(MS_OUI, 1, "802.1X")]
    return WpaIE(version, group, pairwise, akms)
