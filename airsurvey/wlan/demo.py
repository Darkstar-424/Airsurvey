"""Synthetic scan backend for demos, screenshots and tests on any OS (``--demo``)."""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from datetime import UTC, datetime

from ..models import AvailableNetwork, ConnectionInfo, DriverInfo, InterfaceInfo, IpInfo, RawBss, ScanResult
from ..radio import Band, channel_to_freq


def _tlv(eid: int, body: bytes) -> bytes:
    return bytes((eid, len(body))) + body


def _ext(ext_id: int, body: bytes) -> bytes:
    return _tlv(255, bytes((ext_id,)) + body)


def _h(s: str) -> bytes:
    return bytes.fromhex(s.replace(" ", ""))


RATES_24 = _tlv(1, _h("82848b960c121824")) + _tlv(50, _h("3048606c"))
RATES_5 = _tlv(1, _h("8c129824b048606c"))
HT_CAPS = _tlv(45, _h("6e00 17 ffff0000000000000000 0000 01000000 0000 00000000 00"))
WMM = _tlv(221, _h("0050f2 02 01 01 80 00 03a40000 27a40000 42435e00 62322f00"))
RSN = {
    "wpa2": "0100 000fac04 0100 000fac04 0100 000fac02 0000",
    "wpa2pmf": "0100 000fac04 0100 000fac04 0100 000fac02 8000",
    "trans": "0100 000fac04 0100 000fac04 0200 000fac02 000fac08 8000",
    "wpa3": "0100 000fac04 0100 000fac04 0100 000fac08 c000",
    "ent": "0100 000fac04 0100 000fac04 0200 000fac01 000fac03 8000",
    "ent3": "0100 000fac04 0100 000fac04 0100 000fac05 c000",
    "owe": "0100 000fac04 0100 000fac04 0100 000fac12 c000",
    "tkip": "0100 000fac02 0200 000fac02 000fac04 0100 000fac02 0000",
}


def _ht_op(primary: int, width: int, above: bool = True) -> bytes:
    b1 = 0x00 if width < 40 else (0x05 if above else 0x07)
    return _tlv(61, bytes((primary, b1)) + bytes(20))


def _wps(name: str, manufacturer: str, model: str, configured: bool = True, locked: bool = False) -> bytes:
    def a(t: int, v: bytes) -> bytes:
        return t.to_bytes(2, "big") + len(v).to_bytes(2, "big") + v
    body = (a(0x104A, b"\x10") + a(0x1044, b"\x02" if configured else b"\x01")
            + (a(0x1057, b"\x01") if locked else b"") + a(0x103B, b"\x03") + a(0x1021, manufacturer.encode())
            + a(0x1023, model.encode()) + a(0x1024, b"1.0") + a(0x1011, name.encode())
            + a(0x1054, _h("0006 0050f204 0001")) + a(0x1049, _h("00372a 000120")))
    return _tlv(221, _h("0050f204") + body)


def build_ies(ssid: str, band: Band, primary: int, width: int, gen: int, sec: str | None, *,
              hidden: bool = False, wps: bytes = b"", extra: bytes = b"", roam: bool = False,
              load: tuple[int, int] | None = None, country: str = "US", bss_color: int = 1) -> bytes:
    """Assemble a beacon IE blob for a synthetic AP."""
    out = _tlv(0, b"" if hidden else ssid.encode())
    out += RATES_24 if band is Band.GHZ_2_4 else RATES_5
    if band is not Band.GHZ_6:
        out += _tlv(3, bytes((primary,)))
    out += _tlv(7, country.encode() + b" " + (_h("010b1e") if band is Band.GHZ_2_4 else _h("240417 950517")))
    if load:
        out += _tlv(11, load[0].to_bytes(2, "little") + bytes((load[1],)) + b"\x00\x00")
    if sec:
        out += _tlv(48, _h(RSN[sec]))
    if roam:
        out += _tlv(70, _h("7300000000")) + _tlv(54, _h("a1b2 01"))
    if band is not Band.GHZ_6 and gen >= 4:
        out += HT_CAPS + _ht_op(primary, min(width, 40))
    if band is Band.GHZ_5 and gen >= 5:
        out += _tlv(191, _h("32180800 faff 0000 faff 0000"))
        if width >= 80:
            from ..radio import default_center
            c80 = default_center(primary, 80, band) or primary
            c160 = default_center(primary, 160, band) if width >= 160 else 0
            out += _tlv(192, bytes((1, c80, c160 or 0)) + _h("fcff"))
        else:
            out += _tlv(192, _h("00 00 00 fcff"))
    if gen >= 6:
        out += _ext(35, _h("040010000000 0c20408002000000000000 faff faff faff faff"))
        params = _h("f43f00") if band is not Band.GHZ_6 else _h("f43f02")
        he_op = params + bytes((bss_color,)) + _h("fcff")
        if band is Band.GHZ_6:
            from ..radio import default_center
            w = min(width, 160)
            code = {20: 0, 40: 1, 80: 2, 160: 3}[w]
            c0 = default_center(primary, min(w, 80), band) or primary
            c1 = (default_center(primary, 160, band) or 0) if w == 160 else 0
            he_op += bytes((primary, code, c0, c1, 6))
        out += _ext(36, he_op)
    if gen >= 7:
        from ..radio import default_center
        c = default_center(primary, width, band) or primary
        c160 = default_center(primary, 160, band) or c
        out += _ext(106, bytes((1,)) + _h("22222222") + bytes(({20: 0, 40: 1, 80: 2, 160: 3, 320: 4}[width],
                                                               c160 if width >= 320 else c, c)))
        out += _ext(108, _h("0000 220000000000000000 222222 222222 222222"))
        out += _ext(107, _h("1001 0a") + _h("0a1b2c3d4e5f") + _h("01 0100"))
    out += _tlv(127, _h("0400080080000040" if roam else "0400000000000040"))
    out += WMM + wps + extra
    return out


@dataclass
class DemoAp:
    bssid: str
    ssid: str
    band: Band
    channel: int
    width: int
    gen: int
    sec: str | None
    base_rssi: float
    ies: bytes
    capability: int
    uptime_days: float


def _ap(bssid: str, ssid: str, band: Band, ch: int, width: int, gen: int, sec: str | None, rssi: float,
        **kw: object) -> DemoAp:
    cap = 0x0401 | (0x0010 if sec or kw.get("wep") else 0)
    kw.pop("wep", None)
    hidden = bool(kw.get("hidden", False))
    ies = build_ies(ssid, band, ch, width, gen, sec, **kw)  # type: ignore[arg-type]
    return DemoAp(bssid, "" if hidden else ssid, band, ch, width, gen, sec, rssi, ies, cap,
                  random.Random(bssid).uniform(0.2, 90))


def default_environment() -> list[DemoAp]:
    """A varied neighborhood: home routers, an enterprise ESS, mesh, Wi-Fi 6E/7, legacy, an evil twin."""
    b24, b5, b6 = Band.GHZ_2_4, Band.GHZ_5, Band.GHZ_6
    aps = [
        _ap("50:c7:bf:11:22:30", "HomeNet", b24, 6, 20, 4, "wpa2", -48,
            wps=_wps("Archer AX55", "TP-Link", "Archer"), load=(4, 60)),
        _ap("50:c7:bf:11:22:34", "HomeNet", b5, 36, 80, 6, "trans", -55, load=(3, 40), bss_color=12),
        _ap("00:14:6c:aa:bb:01", "NETGEAR42", b24, 3, 40, 4, "wpa2", -67, wps=_wps("R6400", "NETGEAR", "R6400")),
        _ap("00:14:6c:aa:bb:05", "NETGEAR42-5G", b5, 149, 80, 5, "wpa2", -74),
        _ap("00:1b:11:de:ad:01", "LegacyRouter", b24, 1, 20, 4, "tkip", -79,
            wps=_wps("DIR-615", "D-Link", "DIR-615", configured=False)),
        _ap("00:24:01:00:00:01", "OldCam", b24, 11, 20, 3, None, -83, wep=True),
        _ap("00:00:0c:10:20:30", "CorpWLAN", b24, 1, 20, 4, "ent", -62, roam=True, load=(18, 140),
            extra=_tlv(133, bytes(10) + b"AP-2F-EAST".ljust(16, b"\x00") + b"\x12\x00\x00\x00")),
        _ap("00:00:0c:10:20:3f", "CorpWLAN", b5, 52, 40, 5, "ent", -58, roam=True, load=(9, 70)),
        _ap("02:00:0c:10:20:3f", "CorpGuest", b5, 52, 40, 5, None, -58, roam=False, load=(9, 70)),
        _ap("00:00:0c:10:40:50", "CorpWLAN", b5, 100, 80, 6, "ent", -71, roam=True, load=(5, 50), bss_color=33),
        _ap("00:00:0c:10:40:5f", "CorpWLAN", b24, 6, 20, 4, "ent", -73, roam=True, load=(22, 190)),
        _ap("14:cc:20:66:77:88", "CorpWLAN", b24, 6, 20, 4, None, -60),  # evil-twin candidate
        _ap("24:a4:3c:01:01:10", "MeshHome", b5, 44, 80, 6, "wpa3", -66, roam=True, bss_color=7),
        _ap("24:a4:3c:01:02:10", "MeshHome", b5, 44, 80, 6, "wpa3", -77, roam=True, bss_color=7),
        _ap("24:a4:3c:01:03:10", "MeshHome", b24, 11, 20, 6, "wpa3", -70, roam=True),
        _ap("f4:f2:6d:77:00:01", "Mesh7", b6, 37, 320, 7, "wpa3", -63, bss_color=42),
        _ap("f4:f2:6d:77:00:02", "Mesh7", b5, 149, 160, 7, "wpa3", -60, bss_color=42),
        _ap("94:b4:0f:12:34:50", "Lab6E", b6, 5, 160, 6, "wpa3", -69, bss_color=5),
        _ap("94:b4:0f:12:34:51", "", b5, 100, 80, 6, "wpa2pmf", -72, hidden=True),
        _ap("00:18:0a:aa:00:01", "CafeWiFi", b5, 36, 40, 5, None, -80,
            extra=_tlv(221, _h("506f9a 1c 02180aaa0002 0c") + b"CafeWiFi-OWE")),
        _ap("02:18:0a:aa:00:02", "", b5, 36, 40, 5, "owe", -80, hidden=True,
            extra=_tlv(221, _h("506f9a 1c 00180aaa0001 08") + b"CafeWiFi")),
        _ap("00:25:c4:0b:0b:0b", "Airport-Free", b5, 157, 80, 5, "ent3", -86, roam=True,
            extra=_tlv(107, _h("13 0201 0025c40b0b0b")) + _tlv(111, _h("00 53 506f9a 001bc504bd"))
            + _tlv(221, _h("506f9a 10 20"))),
        _ap("ae:12:34:56:78:9a", "DIRECT-7F-HP OfficeJet", b24, 6, 20, 4, "wpa2", -64,
            wps=_wps("HP OfficeJet 8020", "HP", "OfficeJet", locked=True),
            extra=_tlv(221, _h("506f9a 09 02 0200 2500"))),
        _ap("dc:9f:db:aa:aa:01", "NeighborUbnt", b24, 9, 20, 4, "wpa2", -81),
        _ap("08:86:3b:11:00:00", "Belkin.1234", b24, 2, 20, 4, "wpa2", -88),
    ]
    return aps


class DemoBackend:
    """Deterministic synthetic environment with slowly varying RSSI."""

    name = "demo"

    def __init__(self, seed: int = 7, aps: list[DemoAp] | None = None) -> None:
        self.unavailable_fields: list[str] = []
        self.rng = random.Random(seed)
        self.aps = aps if aps is not None else default_environment()
        self.tick = 0
        self.iface = InterfaceInfo("{DE30DE30-0000-4000-8000-000000000001}", "Demo Wi-Fi 7 BE200 320MHz",
                                   "connected", ["HR-DSSS (802.11b)", "ERP (802.11g)", "OFDM (802.11a)",
                                                 "HT (802.11n)", "VHT (802.11ac)", "HE (802.11ax)",
                                                 "EHT (802.11be)"], True)
        self.connected = "50:c7:bf:11:22:34"
        self.roams: list[str] = []

    def interfaces(self) -> list[InterfaceInfo]:
        return [self.iface]

    def _rssi(self, ap: DemoAp) -> int:
        phase = (int(ap.bssid[-2:], 16) % 17) / 3
        wobble = 4 * math.sin(self.tick / 6 + phase) + self.rng.gauss(0, 1.5)
        return int(max(-95, min(-25, ap.base_rssi + wobble)))

    def scan(self, interface: InterfaceInfo | None = None, timeout: float = 6.0) -> ScanResult:
        self.tick += 1
        bss: list[RawBss] = []
        for ap in self.aps:
            if ap.base_rssi < -84 and self.rng.random() < 0.3:
                continue
            rssi = self._rssi(ap)
            freq = channel_to_freq(ap.channel, ap.band) or 0
            tsf = int((ap.uptime_days * 86400 + self.tick * 5) * 1_000_000)
            bss.append(RawBss(
                bssid=ap.bssid, ssid_bytes=ap.ssid.encode(), rssi=rssi,
                link_quality=max(0, min(100, 2 * (rssi + 100))), center_freq_khz=freq * 1000,
                phy_type={3: 6, 4: 7, 5: 8, 6: 10, 7: 11}.get(ap.gen, 4), beacon_period=100, timestamp=tsf,
                host_timestamp=0, capability=ap.capability, ies=ap.ies,
            ))
        nets: dict[str, AvailableNetwork] = {}
        for b in bss:
            name = b.ssid_bytes.decode()
            n = nets.get(name)
            if n is None:
                nets[name] = AvailableNetwork(name, "HomeNet" if name == "HomeNet" else "", 1, True, b.link_quality,
                                              bool(b.capability and b.capability & 0x10), "", "",
                                              name == "HomeNet", name == "HomeNet")
            else:
                n.bss_count += 1
        return ScanResult(datetime.now(UTC), interface or self.iface, bss, list(nets.values()), "demo",
                          ["Demo mode: synthetic networks, not real scan data"], [])

    def connection(self, interface: InterfaceInfo | None = None) -> ConnectionInfo | None:
        ap = next(a for a in self.aps if a.bssid == self.connected)
        rssi = self._rssi(ap)
        if self.tick and self.tick % 40 == 0:
            self.connected = "50:c7:bf:11:22:30" if self.connected.endswith("34") else "50:c7:bf:11:22:34"
        return ConnectionInfo(
            interface=self.iface, state="connected", ssid=ap.ssid, bssid=ap.bssid, profile=ap.ssid,
            channel=ap.channel, rssi=rssi, signal_quality=max(0, min(100, 2 * (rssi + 100))),
            rx_rate_mbps=1201.0 if ap.gen >= 6 else 144.4, tx_rate_mbps=960.0 if ap.gen >= 6 else 130.0,
            phy="HE (802.11ax)" if ap.gen >= 6 else "HT (802.11n)", auth="WPA3-Personal (SAE)"
            if ap.sec == "trans" else "WPA2-Personal", cipher="CCMP", security_enabled=True, onex_enabled=False,
            ip=IpInfo("Wi-Fi", ["192.168.1.23"], ["fe80::1c2d:3e4f:5a6b:7c8d"], ["192.168.1.1"],
                      ["192.168.1.1", "1.1.1.1"], "AA-BB-CC-DD-EE-FF", "192.168.1.1"),
            driver=DriverInfo("Demo Wi-Fi 7 BE200 320MHz", "Demo Corp", "23.60.0.10", "2026-05-01",
                              ["802.11b", "802.11g", "802.11n", "802.11a", "802.11ac", "802.11ax", "802.11be"],
                              True, ["2.4 GHz", "5 GHz", "6 GHz"]),
        )

    def close(self) -> None:
        return None
