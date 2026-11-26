"""Fallback text parsers (netsh / ipconfig) using captured English output."""

from __future__ import annotations

from airsurvey.builder import build_record
from airsurvey.fallback_netsh import connection_from_section, parse_interfaces, parse_networks, quality_to_dbm
from airsurvey.models import InterfaceInfo
from airsurvey.netinfo import ip_from_ipconfig, parse_drivers
from airsurvey.oui import default_database

NETWORKS = """
Interface name : Wi-Fi
There are 3 networks currently visible.

SSID 1 : HomeNet
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : 50:c7:bf:11:22:30
         Signal             : 92%
         Radio type         : 802.11ax
         Band               : 5 GHz
         Channel            : 36
         Bss Load:
             Connected Stations:        3
             Channel Utilization:       25 (9 %)
             Medium Available Capacity: 31250
         Basic rates (Mbps) : 6 12 24
         Other rates (Mbps) : 9 18 36 48 54
    BSSID 2                 : 50:c7:bf:11:22:34
         Signal             : 60%
         Radio type         : 802.11n
         Band               : 2.4 GHz
         Channel            : 6
         Basic rates (Mbps) : 1 2 5.5 11
         Other rates (Mbps) : 6 9 12 18 24 36 48 54

SSID 2 :
    Network type            : Infrastructure
    Authentication          : WPA3-Personal
    Encryption              : CCMP
    BSSID 1                 : 02:aa:bb:cc:dd:ee
         Signal             : 40%
         Radio type         : 802.11be
         Band               : 6 GHz
         Channel            : 37

SSID 3 : Cafe
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : 00:18:0a:aa:00:01
         Signal             : 20%
         Radio type         : 802.11ac
         Channel            : 149
"""

INTERFACES = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6E AX211 160MHz
    GUID                   : 1a2b3c4d-5e6f-4a1b-8c9d-0e1f2a3b4c5d
    Physical address       : aa:bb:cc:dd:ee:ff
    Interface type         : Primary
    State                  : connected
    SSID                   : HomeNet
    AP BSSID               : 50:C7:BF:11:22:34
    Band                   : 5 GHz
    Channel                : 36
    Network type           : Infrastructure
    Radio type             : 802.11ax
    Authentication         : WPA2-Personal
    Cipher                 : CCMP
    Connection mode        : Profile
    Receive rate (Mbps)    : 1201
    Transmit rate (Mbps)   : 960.5
    Signal                 : 96%
    Rssi                   : -48
    Profile                : HomeNet
"""

IPCONFIG = """
Windows IP Configuration

   Host Name . . . . . . . . . . . . : LAPTOP
   Primary Dns Suffix  . . . . . . . :

Ethernet adapter Ethernet:

   Media State . . . . . . . . . . . : Media disconnected
   Description . . . . . . . . . . . : Realtek PCIe GbE

Wireless LAN adapter Wi-Fi:

   Connection-specific DNS Suffix  . : home
   Description . . . . . . . . . . . : Intel(R) Wi-Fi 6E AX211 160MHz
   Physical Address. . . . . . . . . : AA-BB-CC-DD-EE-FF
   DHCP Enabled. . . . . . . . . . . : Yes
   IPv6 Address. . . . . . . . . . . : 2001:db8::1234(Preferred)
   Link-local IPv6 Address . . . . . : fe80::1c2d:3e4f:5a6b:7c8d%12(Preferred)
   IPv4 Address. . . . . . . . . . . : 192.168.1.23(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : fe80::1%12
                                       192.168.1.1
   DHCP Server . . . . . . . . . . . : 192.168.1.1
   DNS Servers . . . . . . . . . . . : 192.168.1.1
                                       1.1.1.1
"""

DRIVERS = """
Interface name: Wi-Fi

    Driver                    : Intel(R) Wi-Fi 6E AX211 160MHz
    Vendor                    : Intel Corporation
    Provider                  : Intel
    Date                      : 6/14/2023
    Version                   : 22.230.0.8
    Radio types supported     : 802.11b 802.11g 802.11n 802.11a 802.11ac 802.11ax
    Authentication and cipher supported in infrastructure mode:
                                Open            None
                                WPA2-Personal   CCMP
                                WPA3-Personal   GCMP-256
    Number of supported bands : 3
                                2.4 GHz  [ 0 MHz - 0 MHz]
                                5 GHz    [ 0 MHz - 0 MHz]
                                6 GHz    [ 0 MHz - 0 MHz]
"""


def test_parse_networks() -> None:
    bss = parse_networks(NETWORKS)
    assert [b.bssid for b in bss] == ["50:c7:bf:11:22:30", "50:c7:bf:11:22:34", "02:aa:bb:cc:dd:ee",
                                      "00:18:0a:aa:00:01"]
    first = bss[0]
    assert first.ssid_bytes == b"HomeNet" and first.link_quality == 92 and first.rssi == quality_to_dbm(92) == -54
    assert first.hints["auth"] == "WPA2-Personal" and first.hints["channel"] == "36"
    assert first.hints["stations"] == "3" and first.ies is None
    assert bss[2].ssid_bytes == b""


def test_netsh_records_have_reduced_detail() -> None:
    db = default_database()
    recs = [build_record(b, db, source="netsh") for b in parse_networks(NETWORKS)]
    home5 = recs[0]
    assert home5.channel.primary == 36 and home5.channel.band.value == "5 GHz"
    assert home5.phy.generation == "Wi-Fi 6" and home5.security.mode == "WPA2-Personal"
    assert home5.bss_load is not None and home5.bss_load.station_count == 3
    assert home5.bss_load.channel_utilization_pct == 9.0
    assert home5.rates.basic_mbps == [6.0, 12.0, 24.0] and 54.0 in home5.rates.supported_mbps
    assert not home5.ie_available
    assert recs[1].channel.band.value == "2.4 GHz"
    hidden = recs[2]
    assert hidden.hidden and hidden.phy.generation == "Wi-Fi 7" and hidden.channel.band.value == "6 GHz"
    cafe = recs[3]
    assert cafe.channel.band.value == "5 GHz" and cafe.security.mode == "Open"


def test_parse_interfaces_and_connection() -> None:
    secs = parse_interfaces(INTERFACES)
    assert len(secs) == 1 and secs[0]["description"] == "Intel(R) Wi-Fi 6E AX211 160MHz"
    iface = InterfaceInfo(secs[0]["guid"], secs[0]["description"], secs[0]["state"])
    c = connection_from_section(secs[0], iface)
    assert (c.ssid, c.bssid, c.channel, c.rssi, c.signal_quality) == ("HomeNet", "50:c7:bf:11:22:34", 36, -48, 96)
    assert (c.rx_rate_mbps, c.tx_rate_mbps, c.auth, c.cipher) == (1201.0, 960.5, "WPA2-Personal", "CCMP")


def test_ipconfig() -> None:
    ip = ip_from_ipconfig(IPCONFIG, "Intel(R) Wi-Fi 6E AX211 160MHz")
    assert ip.adapter_name == "Wi-Fi"
    assert ip.ipv4 == ["192.168.1.23"]
    assert "2001:db8::1234" in ip.ipv6 and any(a.startswith("fe80::1c2d") for a in ip.ipv6)
    assert ip.gateway == ["fe80::1%12", "192.168.1.1"]
    assert ip.dns == ["192.168.1.1", "1.1.1.1"]
    assert ip.dhcp_server == "192.168.1.1" and ip.mac == "AA-BB-CC-DD-EE-FF"
    assert ip_from_ipconfig(IPCONFIG, "nope").adapter_name is None


def test_drivers() -> None:
    d = parse_drivers(DRIVERS)[0]
    assert d.name == "Intel(R) Wi-Fi 6E AX211 160MHz" and d.version == "22.230.0.8"
    assert "802.11ax" in d.radio_types and d.bands == ["2.4 GHz", "5 GHz", "6 GHz"]
    assert d.wpa3_supported is True
