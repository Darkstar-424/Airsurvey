"""IE parser tests against hand-assembled beacon fixtures."""

from __future__ import annotations

import pytest
from conftest import make_record
from fixtures import ALL, ENTERPRISE, LEGACY_WPS, OWE_HIDDEN, OWE_OPEN, WIFI6, WIFI7, WPA2_PSK, WPA3_TRANSITION

from airsurvey.ies import IESet, parse_ies
from airsurvey.ies.basic import (
    BssLoadIE,
    CountryIE,
    ExtendedCapabilitiesIE,
    MobilityDomainIE,
    ReducedNeighborReportIE,
    RmEnabledCapabilitiesIE,
    SupportedRatesIE,
)
from airsurvey.ies.he_eht import EhtCapabilitiesIE, EhtOperationIE, HeCapabilitiesIE, HeOperationIE, MultiLinkIE
from airsurvey.ies.ht_vht import HtCapabilitiesIE, HtOperationIE, VhtCapabilitiesIE, VhtOperationIE
from airsurvey.ies.interworking import Hotspot20IE, InterworkingIE, OweTransitionIE, RoamingConsortiumIE
from airsurvey.ies.security import RsnIE, WpaIE
from airsurvey.ies.vendor import CiscoApNameIE, CiscoVendorIE, WmmIE
from airsurvey.ies.wps import WpsIE


@pytest.mark.parametrize("name", sorted(ALL))
def test_every_fixture_parses_cleanly(name: str) -> None:
    blob = ALL[name][0]
    elements = parse_ies(blob)
    assert elements, name
    assert [e for e in elements if e.error] == []
    assert sum(2 + e.length for e in elements) == len(blob)
    assert b"".join(e.raw for e in elements) == blob


def test_wpa2_psk_elements() -> None:
    s = IESet(parse_ies(WPA2_PSK))
    rsn = s.first(RsnIE)
    assert rsn is not None
    assert rsn.version == 1
    assert rsn.group_cipher.name == "CCMP-128"
    assert rsn.pairwise_names == ["CCMP-128"]
    assert rsn.akm_names == ["PSK"]
    assert not rsn.mfp_capable and not rsn.mfp_required
    rates = s.all(SupportedRatesIE)
    allr = sorted(r.mbps for ie in rates for r in ie.rates)
    assert allr == [1.0, 2.0, 5.5, 6.0, 9.0, 11.0, 12.0, 18.0, 24.0, 36.0, 48.0, 54.0]
    assert sorted(r.mbps for r in rates[0].rates if r.basic) == [1.0, 2.0, 5.5, 11.0]
    country = s.first(CountryIE)
    assert country is not None and country.code == "US"
    assert (country.triplets[0].first_channel, country.triplets[0].num_channels,
            country.triplets[0].max_power_dbm) == (1, 11, 30)
    ht = s.first(HtCapabilitiesIE)
    assert ht is not None and ht.streams == 2 and ht.sgi_20 and ht.sgi_40 and ht.width_40
    assert ht.rx_mcs == list(range(16))
    op = s.first(HtOperationIE)
    assert op is not None and op.primary_channel == 6 and op.secondary_offset is None


def test_wmm_parameters() -> None:
    wmm = IESet(parse_ies(WPA2_PSK)).first(WmmIE)
    assert wmm is not None and wmm.subtype == "Parameter" and wmm.uapsd
    acs = {a.name: a for a in wmm.access_categories}
    assert (acs["AC_BE"].aifsn, acs["AC_BE"].cw_min, acs["AC_BE"].cw_max, acs["AC_BE"].txop_limit_us) == (3, 15, 1023, 0)
    assert (acs["AC_BK"].aifsn, acs["AC_BK"].cw_min) == (7, 15)
    assert (acs["AC_VI"].aifsn, acs["AC_VI"].cw_min, acs["AC_VI"].cw_max, acs["AC_VI"].txop_limit_us) == (2, 7, 15, 3008)
    assert (acs["AC_VO"].cw_min, acs["AC_VO"].cw_max, acs["AC_VO"].txop_limit_us) == (3, 7, 1504)


def test_wps_configured() -> None:
    wps = IESet(parse_ies(WPA2_PSK)).first(WpsIE)
    assert wps is not None
    assert wps.state == "Configured" and wps.configured is True
    assert wps.version == "2.0"  # Version2 from the WFA vendor extension overrides 1.0
    assert wps.ap_setup_locked is None
    assert (wps.manufacturer, wps.model_name, wps.model_number, wps.serial_number) == ("TP-Link", "Archer", "AX55",
                                                                                       "1234")
    assert wps.device_name == "Archer AX55"
    assert wps.primary_device_type == "Network Infrastructure / AP"
    assert wps.uuid == "00112233-4455-6677-8899-aabbccddeeff"
    assert wps.config_methods == ["Label", "Push Button"]
    assert wps.rf_bands == ["2.4 GHz"]


def test_wps_unconfigured_locked() -> None:
    wps = IESet(parse_ies(LEGACY_WPS)).first(WpsIE)
    assert wps is not None and wps.configured is False and wps.ap_setup_locked is True
    assert wps.device_name == "OldRouter1"


def test_wpa_vendor_ie() -> None:
    wpa = IESet(parse_ies(LEGACY_WPS)).first(WpaIE)
    assert wpa is not None
    assert wpa.group_cipher.name == "TKIP"
    assert wpa.pairwise_names == ["TKIP", "CCMP-128"]
    assert wpa.akm_names == ["PSK"]


def test_wpa3_transition_elements() -> None:
    s = IESet(parse_ies(WPA3_TRANSITION))
    rsn = s.first(RsnIE)
    assert rsn is not None and rsn.akm_names == ["PSK", "SAE"]
    assert rsn.mfp_capable and not rsn.mfp_required
    rm = s.first(RmEnabledCapabilitiesIE)
    assert rm is not None and rm.neighbor_report and rm.beacon_measurement
    md = s.first(MobilityDomainIE)
    assert md is not None and md.mdid == "3412" and md.ft_over_ds
    vht = s.first(VhtCapabilitiesIE)
    assert vht is not None
    assert vht.streams == 2 and vht.max_mcs == 9 and vht.sgi_80 and vht.su_beamformer and vht.mu_beamformer
    assert vht.max_mpdu_bytes == 11454
    vop = s.first(VhtOperationIE)
    assert vop is not None and (vop.channel_width_code, vop.ccfs0, vop.ccfs1) == (1, 42, 0)
    ext = s.first(ExtendedCapabilitiesIE)
    assert ext is not None and ext.bss_transition and 62 in ext.set_bits and not ext.interworking


def test_enterprise_and_passpoint() -> None:
    s = IESet(parse_ies(ENTERPRISE))
    rsn = s.first(RsnIE)
    assert rsn is not None and rsn.akm_names == ["802.1X", "FT-802.1X"]
    assert rsn.ptksa_replay_counters == 4 and rsn.gtksa_replay_counters == 4 and rsn.mfp_capable
    load = s.first(BssLoadIE)
    assert load is not None and (load.station_count, load.channel_utilization) == (12, 64)
    assert load.channel_utilization_pct == pytest.approx(25.1)
    assert load.available_admission_capacity == 26
    cisco = s.first(CiscoApNameIE)
    assert cisco is not None and cisco.ap_name == "AP-FLOOR2-EAST" and cisco.client_count == 5
    ccx = s.first(CiscoVendorIE)
    assert ccx is not None and ccx.ccx_version == 4
    iw = s.first(InterworkingIE)
    assert iw is not None and iw.access_network == "Chargeable public" and iw.internet
    assert iw.venue_group == "Business" and iw.hessid == "00:11:22:33:44:55"
    rc = s.first(RoamingConsortiumIE)
    assert rc is not None and rc.ois == ["506F9A", "001BC504BD"]
    hs = s.first(Hotspot20IE)
    assert hs is not None and hs.release == 3 and not hs.dgaf_disabled
    country = s.first(CountryIE)
    assert country is not None and [(t.first_channel, t.max_power_dbm) for t in country.triplets] == [(36, 17),
                                                                                                    (149, 30)]


def test_owe_transition_pair() -> None:
    o = IESet(parse_ies(OWE_OPEN)).first(OweTransitionIE)
    assert o is not None and o.bssid == "02:11:22:33:44:56" and o.ssid == "CafeWiFi-OWE"
    h = IESet(parse_ies(OWE_HIDDEN))
    rsn = h.first(RsnIE)
    assert rsn is not None and rsn.akm_names == ["OWE"] and rsn.mfp_required
    back = h.first(OweTransitionIE)
    assert back is not None and back.ssid == "CafeWiFi"


def test_he_elements() -> None:
    s = IESet(parse_ies(WIFI6))
    he = s.first(HeCapabilitiesIE)
    assert he is not None
    assert he.streams == 4 and he.max_mcs == 11
    assert he.twt_responder and he.broadcast_twt and not he.twt_requester
    assert he.width_40_80_5ghz and he.width_160_5ghz and not he.width_80p80_5ghz
    assert he.ldpc and he.su_beamformer and he.mu_beamformer and he.full_bw_ul_mu_mimo
    assert he.rx_mcs_160 is not None and he.rx_mcs_160[:4] == [11, 11, 11, 11]
    op = s.first(HeOperationIE)
    assert op is not None
    assert op.bss_color == 21 and not op.bss_color_disabled
    assert op.default_pe_duration == 4 and op.txop_rts_threshold == 1023 and op.six_ghz is None


def test_eht_elements() -> None:
    s = IESet(parse_ies(WIFI7))
    op = s.first(HeOperationIE)
    assert op is not None and op.six_ghz is not None
    assert (op.six_ghz.primary_channel, op.six_ghz.width_code, op.six_ghz.ccfs0, op.six_ghz.ccfs1) == (37, 3, 39, 47)
    assert op.bss_color == 42
    eop = s.first(EhtOperationIE)
    assert eop is not None and eop.width_mhz == 320 and (eop.ccfs0, eop.ccfs1) == (47, 31)
    ecap = s.first(EhtCapabilitiesIE)
    assert ecap is not None and ecap.width_320_6ghz and ecap.su_beamformer and ecap.streams == 2
    assert ecap.max_mcs == 13
    ml = s.first(MultiLinkIE)
    assert ml is not None
    assert (ml.type_name, ml.mld_mac, ml.link_id, ml.max_simultaneous_links, ml.per_sta_profiles) == (
        "Basic", "0a:1b:2c:3d:4e:5f", 1, 2, 1)
    rnr = s.first(ReducedNeighborReportIE)
    assert rnr is not None and len(rnr.neighbors) == 1
    n = rnr.neighbors[0]
    assert (n.operating_class, n.channel, n.bssid, n.short_ssid, n.same_ssid, n.colocated) == (
        115, 36, "0a:1b:2c:3d:4e:60", "a1b2c3d4", True, True)


# --- full record decode (builder) ---------------------------------------------------


def test_record_wpa2_psk() -> None:
    r = make_record(WPA2_PSK, 2437000, 0x0411)
    assert r.ssid == "HomeNet" and not r.hidden
    assert (r.channel.primary, r.channel.band.value, r.channel.width_mhz) == (6, "2.4 GHz", 20)
    assert r.phy.generation == "Wi-Fi 4" and r.phy.standards == ["b", "g", "n"]
    assert r.security.mode == "WPA2-Personal" and r.security.pmf == "disabled"
    assert r.security.wps is not None and r.security.wps.enabled
    assert any("WPS enabled: brute-forceable PIN risk" in f for f in r.security.findings)
    assert r.security.grade == "C"
    assert r.rates.max_phy_rate_mbps == pytest.approx(144.4)
    assert r.capability is not None and r.capability.ess and r.capability.privacy and r.capability.short_slot_time
    assert r.uptime_s == pytest.approx(3 * 86400)
    assert r.country is not None and r.country.code == "US"


def test_record_wpa3_transition() -> None:
    r = make_record(WPA3_TRANSITION, 5180000, 0x0411)
    assert r.security.mode == "WPA2/WPA3-Personal (transition)"
    assert r.security.protocols == ["WPA2", "WPA3"] and r.security.transition_mode
    assert r.security.pmf == "capable" and r.security.grade == "A"
    assert (r.channel.width_mhz, r.channel.center_channel, r.channel.subchannels) == (80, 42, [36, 40, 44, 48])
    assert r.channel.center_freq_mhz == 5210
    assert r.phy.generation == "Wi-Fi 5"
    assert r.rates.max_phy_rate_mbps == pytest.approx(866.7)
    assert r.roaming.k_802_11k and r.roaming.r_802_11r and r.roaming.v_802_11v
    assert r.roaming.mobility_domain == "3412"


def test_record_enterprise() -> None:
    r = make_record(ENTERPRISE, 5745000, 0x0411)
    assert r.security.mode == "WPA2-Enterprise" and r.security.grade == "A"
    assert r.ap_name == "AP-FLOOR2-EAST"
    assert r.bss_load is not None and r.bss_load.station_count == 12
    assert r.interworking.hotspot20 and r.interworking.passpoint and r.interworking.hotspot20_release == 3
    assert r.roaming.r_802_11r
    assert any(v.vendor.startswith("Cisco") for v in r.vendor_ies)
    assert any(v.vendor == "Wi-Fi Alliance" for v in r.vendor_ies)


def test_record_owe() -> None:
    open_bss = make_record(OWE_OPEN, 5220000, 0x0401)
    assert open_bss.security.mode == "Open (OWE transition)" and open_bss.security.grade == "F"
    hidden = make_record(OWE_HIDDEN, 5220000, 0x0411)
    assert hidden.hidden and hidden.ssid_display == "<Hidden>"
    assert hidden.security.mode == "OWE (Enhanced Open)" and hidden.security.pmf == "required"
    assert hidden.security.protocols == ["OWE"]


def test_record_legacy_wps() -> None:
    r = make_record(LEGACY_WPS, 2412000, 0x0411)
    assert r.security.mode == "WPA/WPA2-Personal"
    assert r.security.grade == "F"
    texts = " ".join(r.security.findings)
    assert "TKIP" in texts and "WPS unconfigured" in texts and "PMF" in texts
    assert r.phy.generation == "802.11b"


def test_record_wifi6() -> None:
    r = make_record(WIFI6, 5500000, 0x0411)
    assert r.phy.generation == "Wi-Fi 6"
    assert (r.channel.width_mhz, r.channel.center_channel) == (160, 114)
    assert r.channel.subchannels == list(range(100, 129, 4)) and r.channel.dfs
    assert r.he is not None and r.he.bss_color == 21 and r.he.streams == 4 and r.he.twt_responder
    assert r.rates.max_phy_rate_mbps == pytest.approx(4803.9)
    assert r.security.mode == "WPA3-Personal"


def test_record_wifi7() -> None:
    r = make_record(WIFI7, 6135000, 0x0411)
    assert r.phy.generation == "Wi-Fi 7"
    assert r.channel.band.value == "6 GHz" and r.channel.primary == 37 and r.channel.psc
    assert (r.channel.width_mhz, r.channel.center_channel) == (320, 31)
    assert r.channel.subchannels == list(range(1, 62, 4))
    assert r.eht is not None and r.eht.mlo and r.eht.mld_mac == "0a:1b:2c:3d:4e:5f" and r.eht.width_320
    assert r.rates.max_phy_rate_mbps == pytest.approx(5764.7)
    assert "GCMP-256" in r.security.pairwise_ciphers and "SAE-EXT-KEY" in r.security.akms
    assert r.security.grade == "A"


def test_record_without_ies_uses_fixed_fields() -> None:
    from airsurvey.builder import build_record
    from airsurvey.models import RawBss
    from airsurvey.oui import default_database

    raw = RawBss("00:00:0c:00:00:01", b"Plain", -60, 80, 2462000, phy_type=7, capability=0x0411, ies=b"",
                 rates_raw=[0x8002, 0x8004, 0x0016, 0x006C])
    r = build_record(raw, default_database())
    assert r.channel.primary == 11
    assert r.rates.supported_mbps == [1.0, 2.0, 11.0, 54.0] and r.rates.basic_mbps == [1.0, 2.0]
    assert r.phy.generation == "Wi-Fi 4"
    assert r.security.mode == "WEP"  # privacy bit without RSN/WPA
    assert not r.ie_available and any("no Information Elements" in n for n in r.notes)
