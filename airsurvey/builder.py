"""Turn a :class:`RawBss` into a fully decoded :class:`BssRecord`."""

from __future__ import annotations

import contextlib
from datetime import UTC, datetime

from .ies import IESet, parse_ies
from .ies.basic import (
    BssLoadIE,
    CountryIE,
    DsParamIE,
    ExtendedCapabilitiesIE,
    MobilityDomainIE,
    PowerConstraintIE,
    RmEnabledCapabilitiesIE,
    SsidIE,
    SupportedRatesIE,
    TpcReportIE,
)
from .ies.he_eht import EhtCapabilitiesIE, EhtOperationIE, HeCapabilitiesIE, HeOperationIE, MultiLinkIE
from .ies.ht_vht import HtCapabilitiesIE, HtOperationIE, VhtCapabilitiesIE, VhtOperationIE
from .ies.interworking import Hotspot20IE, InterworkingIE, OweTransitionIE, RoamingConsortiumIE
from .ies.registry import KNOWN_VENDOR_OUIS
from .ies.security import RsnIE, WpaIE
from .ies.util import bit, safe_text
from .ies.vendor import ArubaIE, CiscoApNameIE, CiscoVendorIE, GenericVendorIE, MikrotikIE, WmmIE
from .ies.wps import WpsIE
from .models import (
    BssLoadInfo,
    BssRecord,
    BssStats,
    CapabilityBits,
    ChannelInfo,
    CountryInfo,
    EhtInfo,
    HeInfo,
    HtInfo,
    InterworkingInfo,
    PhyInfo,
    PowerInfo,
    RateInfo,
    RawBss,
    RoamingInfo,
    VendorIeSummary,
    VhtInfo,
    WmmAcInfo,
    WmmInfo,
)
from .oui import OuiDatabase, is_locally_administered
from .radio import (
    PSC_6,
    Band,
    band_from_freq,
    channel_to_freq,
    default_center,
    freq_to_channel,
    is_dfs_channel,
    phy_rate_mbps,
    subchannels,
)
from .security import FT_AKMS, evaluate_from_hints, evaluate_security
from .wlan.constants import PHY_TYPES

#: TSF values beyond this are treated as bogus for uptime (≈ 5 years).
MAX_SANE_TSF_US = 5 * 365 * 86400 * 1_000_000


def capability_bits(cap: int) -> CapabilityBits:
    """Decode the 16-bit capability information field."""
    return CapabilityBits(cap, bit(cap, 0), bit(cap, 1), bit(cap, 4), bit(cap, 5), bit(cap, 8), bit(cap, 9),
                          bit(cap, 10), bit(cap, 11), bit(cap, 12), bit(cap, 14), bit(cap, 15))


def derive_channel(freq_mhz: int | None, ies: IESet, hint_channel: int | None = None,
                   hint_band: Band | None = None) -> ChannelInfo:
    """Work out primary channel, width and center segments from operation IEs."""
    band = band_from_freq(freq_mhz)
    if band is Band.UNKNOWN and hint_band is not None:
        band = hint_band
    ds = ies.first(DsParamIE)
    ht_op = ies.first(HtOperationIE)
    primary = freq_to_channel(freq_mhz) or hint_channel or (ds.channel if ds else None) or (
        ht_op.primary_channel if ht_op else None)
    if freq_mhz is None and primary is not None:
        freq_mhz = channel_to_freq(primary, band)
    width, label, secondary = 20, "20 MHz", None
    ccfs0 = ccfs1 = center = None
    above: bool | None = None
    if ht_op is not None and ht_op.secondary_offset and ht_op.sta_channel_width_any:
        width, label, secondary = 40, "40 MHz", ht_op.secondary_offset
        above = secondary == "above"
        if primary is not None:
            center = primary + 2 if above else primary - 2
    if band in (Band.GHZ_5, Band.GHZ_6) and primary is not None:
        vht = ies.first(VhtOperationIE)
        he = ies.first(HeOperationIE)
        code, c0, c1 = (vht.channel_width_code, vht.ccfs0, vht.ccfs1) if vht else (None, None, None)
        if code is None and he is not None and he.vht_width_code is not None:
            code, c0, c1 = he.vht_width_code, he.vht_ccfs0, he.vht_ccfs1
        if code is not None and c0 is not None and c1 is not None and code >= 1:
            ccfs0, ccfs1 = c0, c1
            if code == 1 and c1 == 0:
                width, label, center = 80, "80 MHz", c0
            elif code == 2 or (code == 1 and abs(c1 - c0) == 8):
                width, label = 160, "160 MHz"
                center = c1 if code == 1 else c0
            else:
                width, label, center = 160, "80+80 MHz", c0
        if band is Band.GHZ_6 and he is not None and he.six_ghz is not None:
            s = he.six_ghz
            ccfs0, ccfs1 = s.ccfs0, s.ccfs1
            if s.width_code == 3:
                if s.ccfs1 and abs(s.ccfs1 - s.ccfs0) == 8:
                    width, label, center = 160, "160 MHz", s.ccfs1
                else:
                    width, label, center = 160, "80+80 MHz", s.ccfs0
            else:
                width = {0: 20, 1: 40, 2: 80}[s.width_code]
                label, center = f"{width} MHz", s.ccfs0
        eht = ies.first(EhtOperationIE)
        if eht is not None and eht.width_mhz is not None and eht.width_mhz >= width:
            width, label = eht.width_mhz, f"{eht.width_mhz} MHz"
            ccfs0, ccfs1 = eht.ccfs0, eht.ccfs1
            center = eht.ccfs1 if width >= 160 and eht.ccfs1 else eht.ccfs0
    if band is Band.GHZ_2_4 and width > 40:
        width, label = 40, "40 MHz"
    if center is None and primary is not None and width > 20 and band is not Band.GHZ_2_4:
        center = default_center(primary, width, band)
    subs = subchannels(primary, 160 if label == "80+80 MHz" else width, band,
                       center if label != "80+80 MHz" else None, above)
    if label == "80+80 MHz" and primary is not None:
        subs = subchannels(primary, 80, band, ccfs0) + (subchannels(ccfs1, 80, band, ccfs1) if ccfs1 else [])
    return ChannelInfo(
        primary=primary, freq_mhz=freq_mhz, band=band, width_mhz=width, width_label=label, secondary=secondary,
        ccfs0=ccfs0, ccfs1=ccfs1, center_channel=center if width > 20 else primary,
        center_freq_mhz=channel_to_freq(center if width > 20 else primary, band),
        subchannels=subs, dfs=any(is_dfs_channel(c, band) for c in subs),
        psc=band is Band.GHZ_6 and primary in PSC_6,
    )


def _phy(ies: IESet, band: Band, rates: list[float], phy_type: int) -> PhyInfo:
    ht = ies.first(HtCapabilitiesIE) is not None
    vht = ies.first(VhtCapabilitiesIE) is not None
    he = ies.first(HeCapabilitiesIE) is not None
    eht = ies.first(EhtCapabilitiesIE) is not None or ies.first(EhtOperationIE) is not None
    if not (ht or vht or he or eht) and phy_type in (7, 8, 10, 11):
        ht, vht, he, eht = phy_type >= 7, phy_type == 8, phy_type == 10, phy_type == 11
    standards: list[str] = []
    if band is Band.GHZ_2_4:
        if not rates or any(r in (1.0, 2.0, 5.5, 11.0) for r in rates):
            standards.append("b")
        if any(r in (6.0, 9.0, 12.0, 18.0, 24.0, 36.0, 48.0, 54.0) for r in rates) or phy_type == 6:
            standards.append("g")
    elif band is Band.GHZ_5:
        standards.append("a")
    if ht and band is not Band.GHZ_6:
        standards.append("n")
    if vht and band is Band.GHZ_5:
        standards.append("ac")
    if he:
        standards.append("ax")
    if eht:
        standards.append("be")
    if eht:
        gen = "Wi-Fi 7"
    elif he:
        gen = "Wi-Fi 6E" if band is Band.GHZ_6 else "Wi-Fi 6"
    elif vht and band is Band.GHZ_5:
        gen = "Wi-Fi 5"
    elif ht:
        gen = "Wi-Fi 4"
    elif band is Band.GHZ_5:
        gen = "802.11a"
    elif "g" in standards:
        gen = "802.11g"
    else:
        gen = "802.11b"
    return PhyInfo(gen, standards, PHY_TYPES.get(phy_type, f"PHY {phy_type}"), ht, vht, he, eht)


def _max_rate(ies: IESet, ch: ChannelInfo, legacy_max: float | None) -> tuple[float | None, str, int | None]:
    width = ch.width_mhz
    eht = ies.first(EhtCapabilitiesIE)
    he = ies.first(HeCapabilitiesIE)
    vht = ies.first(VhtCapabilitiesIE)
    ht = ies.first(HtCapabilitiesIE)
    if eht is not None and (eht.streams or (he and he.streams)):
        nss = eht.streams or (he.streams if he else 1)
        mcs = eht.max_mcs or 11
        return phy_rate_mbps("eht", width, nss, mcs), f"EHT {nss}SS MCS{mcs} {width} MHz 0.8us GI", nss
    if he is not None and he.streams:
        mcs = he.max_mcs or 7
        return phy_rate_mbps("he", width, he.streams, mcs), f"HE {he.streams}SS MCS{mcs} {width} MHz 0.8us GI", \
            he.streams
    if vht is not None and vht.streams and ch.band is Band.GHZ_5:
        mcs = vht.max_mcs or 7
        sgi = vht.sgi_160 if width >= 160 else vht.sgi_80 if width == 80 else bool(ht and (ht.sgi_40 or ht.sgi_20))
        return phy_rate_mbps("vht", width, vht.streams, mcs, sgi), \
            f"VHT {vht.streams}SS MCS{mcs} {width} MHz {'SGI' if sgi else 'LGI'}", vht.streams
    if ht is not None and ht.streams:
        w = 40 if width >= 40 else 20
        sgi = ht.sgi_40 if w == 40 else ht.sgi_20
        return phy_rate_mbps("ht", w, ht.streams, 7, sgi), \
            f"HT {ht.streams}SS MCS{ht.streams * 8 - 1} {w} MHz {'SGI' if sgi else 'LGI'}", ht.streams
    return legacy_max, "Legacy rate set", 1 if legacy_max else None


def decode_ssid(raw: bytes) -> tuple[str, bool]:
    """Decode an SSID; returns (text, hidden)."""
    if not raw or all(b == 0 for b in raw):
        return "", True
    return safe_text(raw), False


def build_record(raw: RawBss, oui: OuiDatabase, *, source: str = "native",
                 now: datetime | None = None) -> BssRecord:
    """Decode a raw BSS entry (fixed fields + IEs) into a :class:`BssRecord`."""
    ts = now or datetime.now(UTC)
    elements = parse_ies(raw.ies) if raw.ies else []
    ies = IESet(elements)
    ssid_text, hidden = decode_ssid(raw.ssid_bytes)
    ssid_ie = ies.first(SsidIE)
    if hidden and ssid_ie is not None and not ssid_ie.hidden:
        ssid_text, hidden = ssid_ie.text, False
    freq = raw.center_freq_khz // 1000 if raw.center_freq_khz else None
    hint_band = {"2.4": Band.GHZ_2_4, "5": Band.GHZ_5, "6": Band.GHZ_6}.get(
        raw.hints.get("band", "").split()[0] if raw.hints.get("band") else "")
    hint_ch = int(raw.hints["channel"]) if raw.hints.get("channel", "").isdigit() else None
    if hint_band is None and hint_ch is not None and freq is None:
        # Pre-6E netsh output has no "Band" line: infer from the channel number.
        hint_band = Band.GHZ_2_4 if hint_ch <= 14 else Band.GHZ_5
    channel = derive_channel(freq, ies, hint_ch, hint_band)

    # rates: prefer IEs, else WLAN_RATE_SET, else netsh hints
    rate_ies = ies.all(SupportedRatesIE)
    supported: list[float] = []
    basic: list[float] = []
    if rate_ies:
        for rie in rate_ies:
            for r in rie.rates:
                supported.append(r.mbps)
                if r.basic:
                    basic.append(r.mbps)
    elif raw.rates_raw:
        for v in raw.rates_raw:
            mbps = (v & 0x7FFF) * 0.5
            supported.append(mbps)
            if v & 0x8000:
                basic.append(mbps)
    else:
        for key, target in (("rates_basic", basic), ("rates_other", supported)):
            for tok in raw.hints.get(key, "").split():
                with contextlib.suppress(ValueError):
                    target.append(float(tok))
        supported += basic
    supported = sorted(set(supported))
    basic = sorted(set(basic))
    legacy_max = max(supported) if supported else None
    phy = _phy(ies, channel.band, supported, raw.phy_type)
    if not elements and raw.hints.get("radio"):
        radio = raw.hints["radio"].lower()
        for std, gen in (("be", "Wi-Fi 7"), ("ax", "Wi-Fi 6"), ("ac", "Wi-Fi 5"), ("n", "Wi-Fi 4")):
            if radio.endswith(std):
                phy.generation = "Wi-Fi 6E" if gen == "Wi-Fi 6" and channel.band is Band.GHZ_6 else gen
                phy.standards = [radio.replace("802.11", "")]
                break
    max_rate, basis, streams = _max_rate(ies, channel, legacy_max)

    cap = capability_bits(raw.capability) if raw.capability is not None else None
    rsn, wpa = ies.first(RsnIE), ies.first(WpaIE)
    if raw.ies is None:
        security = evaluate_from_hints(raw.hints.get("auth"), raw.hints.get("cipher"))
    else:
        security = evaluate_security(rsn, wpa, cap.privacy if cap else None, ies.first(OweTransitionIE),
                                     ies.first(WpsIE))

    ht_caps, vht_caps = ies.first(HtCapabilitiesIE), ies.first(VhtCapabilitiesIE)
    he_caps, he_op = ies.first(HeCapabilitiesIE), ies.first(HeOperationIE)
    eht_caps, eht_op, ml = ies.first(EhtCapabilitiesIE), ies.first(EhtOperationIE), ies.first(MultiLinkIE)
    ht = HtInfo(ht_caps.streams, ht_caps.sgi_20, ht_caps.sgi_40, ht_caps.width_40, ht_caps.ldpc,
                ht_caps.greenfield, ht_caps.rx_mcs) if ht_caps else None
    vht = VhtInfo(vht_caps.streams, vht_caps.max_mcs, vht_caps.width_160, vht_caps.width_80p80, vht_caps.sgi_80,
                  vht_caps.sgi_160, vht_caps.su_beamformer, vht_caps.mu_beamformer) if vht_caps else None
    he = HeInfo(
        he_caps.streams, he_caps.max_mcs, he_op.bss_color if he_op else None,
        he_op.bss_color_disabled if he_op else None, he_caps.twt_responder, he_op.twt_required if he_op else None,
        he_caps.broadcast_twt, True, he_caps.ofdma_ra, he_caps.su_beamformer, he_caps.mu_beamformer,
        he_caps.full_bw_ul_mu_mimo or he_caps.partial_bw_ul_mu_mimo, he_caps.width_160_5ghz,
    ) if he_caps else None
    eht = EhtInfo(
        eht_caps.streams if eht_caps else 0, eht_caps.max_mcs if eht_caps else None,
        bool(eht_caps and eht_caps.width_320_6ghz), eht_op.width_mhz if eht_op else None, ml is not None,
        ml.mld_mac if ml else None, ml.link_id if ml else None, ml.max_simultaneous_links if ml else None,
        eht_op.disabled_subchannel_bitmap if eht_op else None,
    ) if (eht_caps or eht_op) else None

    ext = ies.first(ExtendedCapabilitiesIE)
    rm = ies.first(RmEnabledCapabilitiesIE)
    md = ies.first(MobilityDomainIE)
    ft = bool(rsn and set(rsn.akm_names) & FT_AKMS)
    roaming = RoamingInfo(rm is not None, md is not None or ft, bool(ext and ext.bss_transition),
                          md.mdid if md else None, md.ft_over_ds if md else None, bool(rm and rm.neighbor_report))
    iw, rc, hs = ies.first(InterworkingIE), ies.first(RoamingConsortiumIE), ies.first(Hotspot20IE)
    interworking = InterworkingInfo(
        interworking=iw is not None or bool(ext and ext.interworking),
        access_network=iw.access_network if iw else None, internet=iw.internet if iw else None,
        venue=f"{iw.venue_group} / {iw.venue_type}" if iw and iw.venue_group else None,
        hessid=iw.hessid if iw else None, roaming_consortium=rc.ois if rc else [],
        hotspot20=hs is not None, hotspot20_release=hs.release if hs else None,
        passpoint=hs is not None and iw is not None,
    )
    load = ies.first(BssLoadIE)
    bss_load = BssLoadInfo(load.station_count, load.channel_utilization_pct, load.available_admission_capacity) \
        if load else None
    if bss_load is None and raw.hints.get("stations", "").isdigit():
        util = raw.hints.get("utilization", "")
        pct = float(util.split("(")[1].split("%")[0]) if "(" in util and "%" in util else 0.0
        bss_load = BssLoadInfo(int(raw.hints["stations"]), pct, 0)
    c = ies.first(CountryIE)
    country = CountryInfo(c.code, c.environment, [(t.first_channel, t.num_channels, t.max_power_dbm)
                                                  for t in c.triplets]) if c else None
    pc, tpc = ies.first(PowerConstraintIE), ies.first(TpcReportIE)
    power = PowerInfo(pc.local_constraint_db if pc else None, tpc.tx_power_dbm if tpc else None,
                      tpc.link_margin_db if tpc else None)
    w = ies.first(WmmIE)
    wmm = WmmInfo(w.uapsd, [WmmAcInfo(a.name, a.aifsn, a.cw_min, a.cw_max, a.txop_limit_us, a.acm)
                            for a in w.access_categories]) if w else None

    vendor_ies: list[VendorIeSummary] = []
    ap_name: str | None = None
    for ie in elements:
        if ie.oui is None:
            if isinstance(ie.body, CiscoApNameIE) and ie.body.ap_name:
                ap_name = ap_name or ie.body.ap_name
            continue
        detail = None
        body = ie.body
        found: str | None = None
        if isinstance(body, MikrotikIE):
            found = body.radio_name
        elif isinstance(body, (ArubaIE, CiscoVendorIE)):
            found = body.ap_name
        if found:
            detail = f"AP name: {found}"
            ap_name = ap_name or found
        elif isinstance(body, CiscoVendorIE):
            detail = body.description + (f" v{body.ccx_version}" if body.ccx_version is not None else "")
        elif isinstance(body, GenericVendorIE):
            detail = body.note
        vname = ie.vendor_name or KNOWN_VENDOR_OUIS.get(ie.oui) or oui.lookup(ie.oui.replace(":", "")) or ie.oui
        vendor_ies.append(VendorIeSummary(ie.oui, vname, ie.vendor_type, ie.name, detail))

    tsf = raw.timestamp
    uptime = tsf / 1e6 if tsf and 0 < tsf < MAX_SANE_TSF_US else None
    la = is_locally_administered(raw.bssid)
    vendor_name = oui.lookup(raw.bssid)
    notes: list[str] = []
    if raw.ies is not None and not raw.ies:
        notes.append("Driver returned no Information Elements; only fixed fields are available")
    if la:
        notes.append("Locally administered BSSID (virtual/randomized MAC); vendor lookup not possible")
    if any(ie.error for ie in elements):
        notes.append("Some elements were malformed: " + "; ".join(
            f"{ie.label}: {ie.error}" for ie in elements if ie.error))
    return BssRecord(
        bssid=raw.bssid, ssid=ssid_text, hidden=hidden, vendor=vendor_name, locally_administered=la,
        rssi=raw.rssi, link_quality=raw.link_quality, channel=channel, phy=phy, security=security,
        rates=RateInfo(supported, basic, legacy_max, max_rate, basis, streams),
        stats=BssStats(first_seen=ts, last_seen=ts), source=source,
        beacon_interval_tu=raw.beacon_period, capability=cap, tsf_us=tsf, uptime_s=uptime,
        ht=ht, vht=vht, he=he, eht=eht, roaming=roaming, interworking=interworking, bss_load=bss_load,
        country=country, power=power, wmm=wmm, vendor_ies=vendor_ies, ap_name=ap_name, elements=elements,
        raw_ies=raw.ies or b"", ie_available=bool(raw.ies), in_reg_domain=raw.in_reg_domain, notes=notes,
    )
