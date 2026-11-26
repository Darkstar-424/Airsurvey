"""Core data models shared by the scanner, analytics, storage, CLI and GUI."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime

from .ies.registry import InformationElement
from .radio import Band

# --- raw scanner output -------------------------------------------------------------


@dataclass(slots=True)
class RawBss:
    """One BSS entry exactly as the OS reported it (WLAN_BSS_ENTRY or netsh)."""

    bssid: str
    ssid_bytes: bytes
    rssi: int
    link_quality: int
    center_freq_khz: int | None
    phy_id: int = 0
    bss_type: int = 1
    phy_type: int = 0
    in_reg_domain: bool = True
    beacon_period: int | None = None
    timestamp: int | None = None
    host_timestamp: int | None = None
    capability: int | None = None
    rates_raw: list[int] = field(default_factory=list)
    ies: bytes | None = None
    hints: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class AvailableNetwork:
    """A WLAN_AVAILABLE_NETWORK entry (per-SSID view from Windows)."""

    ssid: str
    profile_name: str
    bss_count: int
    connectable: bool
    signal_quality: int
    security_enabled: bool
    auth: str
    cipher: str
    connected: bool
    has_profile: bool


@dataclass(slots=True)
class InterfaceInfo:
    """A Wi-Fi adapter."""

    guid: str
    description: str
    state: str
    supported_phys: list[str] = field(default_factory=list)
    radio_on: bool | None = None


@dataclass(slots=True)
class IpInfo:
    adapter_name: str | None = None
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    gateway: list[str] = field(default_factory=list)
    dns: list[str] = field(default_factory=list)
    mac: str | None = None
    dhcp_server: str | None = None


@dataclass(slots=True)
class DriverInfo:
    name: str | None = None
    vendor: str | None = None
    version: str | None = None
    date: str | None = None
    radio_types: list[str] = field(default_factory=list)
    wpa3_supported: bool | None = None
    bands: list[str] = field(default_factory=list)


@dataclass(slots=True)
class RoamEvent:
    timestamp: datetime
    from_bssid: str | None
    to_bssid: str | None
    ssid: str | None
    rssi: int | None


@dataclass(slots=True)
class ConnectionInfo:
    """The adapter's current association (WlanQueryInterface current_connection)."""

    interface: InterfaceInfo
    state: str
    ssid: str | None = None
    bssid: str | None = None
    profile: str | None = None
    channel: int | None = None
    rssi: int | None = None
    signal_quality: int | None = None
    rx_rate_mbps: float | None = None
    tx_rate_mbps: float | None = None
    phy: str | None = None
    auth: str | None = None
    cipher: str | None = None
    security_enabled: bool | None = None
    onex_enabled: bool | None = None
    ip: IpInfo = field(default_factory=IpInfo)
    driver: DriverInfo = field(default_factory=DriverInfo)
    roam_events: list[RoamEvent] = field(default_factory=list)


@dataclass(slots=True)
class ScanResult:
    """One scan pass returned by a backend."""

    timestamp: datetime
    interface: InterfaceInfo | None
    bss: list[RawBss]
    networks: list[AvailableNetwork] = field(default_factory=list)
    source: str = "native"
    warnings: list[str] = field(default_factory=list)
    unavailable_fields: list[str] = field(default_factory=list)


# --- decoded per-BSS record -------------------------------------------------------


@dataclass(slots=True)
class ChannelInfo:
    primary: int | None
    freq_mhz: int | None
    band: Band
    width_mhz: int = 20
    width_label: str = "20 MHz"
    secondary: str | None = None
    ccfs0: int | None = None
    ccfs1: int | None = None
    center_channel: int | None = None
    center_freq_mhz: int | None = None
    subchannels: list[int] = field(default_factory=list)
    dfs: bool = False
    psc: bool = False


@dataclass(slots=True)
class CapabilityBits:
    raw: int
    ess: bool
    ibss: bool
    privacy: bool
    short_preamble: bool
    spectrum_management: bool
    qos: bool
    short_slot_time: bool
    apsd: bool
    radio_measurement: bool
    delayed_block_ack: bool
    immediate_block_ack: bool


@dataclass(slots=True)
class WpsInfo:
    enabled: bool
    state: str | None = None
    configured: bool | None = None
    version: str | None = None
    ap_setup_locked: bool | None = None
    selected_registrar: bool | None = None
    device_name: str | None = None
    manufacturer: str | None = None
    model_name: str | None = None
    model_number: str | None = None
    serial_number: str | None = None
    primary_device_type: str | None = None
    uuid: str | None = None
    config_methods: list[str] = field(default_factory=list)


@dataclass(slots=True)
class SecurityInfo:
    mode: str
    short: str
    protocols: list[str] = field(default_factory=list)
    group_cipher: str | None = None
    pairwise_ciphers: list[str] = field(default_factory=list)
    akms: list[str] = field(default_factory=list)
    group_mgmt_cipher: str | None = None
    pmf: str = "unknown"
    transition_mode: bool = False
    wps: WpsInfo | None = None
    score: int = 0
    grade: str = "?"
    findings: list[str] = field(default_factory=list)


@dataclass(slots=True)
class RateInfo:
    supported_mbps: list[float] = field(default_factory=list)
    basic_mbps: list[float] = field(default_factory=list)
    max_legacy_mbps: float | None = None
    max_phy_rate_mbps: float | None = None
    max_rate_basis: str = ""
    streams: int | None = None


@dataclass(slots=True)
class PhyInfo:
    generation: str
    standards: list[str]
    phy_type: str
    ht: bool = False
    vht: bool = False
    he: bool = False
    eht: bool = False


@dataclass(slots=True)
class HtInfo:
    streams: int
    sgi_20: bool
    sgi_40: bool
    width_40: bool
    ldpc: bool
    greenfield: bool
    mcs: list[int]


@dataclass(slots=True)
class VhtInfo:
    streams: int
    max_mcs: int | None
    width_160: bool
    width_80p80: bool
    sgi_80: bool
    sgi_160: bool
    su_beamformer: bool
    mu_beamformer: bool


@dataclass(slots=True)
class HeInfo:
    streams: int
    max_mcs: int | None
    bss_color: int | None
    bss_color_disabled: bool | None
    twt_responder: bool
    twt_required: bool | None
    broadcast_twt: bool
    ofdma: bool
    ofdma_ra: bool
    su_beamformer: bool
    mu_beamformer: bool
    ul_mu_mimo: bool
    width_160: bool


@dataclass(slots=True)
class EhtInfo:
    streams: int
    max_mcs: int | None
    width_320: bool
    operating_width: int | None
    mlo: bool
    mld_mac: str | None
    link_id: int | None
    max_simultaneous_links: int | None
    disabled_subchannels: int | None


@dataclass(slots=True)
class RoamingInfo:
    k_802_11k: bool = False
    r_802_11r: bool = False
    v_802_11v: bool = False
    mobility_domain: str | None = None
    ft_over_ds: bool | None = None
    neighbor_report: bool = False


@dataclass(slots=True)
class InterworkingInfo:
    interworking: bool = False
    access_network: str | None = None
    internet: bool | None = None
    venue: str | None = None
    hessid: str | None = None
    roaming_consortium: list[str] = field(default_factory=list)
    hotspot20: bool = False
    hotspot20_release: int | None = None
    passpoint: bool = False


@dataclass(slots=True)
class BssLoadInfo:
    station_count: int
    channel_utilization_pct: float
    available_admission_capacity: int


@dataclass(slots=True)
class CountryInfo:
    code: str
    environment: str
    triplets: list[tuple[int, int, int]] = field(default_factory=list)


@dataclass(slots=True)
class PowerInfo:
    power_constraint_db: int | None = None
    tpc_tx_power_dbm: int | None = None
    tpc_link_margin_db: int | None = None


@dataclass(slots=True)
class WmmAcInfo:
    name: str
    aifsn: int
    cw_min: int
    cw_max: int
    txop_limit_us: int
    acm: bool


@dataclass(slots=True)
class WmmInfo:
    uapsd: bool
    access_categories: list[WmmAcInfo] = field(default_factory=list)


@dataclass(slots=True)
class VendorIeSummary:
    oui: str
    vendor: str
    vendor_type: int | None
    name: str
    detail: str | None = None


@dataclass(slots=True)
class BssStats:
    first_seen: datetime
    last_seen: datetime
    times_seen: int = 0
    rssi_min: int = 0
    rssi_max: int = 0
    rssi_sum: int = 0
    history: deque[tuple[float, int]] = field(default_factory=lambda: deque(maxlen=7200))

    @property
    def rssi_avg(self) -> float:
        return round(self.rssi_sum / self.times_seen, 1) if self.times_seen else 0.0

    def add(self, ts: datetime, rssi: int) -> None:
        """Record one sighting."""
        if self.times_seen == 0:
            self.rssi_min = self.rssi_max = rssi
        else:
            self.rssi_min = min(self.rssi_min, rssi)
            self.rssi_max = max(self.rssi_max, rssi)
        self.times_seen += 1
        self.rssi_sum += rssi
        self.last_seen = ts
        self.history.append((ts.timestamp(), rssi))


@dataclass(slots=True)
class BssRecord:
    """Everything AirSurvey knows about one BSSID."""

    bssid: str
    ssid: str
    hidden: bool
    vendor: str | None
    locally_administered: bool
    rssi: int
    link_quality: int
    channel: ChannelInfo
    phy: PhyInfo
    security: SecurityInfo
    rates: RateInfo
    stats: BssStats
    source: str = "native"
    beacon_interval_tu: int | None = None
    capability: CapabilityBits | None = None
    tsf_us: int | None = None
    uptime_s: float | None = None
    ht: HtInfo | None = None
    vht: VhtInfo | None = None
    he: HeInfo | None = None
    eht: EhtInfo | None = None
    roaming: RoamingInfo = field(default_factory=RoamingInfo)
    interworking: InterworkingInfo = field(default_factory=InterworkingInfo)
    bss_load: BssLoadInfo | None = None
    country: CountryInfo | None = None
    power: PowerInfo = field(default_factory=PowerInfo)
    wmm: WmmInfo | None = None
    vendor_ies: list[VendorIeSummary] = field(default_factory=list)
    ap_name: str | None = None
    elements: list[InformationElement] = field(default_factory=list)
    raw_ies: bytes = b""
    ie_available: bool = True
    in_reg_domain: bool = True
    distance_m: float | None = None
    ap_group: int | None = None
    system_group: int | None = None
    notes: list[str] = field(default_factory=list)

    @property
    def ssid_display(self) -> str:
        """SSID for display; hidden networks render as ``<Hidden>``."""
        return "<Hidden>" if self.hidden else self.ssid

    @property
    def band(self) -> Band:
        return self.channel.band
