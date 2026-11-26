"""Analytics result types."""

from __future__ import annotations

from dataclasses import dataclass, field

from ..radio import Band


@dataclass(slots=True)
class Finding:
    """An interference, rogue or configuration observation."""

    severity: str  # "info" | "warning" | "critical"
    category: str
    message: str
    bssids: list[str] = field(default_factory=list)


@dataclass(slots=True)
class PhysicalAp:
    group_id: int
    bssids: list[str]
    vendor: str | None
    ssids: list[str]
    bands: list[str]
    ap_name: str | None


@dataclass(slots=True)
class MultiApSystem:
    system_id: int
    ssid: str
    vendor: str | None
    ap_groups: list[int]
    bssids: list[str]
    roaming: list[str]


@dataclass(slots=True)
class ChannelScore:
    band: Band
    channel: int
    score: float
    ap_count: int
    overlapping: int
    strongest_rssi: int | None
    utilization_pct: float | None
    dfs: bool
    recommended_candidate: bool


@dataclass(slots=True)
class Summary:
    total_bss: int
    total_ssids: int
    hidden: int
    by_band: dict[str, int]
    by_security: dict[str, int]
    by_generation: dict[str, int]
    by_grade: dict[str, int]
    by_vendor: dict[str, int]
    most_congested: list[tuple[str, int, float]]
    weakest_security: list[tuple[str, str, str, str]]


@dataclass(slots=True)
class AnalyticsSettings:
    tx_power_dbm: float = 20.0
    path_loss_exponent: float = 3.0
    use_advertised_tx_power: bool = True


@dataclass(slots=True)
class AnalyticsReport:
    physical_aps: list[PhysicalAp]
    systems: list[MultiApSystem]
    channel_scores: dict[Band, list[ChannelScore]]
    best_channels: dict[Band, ChannelScore | None]
    interference: list[Finding]
    rogue: list[Finding]
    summary: Summary
