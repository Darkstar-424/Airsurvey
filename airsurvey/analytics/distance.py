"""Rough distance estimate from RSSI (log-distance path-loss model)."""

from __future__ import annotations

import math


def estimate_distance_m(rssi_dbm: int, freq_mhz: int, tx_power_dbm: float = 20.0,
                        path_loss_exponent: float = 3.0) -> float:
    """Estimate distance in metres. **An estimate only** — walls, antennas and EIRP vary widely.

    Model: ``PL(d) = PL(1 m) + 10·n·log10(d)`` with ``PL(1 m)`` the free-space loss
    at 1 m (``20·log10(f_MHz) − 27.55``), so ``d = 10^((Ptx − RSSI − PL(1 m)) / (10·n))``.
    Typical ``n``: 2 (open space), 2.7–3.5 (home/office), 4–6 (dense walls).
    """
    if freq_mhz <= 0 or path_loss_exponent <= 0:
        raise ValueError("freq_mhz and path_loss_exponent must be positive")
    pl_1m = 20 * math.log10(freq_mhz) - 27.55
    exponent = (tx_power_dbm - rssi_dbm - pl_1m) / (10 * path_loss_exponent)
    return round(max(0.5, 10 ** exponent), 1)
