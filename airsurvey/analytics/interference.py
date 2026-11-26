"""Co-channel / adjacent-channel interference and rogue (evil-twin) heuristics."""

from __future__ import annotations

from collections import Counter, defaultdict

from ..models import BssRecord
from ..radio import NON_OVERLAPPING_24, Band
from .types import Finding

STRONG_RSSI = -75
FAMILIES = {"Open": "open", "Open (OWE transition)": "open", "WEP": "wep", "OWE (Enhanced Open)": "owe"}


def _family(mode: str) -> str:
    if mode in FAMILIES:
        return FAMILIES[mode]
    if "Enterprise" in mode:
        return "enterprise"
    if "Personal" in mode or mode.startswith("WPA"):
        return "personal"
    return "unknown"


def interference_findings(records: list[BssRecord]) -> list[Finding]:
    """Channel-plan problems visible from the scan."""
    out: list[Finding] = []
    r24 = [r for r in records if r.band is Band.GHZ_2_4 and r.channel.primary]
    off = [r for r in r24 if r.channel.primary not in NON_OVERLAPPING_24 | {14}]
    for r in off:
        p = r.channel.primary or 0
        victims = sorted({x.ssid_display for x in r24 if x is not r and x.channel.primary
                          and 0 < abs(x.channel.primary - p) < 5})
        out.append(Finding("warning", "adjacent-channel",
                           f"{r.ssid_display} ({r.bssid}) uses 2.4 GHz channel {p}, outside 1/6/11: it overlaps "
                           f"channels {max(1, p - 4)}–{min(13, p + 4)}"
                           + (f" and interferes with {', '.join(victims[:5])}" if victims else ""), [r.bssid]))
    for r in r24:
        if r.channel.width_mhz >= 40:
            out.append(Finding("warning", "wide-2.4",
                               f"{r.ssid_display} ({r.bssid}) uses 40 MHz on 2.4 GHz "
                               f"(channels {', '.join(map(str, r.channel.subchannels))}); this occupies most of the "
                               "band", [r.bssid]))
    by_ch: dict[tuple[Band, int], list[BssRecord]] = defaultdict(list)
    for r in records:
        if r.channel.primary and r.rssi >= STRONG_RSSI - 5:
            by_ch[(r.band, r.channel.primary)].append(r)
    for (band, ch), recs in sorted(by_ch.items(), key=lambda kv: (str(kv[0][0]), kv[0][1])):
        aps = {r.ap_group or r.bssid for r in recs}
        if len(aps) >= 3:
            out.append(Finding("warning", "co-channel",
                               f"{len(aps)} access points share {band} channel {ch} at > {STRONG_RSSI - 5} dBm; "
                               "they must take turns transmitting (co-channel contention)",
                               [r.bssid for r in recs]))
    strong24 = [r for r in r24 if r.rssi >= STRONG_RSSI + 5]
    seen: set[tuple[str, str]] = set()
    for a in strong24:
        for b in strong24:
            pa, pb = a.channel.primary or 0, b.channel.primary or 0
            if a.bssid < b.bssid and 0 < abs(pa - pb) < 5 and (a.ap_group != b.ap_group or a.ap_group is None):
                key = (a.bssid, b.bssid)
                if key not in seen:
                    seen.add(key)
                    out.append(Finding("warning", "adjacent-channel",
                                       f"Strong overlapping 2.4 GHz signals: {a.ssid_display} (ch {pa}, {a.rssi} dBm) "
                                       f"and {b.ssid_display} (ch {pb}, {b.rssi} dBm)", [a.bssid, b.bssid]))
    he = [r for r in records if r.he and r.he.bss_color is not None and not r.he.bss_color_disabled]
    colors: dict[tuple[Band, int], list[BssRecord]] = defaultdict(list)
    for r in he:
        colors[(r.band, r.he.bss_color or 0)].append(r)  # type: ignore[union-attr]
    for (band, color), recs in colors.items():
        groups = {r.ap_group for r in recs}
        if len(groups) < 2:
            continue
        overlapping = [r for r in recs if any(set(r.channel.subchannels) & set(o.channel.subchannels)
                                              for o in recs if o.ap_group != r.ap_group)]
        if overlapping:
            out.append(Finding("info", "bss-color",
                               f"BSS color {color} is used by {len(groups)} overlapping APs on {band}; "
                               "spatial reuse is less effective", [r.bssid for r in overlapping]))
    dfs = [r for r in records if r.channel.dfs]
    if dfs:
        out.append(Finding("info", "dfs", f"{len(dfs)} BSS(s) use DFS channels; they must vacate on radar "
                                          "detection (brief outages possible)", [r.bssid for r in dfs]))
    return out


def rogue_findings(records: list[BssRecord]) -> list[Finding]:
    """Evil-twin / rogue AP heuristics within each ESS (same SSID)."""
    out: list[Finding] = []
    ess: dict[str, list[BssRecord]] = defaultdict(list)
    for r in records:
        if not r.hidden:
            ess[r.ssid].append(r)
    for ssid, recs in sorted(ess.items()):
        if len(recs) < 2:
            continue
        fams = Counter(_family(r.security.mode) for r in recs)
        if len(fams) > 1:
            if set(fams) <= {"open", "owe"}:
                pass
            else:
                majority, _ = fams.most_common(1)[0]
                for r in recs:
                    fam = _family(r.security.mode)
                    if fam == majority:
                        continue
                    severe = fam in ("open", "wep") and majority not in ("open", "wep")
                    out.append(Finding(
                        "critical" if severe else "warning", "evil-twin",
                        f"'{ssid}': {r.bssid} advertises {r.security.mode} while most BSSIDs use "
                        f"{majority} security" + (" — possible evil twin / captive-portal phishing AP"
                                                   if severe else ""), [r.bssid]))
        modes = Counter(r.security.mode for r in recs)
        if len(modes) > 1 and len(fams) == 1:
            out.append(Finding("info", "security-mismatch",
                               f"'{ssid}' BSSIDs differ in security configuration: "
                               + ", ".join(f"{m} ×{c}" for m, c in modes.items()), [r.bssid for r in recs]))
        if len(recs) >= 3:
            vendors = Counter(r.vendor for r in recs if r.vendor and not r.locally_administered)
            if vendors:
                top, cnt = vendors.most_common(1)[0]
                if cnt * 3 >= 2 * len(recs):
                    for r in recs:
                        if r.vendor and r.vendor != top and not r.locally_administered:
                            out.append(Finding("warning", "unexpected-vendor",
                                               f"'{ssid}': {r.bssid} is from {r.vendor}, unlike the rest of the "
                                               f"ESS ({top})", [r.bssid]))
            chans = Counter(r.channel.primary for r in recs if r.band is Band.GHZ_2_4)
            plan = {c for c in chans if c in NON_OVERLAPPING_24}
            if sum(chans.values()) >= 3 and plan and sum(chans[c] for c in plan) >= 2:
                for r in recs:
                    if r.band is Band.GHZ_2_4 and r.channel.primary not in plan:
                        out.append(Finding("info", "unusual-channel",
                                           f"'{ssid}': {r.bssid} on channel {r.channel.primary} breaks the ESS's "
                                           f"channel plan ({', '.join(map(str, sorted(plan)))})", [r.bssid]))
    return out
