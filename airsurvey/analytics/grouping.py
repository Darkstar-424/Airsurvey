"""Group BSSIDs into physical APs and multi-AP (mesh/enterprise) systems."""

from __future__ import annotations

from collections import defaultdict

from ..models import BssRecord
from .types import MultiApSystem, PhysicalAp

#: Max distance between the lower 40 bits of two BSSIDs on the same radio chassis.
MAC_PROXIMITY = 0x40


def _mac_int(mac: str) -> int:
    return int(mac.replace(":", ""), 16)


def same_physical_ap(a: str, b: str) -> bool:
    """Heuristic: BSSIDs from one AP share all but the low bits, possibly with LA/index bits in octet 1.

    Vendors derive virtual BSSIDs either by incrementing the last octet(s) or by
    setting the locally-administered bit (and index bits) in the first octet.
    """
    if a == b:
        return True
    ia, ib = _mac_int(a), _mac_int(b)
    first_a, first_b = ia >> 40, ib >> 40
    low_a, low_b = ia & 0xFFFFFFFFFF, ib & 0xFFFFFFFFFF
    if (first_a & 0xF1) != (first_b & 0xF1):
        return False
    if first_a == first_b:
        return abs(low_a - low_b) <= MAC_PROXIMITY
    return abs(low_a - low_b) <= 0x0F


class _UnionFind:
    def __init__(self, n: int) -> None:
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)


def group_physical_aps(records: list[BssRecord]) -> list[PhysicalAp]:
    """Cluster BSSIDs into physical APs; sets ``record.ap_group``.

    Signals used: MAC proximity, a shared EHT MLD address, and OWE-transition
    cross references (the open and OWE BSS of one radio point at each other).
    """
    n = len(records)
    uf = _UnionFind(n)
    index = {r.bssid: i for i, r in enumerate(records)}
    by_prefix: dict[str, list[int]] = defaultdict(list)
    for i, r in enumerate(records):
        by_prefix[r.bssid[3:11]].append(i)
    for idxs in by_prefix.values():
        for x in range(len(idxs)):
            for y in range(x + 1, len(idxs)):
                if same_physical_ap(records[idxs[x]].bssid, records[idxs[y]].bssid):
                    uf.union(idxs[x], idxs[y])
    mld: dict[str, int] = {}
    for i, r in enumerate(records):
        if r.eht and r.eht.mld_mac:
            if r.eht.mld_mac in mld:
                uf.union(i, mld[r.eht.mld_mac])
            else:
                mld[r.eht.mld_mac] = i
        for ie in r.elements:
            body = ie.body
            peer = getattr(body, "bssid", None) if ie.oui == "50:6F:9A" and ie.vendor_type == 0x1C else None
            if isinstance(peer, str) and peer in index:
                uf.union(i, index[peer])
    clusters: dict[int, list[int]] = defaultdict(list)
    for i in range(n):
        clusters[uf.find(i)].append(i)
    out: list[PhysicalAp] = []
    for gid, (_, members) in enumerate(sorted(clusters.items(), key=lambda kv: records[kv[1][0]].bssid), 1):
        recs = [records[i] for i in members]
        for r in recs:
            r.ap_group = gid
        vendors = [r.vendor for r in recs if r.vendor]
        out.append(PhysicalAp(
            gid, sorted(r.bssid for r in recs), vendors[0] if vendors else None,
            sorted({r.ssid_display for r in recs}), sorted({str(r.band) for r in recs}),
            next((r.ap_name for r in recs if r.ap_name), None),
        ))
    return out


def group_systems(records: list[BssRecord], aps: list[PhysicalAp]) -> list[MultiApSystem]:
    """Find mesh / multi-AP systems: same SSID + same vendor + roaming IEs across ≥2 physical APs.

    Sets ``record.system_group``.
    """
    vendor_of = {ap.group_id: ap.vendor for ap in aps}
    buckets: dict[tuple[str, str | None, str | None], list[BssRecord]] = defaultdict(list)
    for r in records:
        if r.hidden or r.ap_group is None:
            continue
        roaming = r.roaming.k_802_11k or r.roaming.r_802_11r or r.roaming.v_802_11v
        if not roaming:
            continue
        buckets[(r.ssid, vendor_of.get(r.ap_group), r.roaming.mobility_domain)].append(r)
    out: list[MultiApSystem] = []
    sid = 0
    for (ssid, vendor, _mdid), recs in sorted(buckets.items(), key=lambda kv: kv[0][0]):
        groups = sorted({r.ap_group for r in recs if r.ap_group is not None})
        if len(groups) < 2:
            continue
        sid += 1
        feats = []
        if any(r.roaming.k_802_11k for r in recs):
            feats.append("802.11k")
        if any(r.roaming.r_802_11r for r in recs):
            feats.append("802.11r")
        if any(r.roaming.v_802_11v for r in recs):
            feats.append("802.11v")
        for r in recs:
            r.system_group = sid
        out.append(MultiApSystem(sid, ssid, vendor, groups, sorted(r.bssid for r in recs), feats))
    return out
