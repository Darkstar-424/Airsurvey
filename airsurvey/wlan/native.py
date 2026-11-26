"""Native Wifi API scanner backend (ctypes)."""

from __future__ import annotations

import ctypes
import threading
import time
from ctypes import POINTER, byref, c_void_p, cast
from datetime import UTC, datetime
from typing import Any

from ..errors import AccessDeniedError, NoAdapterError, RadioOffError, ServiceError, WlanApiError
from ..models import AvailableNetwork, ConnectionInfo, InterfaceInfo, RawBss, ScanResult
from . import structs as s
from .api import WLAN_NOTIFICATION_CALLBACK, WlanApi, load
from .constants import (
    ACM_SCAN_COMPLETE,
    ACM_SCAN_FAIL,
    ACM_SCAN_LIST_REFRESH,
    AUTH_ALGORITHMS,
    CIPHER_ALGORITHMS,
    DOT11_BSS_TYPE_ANY,
    ERROR_ACCESS_DENIED,
    ERROR_BUSY,
    ERROR_NDIS_DOT11_POWER_STATE_INVALID,
    ERROR_SERVICE_NOT_ACTIVE,
    ERROR_SUCCESS,
    INTERFACE_STATES,
    OPCODE_CHANNEL_NUMBER,
    OPCODE_CURRENT_CONNECTION,
    OPCODE_RADIO_STATE,
    OPCODE_RSSI,
    PHY_TYPES,
    WLAN_AVAILABLE_NETWORK_CONNECTED,
    WLAN_AVAILABLE_NETWORK_HAS_PROFILE,
    WLAN_AVAILABLE_NETWORK_INCLUDE_ALL_MANUAL_HIDDEN_PROFILES,
    WLAN_NOTIFICATION_SOURCE_ACM,
    WLAN_NOTIFICATION_SOURCE_NONE,
)
from .location import check_location_access

ERROR_INVALID_STATE = 5023


def wstr(value: Any) -> str:
    """Convert a WCHAR array field to ``str`` (works with c_wchar or uint16 arrays)."""
    if isinstance(value, str):
        return value
    return "".join(chr(c) for c in value).split("\x00", 1)[0]


def mac(raw: Any) -> str:
    return ":".join(f"{b:02x}" for b in bytes(raw))


def entry_to_raw(entry: s.WLAN_BSS_ENTRY, entry_address: int) -> RawBss:
    """Copy one WLAN_BSS_ENTRY (and its IE blob) into a :class:`RawBss`."""
    ssid_len = min(int(entry.dot11Ssid.uSSIDLength), s.DOT11_SSID_MAX_LENGTH)
    ie_bytes = ctypes.string_at(entry_address + entry.ulIeOffset, entry.ulIeSize) if entry.ulIeSize else b""
    n_rates = min(int(entry.wlanRateSet.uRateSetLength) // 2, s.DOT11_RATE_SET_MAX_LENGTH)
    return RawBss(
        bssid=mac(entry.dot11Bssid), ssid_bytes=bytes(entry.dot11Ssid.ucSSID[:ssid_len]),
        rssi=int(entry.lRssi), link_quality=int(entry.uLinkQuality),
        center_freq_khz=int(entry.ulChCenterFrequency) or None, phy_id=int(entry.uPhyId),
        bss_type=int(entry.dot11BssType), phy_type=int(entry.dot11BssPhyType),
        in_reg_domain=bool(entry.bInRegDomain), beacon_period=int(entry.usBeaconPeriod),
        timestamp=int(entry.ullTimestamp), host_timestamp=int(entry.ullHostTimestamp),
        capability=int(entry.usCapabilityInformation),
        rates_raw=[int(x) for x in entry.wlanRateSet.usRateSet[:n_rates]], ies=ie_bytes,
    )


def decode_bss_list(list_address: int) -> list[RawBss]:
    """Decode a WLAN_BSS_LIST located at ``list_address`` (copying all data)."""
    header = s.WLAN_BSS_LIST.from_address(list_address)
    base = list_address + s.WLAN_BSS_LIST.wlanBssEntries.offset
    size = ctypes.sizeof(s.WLAN_BSS_ENTRY)
    out = []
    for i in range(int(header.dwNumberOfItems)):
        addr = base + i * size
        out.append(entry_to_raw(s.WLAN_BSS_ENTRY.from_address(addr), addr))
    return out


def decode_available_list(list_address: int) -> list[AvailableNetwork]:
    """Decode a WLAN_AVAILABLE_NETWORK_LIST located at ``list_address``."""
    header = s.WLAN_AVAILABLE_NETWORK_LIST.from_address(list_address)
    base = list_address + s.WLAN_AVAILABLE_NETWORK_LIST.Network.offset
    size = ctypes.sizeof(s.WLAN_AVAILABLE_NETWORK)
    out = []
    for i in range(int(header.dwNumberOfItems)):
        n = s.WLAN_AVAILABLE_NETWORK.from_address(base + i * size)
        ln = min(int(n.dot11Ssid.uSSIDLength), 32)
        out.append(AvailableNetwork(
            ssid=bytes(n.dot11Ssid.ucSSID[:ln]).decode("utf-8", "replace"), profile_name=wstr(n.strProfileName),
            bss_count=int(n.uNumberOfBssids), connectable=bool(n.bNetworkConnectable),
            signal_quality=int(n.wlanSignalQuality), security_enabled=bool(n.bSecurityEnabled),
            auth=AUTH_ALGORITHMS.get(int(n.dot11DefaultAuthAlgorithm), str(n.dot11DefaultAuthAlgorithm)),
            cipher=CIPHER_ALGORITHMS.get(int(n.dot11DefaultCipherAlgorithm), str(n.dot11DefaultCipherAlgorithm)),
            connected=bool(n.dwFlags & WLAN_AVAILABLE_NETWORK_CONNECTED),
            has_profile=bool(n.dwFlags & WLAN_AVAILABLE_NETWORK_HAS_PROFILE),
        ))
    return out


class NativeBackend:
    """Scanner backed by wlanapi.dll."""

    name = "native"

    def __init__(self, api: WlanApi | None = None) -> None:
        self.unavailable_fields: list[str] = []
        self.api = api or load()
        try:
            self.handle, self.version = self.api.open_handle()
        except WlanApiError as exc:
            if exc.code == ERROR_SERVICE_NOT_ACTIVE:
                raise ServiceError() from exc
            raise
        self._events: dict[str, threading.Event] = {}
        self._fail_reason: dict[str, int] = {}
        self._lock = threading.Lock()
        # Keep a reference: the callback must outlive the registration.
        self._callback = WLAN_NOTIFICATION_CALLBACK(self._on_notification)
        prev = s.DWORD()
        rc = self.api.dll.WlanRegisterNotification(self.handle, WLAN_NOTIFICATION_SOURCE_ACM, True,
                                                   self._callback, None, None, byref(prev))
        self.notifications = rc == ERROR_SUCCESS

    # -- notification callback (runs on a Windows thread-pool thread)
    def _event(self, guid: str) -> threading.Event:
        with self._lock:
            ev = self._events.get(guid.upper())
            if ev is None:
                ev = self._events[guid.upper()] = threading.Event()
            return ev

    def _on_notification(self, data: Any, _ctx: Any) -> None:
        try:
            d = data.contents
            if d.NotificationSource != WLAN_NOTIFICATION_SOURCE_ACM:
                return
            code = int(d.NotificationCode)
            if code not in (ACM_SCAN_COMPLETE, ACM_SCAN_FAIL, ACM_SCAN_LIST_REFRESH):
                return
            guid = str(d.InterfaceGuid)
            if code == ACM_SCAN_FAIL and d.pData and d.dwDataSize >= 4:
                self._fail_reason[guid.upper()] = int(cast(d.pData, POINTER(s.DWORD)).contents.value)
            self._event(guid).set()
        except Exception:  # noqa: BLE001 - never propagate into wlanapi
            return

    # -- queries
    def _query(self, guid: s.GUID, opcode: int) -> tuple[int, c_void_p, int]:
        size = s.DWORD()
        data = c_void_p()
        vtype = s.DWORD()
        rc = self.api.dll.WlanQueryInterface(self.handle, byref(guid), opcode, None, byref(size), byref(data),
                                             byref(vtype))
        return int(rc), data, int(size.value)

    def _radio_on(self, guid: s.GUID) -> bool | None:
        rc, data, _ = self._query(guid, OPCODE_RADIO_STATE)
        if rc != ERROR_SUCCESS:
            return None
        try:
            st = cast(data, POINTER(s.WLAN_RADIO_STATE)).contents
            phys = [st.PhyRadioState[i] for i in range(min(int(st.dwNumberOfPhys), s.WLAN_MAX_PHY_INDEX))]
            return any(p.dot11SoftwareRadioState == 1 and p.dot11HardwareRadioState == 1 for p in phys)
        finally:
            self.api.free(data)

    def _phys(self, guid: s.GUID) -> list[str]:
        ptr = POINTER(s.WLAN_INTERFACE_CAPABILITY)()
        if self.api.dll.WlanGetInterfaceCapability(self.handle, byref(guid), None, byref(ptr)) != ERROR_SUCCESS:
            return []
        try:
            cap = ptr.contents
            n = min(int(cap.dwNumberOfSupportedPhys), s.WLAN_MAX_PHY_INDEX)
            return list(dict.fromkeys(PHY_TYPES.get(int(cap.dot11PhyTypes[i]), "?") for i in range(n)))
        finally:
            self.api.free(ptr)

    def interfaces(self) -> list[InterfaceInfo]:
        """Enumerate Wi-Fi adapters."""
        ptr = POINTER(s.WLAN_INTERFACE_INFO_LIST)()
        self.api.check(self.api.dll.WlanEnumInterfaces(self.handle, None, byref(ptr)), "WlanEnumInterfaces")
        out: list[InterfaceInfo] = []
        try:
            lst = ptr.contents
            base = ctypes.addressof(lst) + s.WLAN_INTERFACE_INFO_LIST.InterfaceInfo.offset
            for i in range(int(lst.dwNumberOfItems)):
                info = s.WLAN_INTERFACE_INFO.from_address(base + i * ctypes.sizeof(s.WLAN_INTERFACE_INFO))
                out.append(InterfaceInfo(str(info.InterfaceGuid), wstr(info.strInterfaceDescription),
                                         INTERFACE_STATES.get(int(info.isState), str(info.isState))))
        finally:
            self.api.free(ptr)
        for iface in out:
            g = s.GUID.from_string(iface.guid)
            iface.supported_phys = self._phys(g)
            iface.radio_on = self._radio_on(g)
        return out

    def _pick(self, interface: InterfaceInfo | None) -> InterfaceInfo:
        if interface is not None:
            return interface
        ifaces = self.interfaces()
        if not ifaces:
            raise NoAdapterError("WlanEnumInterfaces returned no interfaces (adapter missing or disabled).")
        return ifaces[0]

    def _bss_list(self, guid: s.GUID) -> list[RawBss]:
        ptr = POINTER(s.WLAN_BSS_LIST)()
        rc = self.api.dll.WlanGetNetworkBssList(self.handle, byref(guid), None, DOT11_BSS_TYPE_ANY, False, None,
                                                byref(ptr))
        if rc == ERROR_ACCESS_DENIED:
            raise AccessDeniedError("WlanGetNetworkBssList returned ERROR_ACCESS_DENIED.")
        self.api.check(rc, "WlanGetNetworkBssList")
        try:
            return decode_bss_list(ctypes.addressof(ptr.contents))
        finally:
            self.api.free(ptr)

    def _available(self, guid: s.GUID) -> list[AvailableNetwork]:
        ptr = POINTER(s.WLAN_AVAILABLE_NETWORK_LIST)()
        rc = self.api.dll.WlanGetAvailableNetworkList(
            self.handle, byref(guid), WLAN_AVAILABLE_NETWORK_INCLUDE_ALL_MANUAL_HIDDEN_PROFILES, None, byref(ptr))
        if rc == ERROR_ACCESS_DENIED:
            raise AccessDeniedError("WlanGetAvailableNetworkList returned ERROR_ACCESS_DENIED.")
        if rc != ERROR_SUCCESS:
            return []
        try:
            return decode_available_list(ctypes.addressof(ptr.contents))
        finally:
            self.api.free(ptr)

    def scan(self, interface: InterfaceInfo | None = None, timeout: float = 6.0) -> ScanResult:
        """Trigger a scan, wait for ``scan_complete`` and return the BSS list."""
        iface = self._pick(interface)
        guid = s.GUID.from_string(iface.guid)
        if iface.radio_on is False or self._radio_on(guid) is False:
            raise RadioOffError(iface.description)
        warnings: list[str] = []
        ev = self._event(iface.guid)
        ev.clear()
        self._fail_reason.pop(iface.guid.upper(), None)
        rc = self.api.dll.WlanScan(self.handle, byref(guid), None, None, None)
        if rc == ERROR_ACCESS_DENIED:
            raise AccessDeniedError("WlanScan returned ERROR_ACCESS_DENIED.")
        if rc == ERROR_NDIS_DOT11_POWER_STATE_INVALID:
            raise RadioOffError(iface.description)
        if rc == ERROR_BUSY:
            warnings.append("Adapter busy; showing the most recent cached scan results")
        elif rc != ERROR_SUCCESS:
            warnings.append(f"WlanScan failed (code {rc}); showing cached results")
        elif self.notifications:
            if not ev.wait(timeout):
                warnings.append(f"Scan did not complete within {timeout:.0f}s; results may be partial")
        else:
            time.sleep(min(timeout, 4.0))
        reason = self._fail_reason.get(iface.guid.upper())
        if reason is not None:
            warnings.append(f"Scan failed (WLAN reason code {reason}); showing cached results")
        bss = self._bss_list(guid)
        networks = self._available(guid)
        if not bss:
            loc = check_location_access()
            if loc.denied:
                raise AccessDeniedError(loc.describe())
            warnings.append("Scan returned no networks. If networks are nearby, check location permission "
                            "(Settings > Privacy & security > Location).")
        elif all(not b.ies for b in bss):
            warnings.append("The driver returned no Information Elements; detail is limited to fixed fields")
        return ScanResult(datetime.now(UTC), iface, bss, networks, "native", warnings, [])

    def connection(self, interface: InterfaceInfo | None = None) -> ConnectionInfo | None:
        """Current association of ``interface`` (None when disconnected)."""
        from ..netinfo import driver_info, ip_info_for

        iface = self._pick(interface)
        guid = s.GUID.from_string(iface.guid)
        rc, data, _ = self._query(guid, OPCODE_CURRENT_CONNECTION)
        if rc in (ERROR_INVALID_STATE,) or rc != ERROR_SUCCESS:
            return ConnectionInfo(interface=iface, state=iface.state)
        try:
            a = cast(data, POINTER(s.WLAN_CONNECTION_ATTRIBUTES)).contents
            assoc, sec = a.wlanAssociationAttributes, a.wlanSecurityAttributes
            ln = min(int(assoc.dot11Ssid.uSSIDLength), 32)
            info = ConnectionInfo(
                interface=iface, state=INTERFACE_STATES.get(int(a.isState), str(a.isState)),
                ssid=bytes(assoc.dot11Ssid.ucSSID[:ln]).decode("utf-8", "replace"), bssid=mac(assoc.dot11Bssid),
                profile=wstr(a.strProfileName), signal_quality=int(assoc.wlanSignalQuality),
                rx_rate_mbps=int(assoc.ulRxRate) / 1000, tx_rate_mbps=int(assoc.ulTxRate) / 1000,
                phy=PHY_TYPES.get(int(assoc.dot11PhyType), str(assoc.dot11PhyType)),
                auth=AUTH_ALGORITHMS.get(int(sec.dot11AuthAlgorithm), str(sec.dot11AuthAlgorithm)),
                cipher=CIPHER_ALGORITHMS.get(int(sec.dot11CipherAlgorithm), str(sec.dot11CipherAlgorithm)),
                security_enabled=bool(sec.bSecurityEnabled), onex_enabled=bool(sec.bOneXEnabled),
            )
        finally:
            self.api.free(data)
        rc, data, _ = self._query(guid, OPCODE_CHANNEL_NUMBER)
        if rc == ERROR_SUCCESS:
            info.channel = int(cast(data, POINTER(s.ULONG)).contents.value)
            self.api.free(data)
        rc, data, _ = self._query(guid, OPCODE_RSSI)
        if rc == ERROR_SUCCESS:
            info.rssi = int(cast(data, POINTER(s.LONG)).contents.value)
            self.api.free(data)
        info.ip = ip_info_for(iface.description)
        info.driver = driver_info(iface.description)
        return info

    def close(self) -> None:
        """Unregister notifications and close the handle."""
        if getattr(self, "handle", None):
            prev = s.DWORD()
            self.api.dll.WlanRegisterNotification(self.handle, WLAN_NOTIFICATION_SOURCE_NONE, True,
                                                  WLAN_NOTIFICATION_CALLBACK(), None, None, byref(prev))
            self.api.close_handle(self.handle)
            self.handle = c_void_p()
