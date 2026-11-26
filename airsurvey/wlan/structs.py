"""ctypes structure definitions matching the Windows SDK (wlanapi.h, windot11.h).

Fixed-width integer types are used (Windows ULONG/DWORD are 32-bit) so the
layouts are identical on every platform and their sizes can be unit-tested
anywhere. Default ctypes alignment equals MSVC natural alignment.
"""

from __future__ import annotations

import ctypes
from ctypes import c_int32, c_uint8, c_uint16, c_uint32, c_uint64, c_void_p, c_wchar

DWORD = c_uint32
ULONG = c_uint32
LONG = c_int32
BOOL = c_int32
BOOLEAN = c_uint8
USHORT = c_uint16
UCHAR = c_uint8
ULONGLONG = c_uint64
WCHAR = c_wchar if ctypes.sizeof(c_wchar) == 2 else c_uint16  # 2-byte on Windows

DOT11_SSID_MAX_LENGTH = 32
WLAN_MAX_NAME_LENGTH = 256
WLAN_MAX_PHY_TYPE_NUMBER = 8
WLAN_MAX_PHY_INDEX = 64
DOT11_RATE_SET_MAX_LENGTH = 126


class GUID(ctypes.Structure):
    _fields_ = [("Data1", c_uint32), ("Data2", c_uint16), ("Data3", c_uint16), ("Data4", c_uint8 * 8)]

    def __str__(self) -> str:
        d4 = bytes(self.Data4)
        return f"{{{self.Data1:08X}-{self.Data2:04X}-{self.Data3:04X}-{d4[:2].hex().upper()}-{d4[2:].hex().upper()}}}"

    @classmethod
    def from_string(cls, text: str) -> GUID:
        """Parse ``{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}``."""
        h = text.strip("{}").replace("-", "")
        g = cls()
        g.Data1 = int(h[0:8], 16)
        g.Data2 = int(h[8:12], 16)
        g.Data3 = int(h[12:16], 16)
        for i, b in enumerate(bytes.fromhex(h[16:32])):
            g.Data4[i] = b
        return g


class DOT11_SSID(ctypes.Structure):
    _fields_ = [("uSSIDLength", ULONG), ("ucSSID", UCHAR * DOT11_SSID_MAX_LENGTH)]


DOT11_MAC_ADDRESS = UCHAR * 6


class WLAN_INTERFACE_INFO(ctypes.Structure):
    _fields_ = [("InterfaceGuid", GUID),
                ("strInterfaceDescription", WCHAR * WLAN_MAX_NAME_LENGTH),
                ("isState", DWORD)]


class WLAN_INTERFACE_INFO_LIST(ctypes.Structure):
    _fields_ = [("dwNumberOfItems", DWORD), ("dwIndex", DWORD), ("InterfaceInfo", WLAN_INTERFACE_INFO * 1)]


class WLAN_RATE_SET(ctypes.Structure):
    _fields_ = [("uRateSetLength", ULONG), ("usRateSet", USHORT * DOT11_RATE_SET_MAX_LENGTH)]


class WLAN_BSS_ENTRY(ctypes.Structure):
    _fields_ = [
        ("dot11Ssid", DOT11_SSID),
        ("uPhyId", ULONG),
        ("dot11Bssid", DOT11_MAC_ADDRESS),
        ("dot11BssType", DWORD),
        ("dot11BssPhyType", DWORD),
        ("lRssi", LONG),
        ("uLinkQuality", ULONG),
        ("bInRegDomain", BOOLEAN),
        ("usBeaconPeriod", USHORT),
        ("ullTimestamp", ULONGLONG),
        ("ullHostTimestamp", ULONGLONG),
        ("usCapabilityInformation", USHORT),
        ("ulChCenterFrequency", ULONG),
        ("wlanRateSet", WLAN_RATE_SET),
        ("ulIeOffset", ULONG),
        ("ulIeSize", ULONG),
    ]


class WLAN_BSS_LIST(ctypes.Structure):
    _fields_ = [("dwTotalSize", DWORD), ("dwNumberOfItems", DWORD), ("wlanBssEntries", WLAN_BSS_ENTRY * 1)]


class WLAN_AVAILABLE_NETWORK(ctypes.Structure):
    _fields_ = [
        ("strProfileName", WCHAR * WLAN_MAX_NAME_LENGTH),
        ("dot11Ssid", DOT11_SSID),
        ("dot11BssType", DWORD),
        ("uNumberOfBssids", ULONG),
        ("bNetworkConnectable", BOOL),
        ("wlanNotConnectableReason", DWORD),
        ("uNumberOfPhyTypes", ULONG),
        ("dot11PhyTypes", DWORD * WLAN_MAX_PHY_TYPE_NUMBER),
        ("bMorePhyTypes", BOOL),
        ("wlanSignalQuality", ULONG),
        ("bSecurityEnabled", BOOL),
        ("dot11DefaultAuthAlgorithm", DWORD),
        ("dot11DefaultCipherAlgorithm", DWORD),
        ("dwFlags", DWORD),
        ("dwReserved", DWORD),
    ]


class WLAN_AVAILABLE_NETWORK_LIST(ctypes.Structure):
    _fields_ = [("dwNumberOfItems", DWORD), ("dwIndex", DWORD), ("Network", WLAN_AVAILABLE_NETWORK * 1)]


class WLAN_ASSOCIATION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("dot11Ssid", DOT11_SSID),
        ("dot11BssType", DWORD),
        ("dot11Bssid", DOT11_MAC_ADDRESS),
        ("dot11PhyType", DWORD),
        ("uDot11PhyIndex", ULONG),
        ("wlanSignalQuality", ULONG),
        ("ulRxRate", ULONG),
        ("ulTxRate", ULONG),
    ]


class WLAN_SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("bSecurityEnabled", BOOL), ("bOneXEnabled", BOOL),
                ("dot11AuthAlgorithm", DWORD), ("dot11CipherAlgorithm", DWORD)]


class WLAN_CONNECTION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("isState", DWORD),
        ("wlanConnectionMode", DWORD),
        ("strProfileName", WCHAR * WLAN_MAX_NAME_LENGTH),
        ("wlanAssociationAttributes", WLAN_ASSOCIATION_ATTRIBUTES),
        ("wlanSecurityAttributes", WLAN_SECURITY_ATTRIBUTES),
    ]


class WLAN_NOTIFICATION_DATA(ctypes.Structure):
    _fields_ = [("NotificationSource", DWORD), ("NotificationCode", DWORD), ("InterfaceGuid", GUID),
                ("dwDataSize", DWORD), ("pData", c_void_p)]


class WLAN_PHY_RADIO_STATE(ctypes.Structure):
    _fields_ = [("dwPhyIndex", DWORD), ("dot11SoftwareRadioState", DWORD), ("dot11HardwareRadioState", DWORD)]


class WLAN_RADIO_STATE(ctypes.Structure):
    _fields_ = [("dwNumberOfPhys", DWORD), ("PhyRadioState", WLAN_PHY_RADIO_STATE * WLAN_MAX_PHY_INDEX)]


class WLAN_INTERFACE_CAPABILITY(ctypes.Structure):
    _fields_ = [("interfaceType", DWORD), ("bDot11DSupported", BOOL), ("dwMaxDesiredSsidListSize", DWORD),
                ("dwMaxDesiredBssidListSize", DWORD), ("dwNumberOfSupportedPhys", DWORD),
                ("dot11PhyTypes", DWORD * WLAN_MAX_PHY_INDEX)]


#: Expected sizes on 64-bit Windows (verified against the SDK headers).
EXPECTED_SIZES_X64 = {
    "GUID": 16, "DOT11_SSID": 36, "WLAN_INTERFACE_INFO": 532, "WLAN_RATE_SET": 256,
    "WLAN_BSS_ENTRY": 360, "WLAN_AVAILABLE_NETWORK": 628, "WLAN_ASSOCIATION_ATTRIBUTES": 68,
    "WLAN_SECURITY_ATTRIBUTES": 16, "WLAN_CONNECTION_ATTRIBUTES": 604, "WLAN_RADIO_STATE": 772,
    "WLAN_INTERFACE_CAPABILITY": 276,
}
