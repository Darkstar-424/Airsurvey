"""Native Wifi API enumerations and constants (wlanapi.h / windot11.h). Platform-independent."""

from __future__ import annotations

WLAN_CLIENT_VERSION_2 = 2

ERROR_SUCCESS = 0
ERROR_ACCESS_DENIED = 5
ERROR_INVALID_HANDLE = 6
ERROR_NOT_ENOUGH_MEMORY = 8
ERROR_NOT_SUPPORTED = 50
ERROR_INVALID_PARAMETER = 87
ERROR_BUSY = 170
ERROR_SERVICE_NOT_ACTIVE = 1062
ERROR_NOT_FOUND = 1168
ERROR_NDIS_DOT11_POWER_STATE_INVALID = 0x80342002

ERROR_TEXT = {
    ERROR_ACCESS_DENIED: "Access denied (Windows location permission is required for Wi-Fi scanning)",
    ERROR_INVALID_HANDLE: "Invalid WLAN handle",
    ERROR_NOT_ENOUGH_MEMORY: "Not enough memory",
    ERROR_NOT_SUPPORTED: "Operation not supported by the adapter/driver",
    ERROR_INVALID_PARAMETER: "Invalid parameter",
    ERROR_BUSY: "Adapter busy",
    ERROR_SERVICE_NOT_ACTIVE: "WLAN AutoConfig service (WlanSvc) is not running",
    ERROR_NOT_FOUND: "Interface not found",
    ERROR_NDIS_DOT11_POWER_STATE_INVALID: "Wi-Fi radio is off",
}

# WLAN_NOTIFICATION_SOURCE
WLAN_NOTIFICATION_SOURCE_NONE = 0
WLAN_NOTIFICATION_SOURCE_ACM = 0x00000008
WLAN_NOTIFICATION_SOURCE_MSM = 0x00000010

# WLAN_NOTIFICATION_ACM
ACM_SCAN_COMPLETE = 7
ACM_SCAN_FAIL = 8
ACM_CONNECTION_COMPLETE = 10
ACM_DISCONNECTED = 21
ACM_SCAN_LIST_REFRESH = 26

# WLAN_INTF_OPCODE
OPCODE_RADIO_STATE = 4
OPCODE_INTERFACE_STATE = 6
OPCODE_CURRENT_CONNECTION = 7
OPCODE_CHANNEL_NUMBER = 8
OPCODE_RSSI = 0x10000102

# DOT11_BSS_TYPE
DOT11_BSS_TYPE_INFRASTRUCTURE = 1
DOT11_BSS_TYPE_INDEPENDENT = 2
DOT11_BSS_TYPE_ANY = 3

WLAN_AVAILABLE_NETWORK_INCLUDE_ALL_ADHOC_PROFILES = 0x1
WLAN_AVAILABLE_NETWORK_INCLUDE_ALL_MANUAL_HIDDEN_PROFILES = 0x2
WLAN_AVAILABLE_NETWORK_CONNECTED = 0x1
WLAN_AVAILABLE_NETWORK_HAS_PROFILE = 0x2

INTERFACE_STATES = {
    0: "not ready", 1: "connected", 2: "ad hoc network formed", 3: "disconnecting", 4: "disconnected",
    5: "associating", 6: "discovering", 7: "authenticating",
}
CONNECTION_MODES = {0: "profile", 1: "temporary profile", 2: "discovery (secure)",
                    3: "discovery (unsecure)", 4: "auto"}

PHY_TYPES = {
    0: "Unknown", 1: "FHSS", 2: "DSSS", 3: "IR baseband", 4: "OFDM (802.11a)", 5: "HR-DSSS (802.11b)",
    6: "ERP (802.11g)", 7: "HT (802.11n)", 8: "VHT (802.11ac)", 9: "DMG (802.11ad)", 10: "HE (802.11ax)",
    11: "EHT (802.11be)",
}
AUTH_ALGORITHMS = {
    1: "Open", 2: "Shared Key (WEP)", 3: "WPA-Enterprise", 4: "WPA-Personal", 5: "WPA-None",
    6: "WPA2-Enterprise", 7: "WPA2-Personal", 8: "WPA3-Enterprise 192-bit", 9: "WPA3-Personal (SAE)",
    10: "OWE", 11: "WPA3-Enterprise",
}
CIPHER_ALGORITHMS = {
    0x00: "None", 0x01: "WEP-40", 0x02: "TKIP", 0x04: "CCMP", 0x05: "WEP-104", 0x06: "BIP",
    0x08: "GCMP", 0x09: "GCMP-256", 0x0A: "CCMP-256", 0x0B: "BIP-GMAC-128", 0x0C: "BIP-GMAC-256",
    0x0D: "BIP-CMAC-256", 0x100: "WPA use group", 0x101: "WEP",
}
RADIO_STATES = {0: "unknown", 1: "on", 2: "off"}
