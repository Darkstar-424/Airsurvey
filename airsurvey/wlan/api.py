"""Hand-written ctypes bindings for wlanapi.dll.

Only importable on Windows; :func:`load` raises :class:`NotWindowsError` elsewhere.
"""

from __future__ import annotations

import ctypes
import sys
from ctypes import POINTER, byref, c_void_p
from typing import Any

from ..errors import NotWindowsError, WlanApiError
from . import structs as s
from .constants import ERROR_SUCCESS

if sys.platform == "win32":
    WLAN_NOTIFICATION_CALLBACK: Any = ctypes.WINFUNCTYPE(None, POINTER(s.WLAN_NOTIFICATION_DATA), c_void_p)
else:  # pragma: no cover - typing placeholder off Windows
    WLAN_NOTIFICATION_CALLBACK = ctypes.CFUNCTYPE(None, POINTER(s.WLAN_NOTIFICATION_DATA), c_void_p)


class WlanApi:
    """Thin typed wrapper over the wlanapi.dll entry points."""

    def __init__(self, dll: Any) -> None:
        self.dll = dll
        d = dll
        d.WlanOpenHandle.argtypes = [s.DWORD, c_void_p, POINTER(s.DWORD), POINTER(ctypes.c_void_p)]
        d.WlanOpenHandle.restype = s.DWORD
        d.WlanCloseHandle.argtypes = [c_void_p, c_void_p]
        d.WlanCloseHandle.restype = s.DWORD
        d.WlanFreeMemory.argtypes = [c_void_p]
        d.WlanFreeMemory.restype = None
        d.WlanEnumInterfaces.argtypes = [c_void_p, c_void_p, POINTER(POINTER(s.WLAN_INTERFACE_INFO_LIST))]
        d.WlanEnumInterfaces.restype = s.DWORD
        d.WlanScan.argtypes = [c_void_p, POINTER(s.GUID), POINTER(s.DOT11_SSID), c_void_p, c_void_p]
        d.WlanScan.restype = s.DWORD
        d.WlanRegisterNotification.argtypes = [c_void_p, s.DWORD, s.BOOL, WLAN_NOTIFICATION_CALLBACK, c_void_p,
                                               c_void_p, POINTER(s.DWORD)]
        d.WlanRegisterNotification.restype = s.DWORD
        d.WlanGetAvailableNetworkList.argtypes = [c_void_p, POINTER(s.GUID), s.DWORD, c_void_p,
                                                  POINTER(POINTER(s.WLAN_AVAILABLE_NETWORK_LIST))]
        d.WlanGetAvailableNetworkList.restype = s.DWORD
        d.WlanGetNetworkBssList.argtypes = [c_void_p, POINTER(s.GUID), POINTER(s.DOT11_SSID), s.DWORD, s.BOOL,
                                            c_void_p, POINTER(POINTER(s.WLAN_BSS_LIST))]
        d.WlanGetNetworkBssList.restype = s.DWORD
        d.WlanQueryInterface.argtypes = [c_void_p, POINTER(s.GUID), s.DWORD, c_void_p, POINTER(s.DWORD),
                                         POINTER(c_void_p), POINTER(s.DWORD)]
        d.WlanQueryInterface.restype = s.DWORD
        d.WlanGetInterfaceCapability.argtypes = [c_void_p, POINTER(s.GUID), c_void_p,
                                                 POINTER(POINTER(s.WLAN_INTERFACE_CAPABILITY))]
        d.WlanGetInterfaceCapability.restype = s.DWORD

    @staticmethod
    def check(rc: int, call: str) -> None:
        """Raise :class:`WlanApiError` for a non-zero return code."""
        if rc != ERROR_SUCCESS:
            raise WlanApiError(call, rc)

    def open_handle(self) -> tuple[c_void_p, int]:
        handle = c_void_p()
        negotiated = s.DWORD()
        self.check(self.dll.WlanOpenHandle(2, None, byref(negotiated), byref(handle)), "WlanOpenHandle")
        return handle, negotiated.value

    def close_handle(self, handle: c_void_p) -> None:
        self.dll.WlanCloseHandle(handle, None)

    def free(self, ptr: Any) -> None:
        if ptr:
            self.dll.WlanFreeMemory(ptr)


def load() -> WlanApi:
    """Load wlanapi.dll (Windows only)."""
    if sys.platform != "win32":
        raise NotWindowsError()
    try:
        dll = ctypes.WinDLL("wlanapi.dll")  # type: ignore[attr-defined,unused-ignore]
    except OSError as exc:
        raise WlanApiError("LoadLibrary(wlanapi.dll)", getattr(exc, "winerror", 0) or 126) from exc
    return WlanApi(dll)
