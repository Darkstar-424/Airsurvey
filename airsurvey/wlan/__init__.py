"""WLAN access layer: backend protocol and factory.

Backends: :class:`NativeBackend` (ctypes/wlanapi.dll), :class:`NetshBackend`
(netsh parsing, reduced detail) and :class:`DemoBackend` (synthetic data; any
OS). Code outside this package depends only on :class:`ScanBackend`, so tests
can substitute any object with the same methods.
"""

from __future__ import annotations

import sys
from typing import Protocol

from ..errors import AccessDeniedError, AirSurveyError, NotWindowsError, ServiceError
from ..models import ConnectionInfo, InterfaceInfo, ScanResult


class ScanBackend(Protocol):
    """Interface every scanner backend implements."""

    name: str
    unavailable_fields: list[str]

    def interfaces(self) -> list[InterfaceInfo]: ...

    def scan(self, interface: InterfaceInfo | None = None, timeout: float = 6.0) -> ScanResult: ...

    def connection(self, interface: InterfaceInfo | None = None) -> ConnectionInfo | None: ...

    def close(self) -> None: ...


def open_backend(mode: str = "auto") -> tuple[ScanBackend, list[str]]:
    """Open a backend.

    Args:
        mode: ``"auto"`` (native, falling back to netsh), ``"native"``, ``"netsh"`` or ``"demo"``.

    Returns:
        The backend and a list of warnings (e.g. why fallback mode was chosen).
    """
    if mode == "demo":
        from .demo import DemoBackend
        return DemoBackend(), ["Demo mode: synthetic data"]
    if sys.platform != "win32":
        raise NotWindowsError()
    if mode == "netsh":
        from ..fallback_netsh import NetshBackend
        return NetshBackend(), ["Fallback mode (netsh) selected"]
    try:
        from .native import NativeBackend
        return NativeBackend(), []
    except (AccessDeniedError, ServiceError):
        raise
    except (AirSurveyError, OSError, AttributeError) as exc:
        if mode == "native":
            raise
        from ..fallback_netsh import NetshBackend
        return NetshBackend(), [f"Native Wifi API unavailable ({exc}); using netsh fallback with reduced detail"]


__all__ = ["ScanBackend", "open_backend"]
