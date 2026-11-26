"""Windows location-permission checks (required for Wi-Fi scan results on Windows 11 24H2+)."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass

from ..errors import LOCATION_GUIDANCE

CONSENT_KEY = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location"
SETTINGS_URI = "ms-settings:privacy-location"


@dataclass(slots=True)
class LocationStatus:
    """Registry view of the location consent switches (None = unknown)."""

    checked: bool
    services_on: bool | None = None
    apps_allowed: bool | None = None
    desktop_apps_allowed: bool | None = None

    @property
    def denied(self) -> bool:
        """True if any switch is known to be off."""
        return False in (self.services_on, self.apps_allowed, self.desktop_apps_allowed)

    def describe(self) -> str:
        if not self.checked:
            return "Location permission could not be checked on this system."

        def word(v: bool | None) -> str:
            return "unknown" if v is None else "ON" if v else "OFF"

        return (f"Location services: {word(self.services_on)}; let apps access location: "
                f"{word(self.apps_allowed)}; let desktop apps access location: {word(self.desktop_apps_allowed)}.")

    def guidance(self) -> str:
        return self.describe() + "\n" + LOCATION_GUIDANCE


def _read_value(hive: int, subkey: str) -> bool | None:
    if sys.platform != "win32":
        return None
    import winreg

    try:
        with winreg.OpenKey(hive, subkey) as key:
            value, _ = winreg.QueryValueEx(key, "Value")
    except OSError:
        return None
    if isinstance(value, str):
        if value.lower() == "allow":
            return True
        if value.lower() == "deny":
            return False
    return None


def check_location_access() -> LocationStatus:
    """Read the ConsentStore location switches from the registry (Windows only)."""
    if sys.platform != "win32":
        return LocationStatus(checked=False)
    import winreg

    return LocationStatus(
        checked=True,
        services_on=_read_value(winreg.HKEY_LOCAL_MACHINE, CONSENT_KEY),
        apps_allowed=_read_value(winreg.HKEY_CURRENT_USER, CONSENT_KEY),
        desktop_apps_allowed=_read_value(winreg.HKEY_CURRENT_USER, CONSENT_KEY + r"\NonPackaged"),
    )


def open_location_settings() -> bool:
    """Open the Windows location privacy page. Returns False if not possible."""
    if sys.platform != "win32":
        return False
    try:
        os.startfile(SETTINGS_URI)  # type: ignore[attr-defined,unused-ignore]
    except OSError:
        return False
    return True
