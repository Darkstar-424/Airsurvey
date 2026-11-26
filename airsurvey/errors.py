"""Error types and CLI exit codes."""

from __future__ import annotations

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_NO_ADAPTER = 3
EXIT_ACCESS_DENIED = 4
EXIT_NOT_WINDOWS = 5
EXIT_RADIO_OFF = 6
EXIT_SERVICE = 7

LOCATION_GUIDANCE = """\
Windows blocks Wi-Fi scan results until location access is allowed:
  1. Open Settings > Privacy & security > Location
  2. Turn on "Location services"
  3. Turn on "Let apps access your location"
  4. Turn on "Let desktop apps access your location"
     (Python / AirSurvey run as desktop apps)
  5. Re-run the scan. Shortcut: Win+R, then  ms-settings:privacy-location
On managed PCs, Group Policy may disable location; ask your administrator."""


class AirSurveyError(Exception):
    """Base error; ``exit_code`` is used by the CLI."""

    exit_code = EXIT_ERROR


class NotWindowsError(AirSurveyError):
    exit_code = EXIT_NOT_WINDOWS

    def __init__(self) -> None:
        super().__init__(
            "AirSurvey scans through the Windows Native Wifi API (wlanapi.dll) and needs Windows 10/11. "
            "Use --demo to explore the tool with synthetic data on this OS.")


class WlanApiError(AirSurveyError):
    """A wlanapi call returned a non-zero Win32 error code."""

    def __init__(self, call: str, code: int) -> None:
        from .wlan.constants import ERROR_TEXT
        self.call = call
        self.code = code
        super().__init__(f"{call} failed: {ERROR_TEXT.get(code, 'Win32 error')} (code {code})")


class NoAdapterError(AirSurveyError):
    exit_code = EXIT_NO_ADAPTER

    def __init__(self, detail: str = "") -> None:
        super().__init__("No Wi-Fi adapter found. Check that the adapter is installed and enabled "
                         "(Device Manager / Settings > Network & internet > Wi-Fi)." + (f" {detail}" if detail else ""))


class RadioOffError(AirSurveyError):
    exit_code = EXIT_RADIO_OFF

    def __init__(self, adapter: str) -> None:
        super().__init__(f"The Wi-Fi radio on '{adapter}' is turned off (airplane mode or Wi-Fi toggle). "
                         "Turn Wi-Fi on and retry.")


class ServiceError(AirSurveyError):
    exit_code = EXIT_SERVICE

    def __init__(self) -> None:
        super().__init__("The WLAN AutoConfig service (WlanSvc) is not running. "
                         "Start it from services.msc or run: sc start WlanSvc")


class AccessDeniedError(AirSurveyError):
    exit_code = EXIT_ACCESS_DENIED

    def __init__(self, detail: str = "") -> None:
        self.detail = detail
        super().__init__(("Wi-Fi scan access denied. " + (detail + "\n" if detail else "")) + LOCATION_GUIDANCE)
