# AirSurvey

Passive Wi-Fi reconnaissance and site-survey tool for **Windows 10/11**. AirSurvey reads what the
OS already receives in beacon and probe-response frames through the Native Wifi API
(`wlanapi.dll`, hand-written ctypes bindings) and decodes every Information Element itself. It runs as a PySide6
desktop app or a Typer/Rich CLI.

> **Read-only by design.** AirSurvey only listens and parses. It has no deauthentication, injection,
> handshake capture, cracking or connect features, and it needs no drivers, monitor mode or Npcap.

---

## Architecture

```
            ┌──────────────── wlan/ ─────────────────┐
            │ NativeBackend (ctypes → wlanapi.dll)   │  WlanScan + WINFUNCTYPE notification
 Windows ──▶│ NetshBackend  (fallback_netsh.py)      │──▶ ScanResult[RawBss (+raw IE bytes)]
            │ DemoBackend   (synthetic, any OS)      │
            └────────────────────────────────────────┘
                                │
                     builder.build_record()  ◀── ies/ (registry: element / extension / vendor parsers)
                                │                oui/ (IEEE OUI lookup), security.py (A–F grading)
                                ▼
                    survey.SurveyState  (per-BSSID history, min/avg/max, first/last seen)
                                │
                     analytics/analyze()  grouping · congestion · best channel · interference · rogue · distance
                                │
                  SurveySnapshot ──┬──▶ gui/   (QThread worker → table, charts, dashboard, detail tree)
                                   ├──▶ cli.py (Rich live table, JSON/CSV/JSONL)
                                   ├──▶ export/ (CSV, JSON, HTML report with inline SVG charts)
                                   └──▶ storage/ (SQLite: raw scans → replay / compare)
```

Key decisions:

* **The raw IEs are the source of truth.** `WLAN_BSS_ENTRY` fixed fields only fill gaps (RSSI, link quality, TSF,
  capability, frequency, rate set). Sessions store the **raw IE blobs** (deduplicated per BSSID), so a replayed
  survey runs through the same decoder as a live one, including parser improvements made after the survey.
* **IE registry.** Each element ID, extension ID (element 255) and vendor OUI+type has its own parser function,
  registered with `@element`, `@extension` or `@vendor`. Each returns a frozen dataclass. Parsers are grouped into
  modules by family (basic, security, wps, ht_vht, he_eht, interworking, vendor) instead of one module per ID, which
  keeps related bit tables together. A malformed element is recorded with an error and never raises.
* **Backend protocol.** GUI, CLI and analytics depend only on `wlan.ScanBackend`. Tests swap in `DemoBackend` or
  decode hand-built `WLAN_BSS_LIST` buffers, so everything except the live `wlanapi` calls runs on any OS.
* **Struct layouts** use fixed-width ctypes integers (Windows `ULONG` is 32-bit), so their sizes and offsets are
  unit-tested against the SDK values on any platform (`WLAN_BSS_ENTRY` = 360 bytes, IE offset field at 352, etc.).
* **Non-Windows** prints a clear error (exit code 5). Pass `--demo` to explore the UI with synthetic data.

### File tree

```
airsurvey/
├── pyproject.toml
├── README.md
├── airsurvey/
│   ├── __init__.py / __main__.py
│   ├── cli.py                 Typer entry point (scan, gui, interfaces, connection, diagnose, sessions,
│   │                          replay, locations, compare, oui-update)
│   ├── models.py              dataclasses: RawBss, BssRecord, SecurityInfo, ChannelInfo, HtInfo…EhtInfo, …
│   ├── builder.py             RawBss → BssRecord (channel/width derivation, PHY gen, max rate, roaming…)
│   ├── radio.py               bands, channel↔frequency, bonded-channel centers, PHY rate math
│   ├── security.py            Open/WEP/WPA/WPA2/WPA3/OWE/transition classification + A–F grade
│   ├── survey.py              SurveyState, Surveyor, roaming tracker, SurveySnapshot
│   ├── columns.py             column registry shared by GUI table, CLI and CSV
│   ├── serialize.py           JSON conversion and detail-tree builder
│   ├── netinfo.py             psutil + `ipconfig /all` + `netsh wlan show drivers` parsing
│   ├── fallback_netsh.py      reduced-detail backend parsing `netsh wlan show networks mode=bssid`
│   ├── errors.py              typed errors, exit codes, location-permission guidance
│   ├── wlan/
│   │   ├── constants.py       wlanapi enums, opcodes, error codes
│   │   ├── structs.py         ctypes structures matching the SDK
│   │   ├── api.py             wlanapi.dll prototypes
│   │   ├── native.py          NativeBackend: scan + notification wait, BSS list, connection, radio state
│   │   ├── location.py        Location consent check (registry) + open Settings page
│   │   └── demo.py            synthetic environment for --demo and tests
│   ├── ies/
│   │   ├── registry.py        decorators, dispatcher, IESet, known vendor OUIs
│   │   ├── util.py            bounded Reader, bit helpers, hexdump
│   │   ├── basic.py           SSID, rates, DS, TIM, Country, BSS Load, Power, TPC, ERP, Ext Caps, RM (11k),
│   │   │                      Mobility Domain (11r), Reduced Neighbor Report, Mesh ID
│   │   ├── security.py        RSN (48), WPA (00:50:F2/1)
│   │   ├── wps.py             WPS TLVs (00:50:F2/4)
│   │   ├── ht_vht.py          HT caps/op (45/61), VHT caps/op (191/192)
│   │   ├── he_eht.py          HE caps/op (255/35, 255/36), 6 GHz caps, EHT caps/op (255/108, 255/106),
│   │   │                      Multi-Link (255/107)
│   │   ├── interworking.py    Interworking (107), Roaming Consortium (111), HS2.0, OWE transition, MBO-OCE, P2P
│   │   └── vendor.py          WMM, Cisco (133 + 00:40:96), Aruba, MikroTik, Ubiquiti, Ruckus, Meraki, Apple,
│   │                          Broadcom, Qualcomm, MediaTek, Realtek, Microsoft
│   ├── analytics/             grouping.py, congestion.py, interference.py (incl. rogue), distance.py, types.py
│   ├── oui/                   loader.py + data/oui.csv (sample)
│   ├── storage/session.py     SQLite sessions, raw-scan logging, replay, location summary, compare
│   ├── export/                tabular.py (CSV/JSON/JSONL), html.py, svg.py, templates/report.html.j2
│   └── gui/                   app.py, main_window.py, worker.py, table.py, charts.py, detail.py,
│                              panels.py, dialogs.py, theme.py
├── packaging/                 airsurvey.spec + entry scripts for PyInstaller
└── tests/                     fixtures.py (beacon IE blobs) + 87 tests
```

---

## Install and run

Requires Python 3.12+ on Windows 10/11 (CLI `--demo` and the tests also run on Linux/macOS).

```powershell
# pip
py -3.12 -m venv .venv
.venv\Scripts\activate
pip install -e .            # add ".[dev]" for pytest/mypy/ruff/pyinstaller

# or uv
uv venv; uv pip install -e ".[dev]"

airsurvey gui                       # desktop app
airsurvey scan                      # one-shot table
airsurvey scan --watch -i 5         # live table
airsurvey scan --json > scan.json   # scripting (decoded IEs with --full)
airsurvey scan --csv --band 5
airsurvey scan --duration 10m --out log.jsonl --session survey.db --tag "Office 2"
airsurvey scan --out report.html    # HTML report
airsurvey interfaces | connection | diagnose
airsurvey sessions survey.db
airsurvey replay survey.db 1 --out replay.html
airsurvey locations survey.db 1     # compare readings by location tag
airsurvey compare survey.db 1 2     # or --db-b other.db
airsurvey oui-update oui.csv        # IEEE oui.csv / mam.csv / oui36.csv or Wireshark manuf
airsurvey gui --demo                # synthetic data, any OS
```

Exit codes: `0` OK, `1` error, `2` usage, `3` no adapter, `4` access denied (location), `5` not Windows,
`6` radio off, `7` WLAN service stopped.

### Required permissions (Windows 11)

Since Windows 11 24H2, Wi-Fi scan results (BSSIDs and IEs) are treated as location data. Without consent,
`WlanGetNetworkBssList` returns `ERROR_ACCESS_DENIED` or empty results. AirSurvey detects this, reads the consent
switches from the registry and shows exactly what to change:

1. **Settings → Privacy & security → Location**
2. Turn on **Location services**
3. Turn on **Let apps access your location**
4. Turn on **Let desktop apps access your location** (Python and AirSurvey run as desktop apps)

The GUI banner has an **Open Location settings** button (`ms-settings:privacy-location`), and
`airsurvey diagnose` prints the current state of each switch. No administrator rights are needed.

### Fallback mode

If the ctypes path fails (for example a locked-down or broken `wlanapi.dll`), AirSurvey falls back to parsing
`netsh wlan show networks mode=bssid` and `netsh wlan show interfaces`, and lists the fields that are unavailable:
raw IEs, exact RSSI (estimated from signal %), beacon interval, capability bits, TSF uptime, channel width, HT through
EHT detail, WPS/PMF/AKM detail, 802.11k/r/v, country, WMM and vendor IEs. netsh labels are localized, so the parser
expects English output. Force this mode with `--backend netsh`.

---

## Features

**Per BSSID:** SSID (`<Hidden>` for hidden networks), BSSID, OUI vendor, locally-administered (randomized) MAC flag;
RSSI with min/avg/max over the session; link quality; channel, center frequency, band; channel width
(20–320 MHz, including 80+80) derived from HT/VHT/HE-6 GHz/EHT operation; primary/secondary channel and CCFS0/CCFS1;
DFS and 6 GHz PSC flags; PHY type and Wi-Fi generation (4/5/6/6E/7); beacon interval; capability bits; AP uptime
from the TSF; first seen, last seen and times seen.

**Security:** full RSN and WPA parsing (group, pairwise and group-management ciphers; every AKM including FT,
SAE, SAE-EXT-KEY, OWE, Suite-B-192, FILS); PMF capable or required; classification as Open, WEP, WPA, WPA2,
WPA3, OWE, or one of the transition modes; WPS TLVs (state, version 2.0, AP-setup-locked, device name,
manufacturer, model, serial, primary device type, UUID, config methods). Each network gets an **A–F grade**
with plain-English findings, for example "WPA2-TKIP: outdated" or "WPS enabled: brute-forceable PIN risk".

**Capabilities:** supported/basic rates and the theoretical max PHY rate (computed from streams, width, MCS and GI);
HT, VHT, HE and EHT details (spatial streams, short GI, beamforming, MU-MIMO, BSS color, TWT, OFDMA, 320 MHz, MLO with
the MLD MAC); 802.11k, 802.11r and 802.11v; Interworking, Roaming Consortium, Hotspot 2.0/Passpoint; BSS Load;
Country; Power Constraint and TPC; WMM per-AC parameters; Reduced Neighbor Report; vendor IEs, with AP names from Cisco,
Aruba and MikroTik. The detail pane also shows a decoded tree and hex dump for every element.

**Analytics:** physical-AP grouping (MAC proximity including LA-bit virtual BSSIDs, shared EHT MLD address, OWE
transition cross-references); mesh and multi-AP system detection; distance estimate (log-distance path loss, with
configurable TX power and exponent, and use of the TPC IE when present; always labelled as an estimate); per-channel
congestion score and best channel per band (non-overlapping 1/6/11 on 2.4 GHz, a DFS penalty and no UNII-4 on 5 GHz,
PSC channels on 6 GHz); co-channel, adjacent-channel and 2.4 GHz 40 MHz warnings; BSS color collisions; rogue and
evil-twin heuristics (same SSID with weaker security, unexpected vendor, off-plan channel).

**My connection:** SSID/BSSID, channel, RSSI, rx/tx rate, PHY, auth/cipher (`WlanQueryInterface`), IP, gateway and DNS
(psutil + `ipconfig /all`), driver name/version/radio types/bands (`netsh wlan show drivers`), supported PHYs, and a
roaming-event log.

**GUI:** sortable, filterable table (band, channel, security, vendor, min RSSI, hidden, text) with a column chooser,
signal bars and security badges; channel "hills" per band at true width; signal-over-time chart (1–60 s resolution,
auto-pick strongest or manual selection); dashboard; analytics tree; connection tab; dark and light themes;
configurable interval; multi-adapter picker; session logging with location tags; replay slider; session comparison;
CSV, JSON and HTML export. Scanning runs on a `QThread` worker, so the UI never blocks.

---

## Limitations: what Windows cannot see without monitor mode

* **Client devices (stations), probe requests, data frames and handshakes** are never delivered to user mode. Client
  counts come only from APs that advertise a BSS Load element.
* **Scan timing is controlled by the OS and driver.** Windows throttles `WlanScan`, and some drivers return cached
  results or skip passive DFS and 6 GHz channels. A network appears only after the adapter has heard it.
* **Some drivers return no IEs** (`ulIeSize == 0`). AirSurvey then falls back to the fixed fields and says so.
* **6 GHz** needs a Wi-Fi 6E/7 adapter, a driver that supports it, and Windows 11. Without them, no 6 GHz networks
  will appear.
* **RSSI is as reported by the driver,** and drivers calibrate it differently. Distances are rough estimates.
* **TSF uptime** is only an estimate: some APs randomize or reset the TSF, and values over 5 years are discarded.
* **AP grouping and rogue detection** are heuristics. Use them to decide where to look, not as proof.

---

## Development

```bash
pip install -e ".[dev]"
pytest                      # 87 tests; runs on any OS
mypy                        # strict on core modules (ies, analytics, models, wlan, storage, export, …)
ruff check airsurvey tests
```

The IE fixtures in `tests/fixtures.py` are byte-exact beacon bodies (WPA2-PSK with WPS, WPA2/WPA3 transition,
WPA2-Enterprise with FT/Cisco/Passpoint, an OWE transition pair, legacy WPA/TKIP with unconfigured WPS, Wi-Fi 6 at
160 MHz, Wi-Fi 7 at 320 MHz with MLO and RNR). They were assembled by hand from the 802.11 and Wi-Fi Alliance specs,
not captured over the air. To add a real capture, select the network in the GUI, click **Copy raw IEs (hex)**, and
paste the hex into a new fixture.

The bundled `oui.csv` is a small sample of common Wi-Fi vendors. For full coverage, download `oui.csv`, `mam.csv`
and `oui36.csv` from the IEEE registry (standards-oui.ieee.org) and run `airsurvey oui-update <file>`
(or **File → Update OUI database**). The files are installed to `%LOCALAPPDATA%\AirSurvey\oui\`.

## Building on GitHub (Actions)

`.github/workflows/build.yml` runs on every push and pull request:

1. **test**: ruff, mypy and pytest on Windows and Ubuntu, with Python 3.12 and 3.13.
2. **build-windows**: PyInstaller on `windows-latest`, then a smoke test of the frozen CLI with `--demo`
   (runners have no Wi-Fi adapter). The `.exe` files are uploaded as workflow artifacts and kept for 30 days.
3. **release**: only for tags starting with `v`. Attaches `AirSurvey-windows-x64.zip` to a GitHub Release.

To cut a release, run `git tag v1.0.0 && git push origin v1.0.0`.

## Building single-file executables (PyInstaller)

```powershell
pip install -e ".[dev]"
pyinstaller packaging\airsurvey.spec --clean --noconfirm
# dist\AirSurvey.exe      windowed GUI
# dist\airsurvey-cli.exe  console CLI
```

The spec relies on PyInstaller's built-in PySide6 hooks. It adds the package data (OUI CSV, report template) and
pyqtgraph's lazily-imported submodules, and it excludes unused Qt modules (WebEngine, QML, Multimedia, …) and
`pkg_resources`. Build in a clean virtual environment that has only `PySide6-Essentials` (as `pyproject.toml`
declares), not the full `PySide6` meta-package, to keep the executables small. The GUI build is windowed, so use
`airsurvey-cli.exe` for scripting.
