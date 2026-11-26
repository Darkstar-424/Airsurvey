"""Command-line interface (Typer + Rich)."""

from __future__ import annotations

import json
import re
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.live import Live
from rich.table import Table

from . import __version__
from .analytics import AnalyticsSettings
from .columns import BY_KEY, CLI_KEYS, row
from .errors import EXIT_ERROR, EXIT_USAGE, AirSurveyError
from .export import csv_string, jsonl_line, snapshot_json, write_html
from .models import BssRecord, InterfaceInfo, ScanResult
from .radio import Band
from .storage import SessionStore
from .survey import Surveyor, SurveySnapshot, SurveyState
from .wlan import ScanBackend, open_backend

app = typer.Typer(add_completion=False, no_args_is_help=True, rich_markup_mode="rich",
                  help="AirSurvey — passive Wi-Fi site survey for Windows (beacon/probe-response data only).")
out = Console()
err = Console(stderr=True)

BAND_ALIASES = {"2": Band.GHZ_2_4, "2.4": Band.GHZ_2_4, "24": Band.GHZ_2_4, "5": Band.GHZ_5, "6": Band.GHZ_6}
COMPACT_KEYS = ["ssid", "bssid", "rssi", "channel", "band", "width", "generation", "security", "grade"]
GRADE_STYLE = {"A": "bold green", "B": "green", "C": "yellow", "D": "dark_orange", "F": "bold red"}


def parse_duration(text: str) -> float:
    """Parse ``90``, ``30s``, ``10m``, ``1h30m`` into seconds."""
    text = text.strip().lower()
    if re.fullmatch(r"\d+(\.\d+)?", text):
        return float(text)
    parts = re.findall(r"(\d+(?:\.\d+)?)\s*([smhd])", text)
    if not parts or "".join(a + b for a, b in parts) != text.replace(" ", ""):
        raise typer.BadParameter(f"invalid duration '{text}' (examples: 30s, 10m, 1h30m)")
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    return sum(float(a) * mult[b] for a, b in parts)


def _band(value: str | None) -> Band | None:
    if value is None:
        return None
    b = BAND_ALIASES.get(value.lower().replace("ghz", "").strip())
    if b is None:
        raise typer.BadParameter("band must be 2.4, 5 or 6")
    return b


def _backend(backend: str, demo: bool) -> ScanBackend:
    be, warnings = open_backend("demo" if demo else backend)
    for w in warnings:
        if not demo:
            err.print(f"[yellow]{w}[/]")
    return be


def _interface(be: ScanBackend, selector: str | None) -> InterfaceInfo | None:
    if selector is None:
        return None
    ifaces = be.interfaces()
    if selector.isdigit() and int(selector) < len(ifaces):
        return ifaces[int(selector)]
    for i in ifaces:
        if selector.lower() in (i.guid.lower(), i.description.lower()) or selector.lower() in i.description.lower():
            return i
    raise typer.BadParameter(f"no interface matches '{selector}' (see: airsurvey interfaces)")


def _filter(records: list[BssRecord], band: Band | None, min_rssi: int | None) -> list[BssRecord]:
    return [r for r in records if (band is None or r.band is band) and (min_rssi is None or r.rssi >= min_rssi)]


def _table(records: list[BssRecord], snap: SurveySnapshot | None = None, title: str = "") -> Table:
    keys = CLI_KEYS if out.width >= 160 else COMPACT_KEYS
    t = Table(title=title or None, header_style="bold", expand=False, show_lines=False, pad_edge=False)
    for k in keys:
        col = BY_KEY[k]
        t.add_column(col.title, justify="right" if col.numeric else "left", no_wrap=True,
                     min_width=len(col.title), max_width=24 if k in ("ssid", "vendor", "security") else None)
    for r in records:
        vals = row(r, keys)
        cells = []
        for k in keys:
            v = vals[k]
            s = "" if v is None else str(v)
            if k == "security" and keys is COMPACT_KEYS:
                s = r.security.short
            if k == "grade":
                s = f"[{GRADE_STYLE.get(s, 'white')}]{s}[/]"
            elif k == "rssi":
                s = f"[{'green' if r.rssi >= -60 else 'yellow' if r.rssi >= -75 else 'red'}]{s}[/]"
            elif k == "ssid" and r.hidden:
                s = "[dim]<Hidden>[/]"
            cells.append(s)
        t.add_row(*cells)
    if snap is not None:
        best = ", ".join(f"{b}: ch {c.channel}" for b, c in snap.analytics.best_channels.items() if c)
        cap = [f"{len(records)} BSS · scan #{snap.scan_no} · {snap.source} · best channels {best}"]
        cap += [f"[yellow]{w}[/]" for w in snap.warnings]
        crit = [f for f in snap.analytics.rogue if f.severity == "critical"]
        cap += [f"[bold red]{f.message}[/]" for f in crit]
        t.caption = "\n".join(cap)
    return t


def _fail(exc: AirSurveyError) -> None:
    err.print(f"[bold red]Error:[/] {exc}")
    raise typer.Exit(exc.exit_code)


@app.callback(invoke_without_command=True)
def _root(version: Annotated[bool, typer.Option("--version", help="Show version and exit.")] = False) -> None:
    if version:
        out.print(f"AirSurvey {__version__}")
        raise typer.Exit()


@app.command()
def scan(
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON to stdout (one document per scan).")] = False,
    as_csv: Annotated[bool, typer.Option("--csv", help="Print CSV to stdout.")] = False,
    watch: Annotated[bool, typer.Option("--watch", "-w", help="Keep scanning with a live table.")] = False,
    interval: Annotated[float, typer.Option("--interval", "-i", min=1.0, help="Seconds between scans.")] = 5.0,
    band: Annotated[str | None, typer.Option("--band", "-b", help="Only show 2.4, 5 or 6 GHz.")] = None,
    min_rssi: Annotated[int | None, typer.Option("--min-rssi", help="Hide BSSes weaker than this (dBm).")] = None,
    duration: Annotated[str | None, typer.Option("--duration", "-d", help="Run for e.g. 30s, 10m, 1h.")] = None,
    out_path: Annotated[Path | None, typer.Option("--out", "-o", help="Write output here (.jsonl/.json/.csv/.html).")]
    = None,
    session: Annotated[Path | None, typer.Option("--session", help="Also log raw scans to this SQLite file.")] = None,
    name: Annotated[str | None, typer.Option("--name", help="Session name.")] = None,
    tag: Annotated[str | None, typer.Option("--tag", "-t", help="Location tag, e.g. 'Kitchen'.")] = None,
    full: Annotated[bool, typer.Option("--full", help="Include decoded IEs in JSON.")] = False,
    interface: Annotated[str | None, typer.Option("--interface", help="Adapter index, GUID or name.")] = None,
    backend: Annotated[str, typer.Option("--backend", help="auto | native | netsh")] = "auto",
    demo: Annotated[bool, typer.Option("--demo", help="Synthetic data (works on any OS).")] = False,
    tx_power: Annotated[float, typer.Option("--tx-power", help="Assumed AP TX power for distance (dBm).")] = 20.0,
    path_loss: Annotated[float, typer.Option("--path-loss", help="Path-loss exponent for distance.")] = 3.0,
) -> None:
    """Scan nearby networks. One-shot by default; --watch/--duration for continuous surveys."""
    if as_json and as_csv:
        err.print("[red]--json and --csv are mutually exclusive[/]")
        raise typer.Exit(EXIT_USAGE)
    band_f = _band(band)
    seconds = parse_duration(duration) if duration else None
    continuous = watch or seconds is not None
    try:
        be = _backend(backend, demo)
        try:
            iface = _interface(be, interface)
            surveyor = Surveyor(be, iface, AnalyticsSettings(tx_power, path_loss),
                                max_age_s=max(60.0, interval * 3))
            store: SessionStore | None = None
            sid: int | None = None
            if session is not None:
                store = SessionStore(session)
                sid = store.start_session(name or datetime.now().strftime("Survey %Y-%m-%d %H:%M"),
                                          iface.description if iface else None, be.name)
            _run(surveyor, store, sid, tag, continuous, interval, seconds, band_f, min_rssi, as_json, as_csv,
                 out_path, full)
            if store is not None and sid is not None:
                store.end_session(sid)
                store.close()
                err.print(f"[green]Session {sid} saved to {session}[/]")
        finally:
            be.close()
    except AirSurveyError as exc:
        _fail(exc)


def _scan_logged(surveyor: Surveyor, store: SessionStore | None, sid: int | None,
                 tag: str | None) -> SurveySnapshot:
    def log(result: ScanResult) -> None:
        if store is not None and sid is not None:
            store.log_scan(sid, result, tag)
    return surveyor.scan_once(on_result=log)


def _emit(snap: SurveySnapshot, records: list[BssRecord], as_json: bool, as_csv: bool, out_path: Path | None,
          full: bool, tag: str | None) -> None:
    meta = {"timestamp": snap.timestamp.isoformat(), "source": snap.source, "location": tag,
            "interface": snap.interface.description if snap.interface else None,
            "unavailable_fields": snap.unavailable_fields, "warnings": snap.warnings}
    if out_path is not None:
        suffix = out_path.suffix.lower()
        if suffix == ".jsonl":
            with out_path.open("a", encoding="utf-8") as fh:
                fh.write(jsonl_line(records, snap.timestamp.isoformat(), tag) + "\n")
        elif suffix == ".csv":
            out_path.write_text(csv_string(records), encoding="utf-8")
        elif suffix in (".html", ".htm"):
            write_html(records, snap.analytics, out_path, connection=snap.connection,
                       notes=snap.warnings + [f"Unavailable: {f}" for f in snap.unavailable_fields])
        else:
            out_path.write_text(json.dumps(snapshot_json(records, snap.analytics, full=full, meta=meta), indent=2),
                                encoding="utf-8")
    if as_json:
        sys.stdout.write(json.dumps(snapshot_json(records, snap.analytics if full else None, full=full, meta=meta),
                                    ensure_ascii=False) + "\n")
        sys.stdout.flush()
    elif as_csv:
        sys.stdout.write(csv_string(records))
        sys.stdout.flush()


def _run(surveyor: Surveyor, store: SessionStore | None, sid: int | None, tag: str | None, continuous: bool,
         interval: float,
         seconds: float | None, band: Band | None, min_rssi: int | None, as_json: bool, as_csv: bool,
         out_path: Path | None, full: bool) -> None:
    machine = as_json or as_csv
    if not continuous:
        snap = _scan_logged(surveyor, store, sid, tag)
        recs = _filter(snap.records, band, min_rssi)
        _emit(snap, recs, as_json, as_csv, out_path, full, tag)
        if not machine:
            out.print(_table(recs, snap))
            if snap.unavailable_fields:
                err.print("[yellow]Unavailable in this mode:[/] " + "; ".join(snap.unavailable_fields))
        if out_path is not None:
            err.print(f"[green]Wrote {out_path}[/]")
        return
    deadline = time.monotonic() + seconds if seconds else None
    live = None if machine else Live(_table([]), console=out, refresh_per_second=2, screen=False)
    try:
        if live is not None:
            live.start()
        while True:
            started = time.monotonic()
            snap = _scan_logged(surveyor, store, sid, tag)
            recs = _filter(snap.records, band, min_rssi)
            _emit(snap, recs, as_json, as_csv, out_path if out_path is None or out_path.suffix.lower() == ".jsonl"
                  else None, full, tag)
            if live is not None:
                live.update(_table(recs, snap, f"AirSurvey — {datetime.now().strftime('%H:%M:%S')}"
                                   + (f" — {tag}" if tag else "")))
            if deadline is not None and time.monotonic() >= deadline:
                break
            time.sleep(max(0.0, interval - (time.monotonic() - started)))
    except KeyboardInterrupt:
        pass
    finally:
        if live is not None:
            live.stop()
    if out_path is not None and out_path.suffix.lower() != ".jsonl":
        records = _filter(surveyor.state.active(), band, min_rssi)
        report = surveyor.state.analyze(records)
        snap = SurveySnapshot(datetime.now(UTC), surveyor.state.scan_no, records, report, None,
                              surveyor.interface, surveyor.backend.name)
        _emit(snap, records, False, False, out_path, full, tag)
    if out_path is not None:
        err.print(f"[green]Wrote {out_path}[/]")


@app.command()
def interfaces(
    backend: Annotated[str, typer.Option("--backend")] = "auto",
    demo: Annotated[bool, typer.Option("--demo")] = False,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """List Wi-Fi adapters."""
    try:
        be = _backend(backend, demo)
        ifaces = be.interfaces()
        be.close()
    except AirSurveyError as exc:
        _fail(exc)
        return
    if as_json:
        sys.stdout.write(json.dumps([{"index": i, "guid": x.guid, "description": x.description, "state": x.state,
                                      "radio_on": x.radio_on, "phys": x.supported_phys}
                                     for i, x in enumerate(ifaces)], indent=2) + "\n")
        return
    t = Table("#", "Adapter", "State", "Radio", "Supported PHYs", "GUID")
    for i, x in enumerate(ifaces):
        t.add_row(str(i), x.description, x.state, {True: "on", False: "[red]off[/]", None: "?"}[x.radio_on],
                  ", ".join(p.split(" ")[0] for p in x.supported_phys), x.guid)
    out.print(t)


@app.command()
def connection(
    interface: Annotated[str | None, typer.Option("--interface")] = None,
    backend: Annotated[str, typer.Option("--backend")] = "auto",
    demo: Annotated[bool, typer.Option("--demo")] = False,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Show the current connection (SSID/BSSID, rates, security, IP, driver)."""
    from .serialize import to_jsonable

    try:
        be = _backend(backend, demo)
        conn = be.connection(_interface(be, interface))
        be.close()
    except AirSurveyError as exc:
        _fail(exc)
        return
    if as_json:
        sys.stdout.write(json.dumps(to_jsonable(conn), indent=2) + "\n")
        return
    if conn is None or not conn.ssid:
        out.print("Not connected.")
        return
    t = Table(show_header=False, box=None)
    rows = [("SSID", conn.ssid), ("BSSID", conn.bssid), ("Profile", conn.profile), ("State", conn.state),
            ("Channel", conn.channel), ("RSSI", f"{conn.rssi} dBm" if conn.rssi is not None else None),
            ("Signal", f"{conn.signal_quality}%"), ("Rx / Tx", f"{conn.rx_rate_mbps} / {conn.tx_rate_mbps} Mbps"),
            ("PHY", conn.phy), ("Auth / cipher", f"{conn.auth} / {conn.cipher}"),
            ("Adapter", conn.interface.description), ("Interface name", conn.ip.adapter_name),
            ("IPv4", ", ".join(conn.ip.ipv4)), ("IPv6", ", ".join(conn.ip.ipv6)),
            ("Gateway", ", ".join(conn.ip.gateway)), ("DNS", ", ".join(conn.ip.dns)),
            ("Driver", f"{conn.driver.name or ''} {conn.driver.version or ''} ({conn.driver.vendor or ''})"),
            ("Radio types", " ".join(conn.driver.radio_types)), ("Bands", ", ".join(conn.driver.bands)),
            ("Supported PHYs", ", ".join(conn.interface.supported_phys))]
    for k, v in rows:
        t.add_row(f"[bold]{k}[/]", "" if v is None else str(v))
    out.print(t)


@app.command()
def diagnose(demo: Annotated[bool, typer.Option("--demo")] = False) -> None:
    """Check platform, WLAN service, adapters and Windows location permission."""
    from .wlan.location import check_location_access

    out.print(f"Platform: {sys.platform}  Python {sys.version.split()[0]}  AirSurvey {__version__}")
    loc = check_location_access()
    out.print(loc.describe())
    if loc.denied:
        out.print(f"[yellow]{loc.guidance()}[/]")
    try:
        be = _backend("auto", demo)
        out.print(f"Backend: [bold]{be.name}[/]")
        for i in be.interfaces():
            out.print(f" • {i.description} — {i.state}, radio {i.radio_on}, PHYs: {', '.join(i.supported_phys)}")
            if not any("802.11ax" in p or "802.11be" in p for p in i.supported_phys):
                out.print("   [dim]No HE/EHT PHY reported: 6 GHz is likely unsupported on this adapter.[/]")
        res = be.scan(None)
        out.print(f"Scan returned {len(res.bss)} BSS entries; "
                  f"{sum(1 for b in res.bss if b.ies)} with Information Elements.")
        for w in res.warnings:
            out.print(f"[yellow]{w}[/]")
        be.close()
    except AirSurveyError as exc:
        _fail(exc)


@app.command()
def gui(
    demo: Annotated[bool, typer.Option("--demo", help="Synthetic data (works on any OS).")] = False,
    backend: Annotated[str, typer.Option("--backend")] = "auto",
) -> None:
    """Launch the desktop GUI."""
    from .gui.app import run

    raise typer.Exit(run(demo=demo, backend=backend))


@app.command()
def sessions(db: Annotated[Path, typer.Argument(exists=True, help="Session database (.db)")]) -> None:
    """List logged survey sessions."""
    with SessionStore(db) as store:
        t = Table("ID", "Name", "Started", "Ended", "Adapter", "Scans", "BSSIDs", "Locations")
        for s in store.sessions():
            t.add_row(str(s.id), s.name, s.started.astimezone().strftime("%Y-%m-%d %H:%M"),
                      s.ended.astimezone().strftime("%H:%M") if s.ended else "", s.adapter or "", str(s.scans),
                      str(s.bssids), ", ".join(s.locations))
        out.print(t)


@app.command()
def replay(
    db: Annotated[Path, typer.Argument(exists=True)],
    session_id: Annotated[int, typer.Argument()],
    out_path: Annotated[Path | None, typer.Option("--out", "-o", help=".html, .json or .csv")] = None,
    location: Annotated[str | None, typer.Option("--location", help="Only scans with this tag.")] = None,
) -> None:
    """Re-decode a logged session and print or export it."""
    with SessionStore(db) as store:
        state = SurveyState(max_age_s=10**9)
        for loc, result in store.iter_scans(session_id):
            if location is None or loc == location:
                state.ingest(result)
    records = state.active()
    report = state.analyze(records)
    snap = SurveySnapshot(datetime.now(UTC), state.scan_no, records, report, None, None, "replay")
    if out_path:
        _emit(snap, records, False, False, out_path, True, location)
        err.print(f"[green]Wrote {out_path}[/]")
    else:
        out.print(_table(records, snap, f"Session {session_id} replay ({state.scan_no} scans)"))


@app.command()
def locations(db: Annotated[Path, typer.Argument(exists=True)], session_id: Annotated[int, typer.Argument()],
              top: Annotated[int, typer.Option(help="BSSIDs per location")] = 8) -> None:
    """Compare readings by location tag within a session."""
    from .storage import location_summary

    with SessionStore(db) as store:
        for st in location_summary(store, session_id):
            t = Table("SSID", "BSSID", "Avg RSSI", title=f"{st.location} — {st.scans} scans, {st.bss_seen} BSSIDs")
            for b, v in sorted(st.avg_rssi.items(), key=lambda kv: -kv[1])[:top]:
                t.add_row(st.ssid[b], b, f"{v}")
            out.print(t)


@app.command()
def compare(
    db: Annotated[Path, typer.Argument(exists=True)],
    a: Annotated[int, typer.Argument(help="Session A")],
    b: Annotated[int, typer.Argument(help="Session B")],
    db_b: Annotated[Path | None, typer.Option("--db-b", exists=True, help="Session B lives in another file")] = None,
) -> None:
    """Compare two sessions (average RSSI per BSSID, appeared/disappeared networks)."""
    from .storage import compare_sessions

    with SessionStore(db) as sa:
        sb = SessionStore(db_b) if db_b else None
        cmp = compare_sessions(sa, a, b, sb)
        if sb:
            sb.close()
    t = Table("SSID", "BSSID", f"#{a} avg", f"#{b} avg", "Δ dB", title="In both sessions")
    for d in cmp.both:
        delta = d.delta or 0
        t.add_row(d.ssid, d.bssid, str(d.rssi_a), str(d.rssi_b),
                  f"[{'green' if delta > 0 else 'red' if delta < 0 else 'white'}]{delta:+.1f}[/]")
    out.print(t)
    for label, items in ((f"Only in #{a}", cmp.only_a), (f"Only in #{b}", cmp.only_b)):
        t = Table("SSID", "BSSID", "Avg RSSI", title=label)
        for d in items:
            t.add_row(d.ssid, d.bssid, str(d.rssi_a if d.rssi_a is not None else d.rssi_b))
        out.print(t)


@app.command("oui-update")
def oui_update(path: Annotated[Path, typer.Argument(exists=True, help="IEEE oui.csv/mam.csv/oui36.csv or manuf")]
               ) -> None:
    """Install an updated OUI vendor database from a local file."""
    from .oui import update_from_file

    try:
        dest, n = update_from_file(path)
    except ValueError as exc:
        err.print(f"[red]{exc}[/]")
        raise typer.Exit(EXIT_ERROR) from exc
    out.print(f"Installed {n} OUI entries to {dest}")


def main() -> None:
    """Console-script entry point."""
    app()


if __name__ == "__main__":
    main()
