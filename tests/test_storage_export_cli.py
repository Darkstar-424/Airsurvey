"""Session logging/replay, exporters, OUI loader and CLI (demo backend)."""

from __future__ import annotations

import csv
import io
import json
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from airsurvey.cli import app, parse_duration
from airsurvey.errors import EXIT_NOT_WINDOWS
from airsurvey.export import csv_string, render_report, snapshot_json
from airsurvey.oui import OuiDatabase, is_locally_administered
from airsurvey.storage import SessionStore, compare_sessions, location_summary
from airsurvey.survey import Surveyor, SurveyState
from airsurvey.wlan.demo import DemoBackend


def _log(store: SessionStore, n: int, tag: str | None, seed: int = 7) -> int:
    be = DemoBackend(seed=seed)
    sid = store.start_session("test", "demo", "demo")
    for _ in range(n):
        store.log_scan(sid, be.scan(), tag)
    store.end_session(sid)
    return sid


def test_session_roundtrip(tmp_path: Path) -> None:
    db = tmp_path / "s.db"
    with SessionStore(db) as store:
        sid = _log(store, 4, "Kitchen")
        sid2 = _log(store, 2, "Office", seed=9)
        info = store.sessions()
        assert [s.id for s in info] == [sid, sid2]
        assert info[0].scans == 4 and info[0].locations == ["Kitchen"] and info[0].bssids >= 20
        beacons = store.db.execute("SELECT COUNT(*) FROM beacons WHERE session_id=?", (sid,)).fetchone()[0]
        assert beacons == info[0].bssids  # IE blobs deduplicated across scans
        state = SurveyState(max_age_s=10**9)
        frames = list(store.iter_scans(sid))
        assert len(frames) == 4 and frames[0][0] == "Kitchen"
        for _, res in frames:
            state.ingest(res)
        recs = state.active()
        live = Surveyor(DemoBackend()).scan_once(with_connection=False).records
        assert {r.bssid for r in recs} >= {r.bssid for r in live if r.rssi > -84}
        corp = next(r for r in recs if r.bssid == "00:00:0c:10:20:30")
        assert corp.ap_name == "AP-2F-EAST" and corp.stats.times_seen == 4
        locs = location_summary(store, sid)
        assert locs[0].location == "Kitchen" and locs[0].scans == 4
        cmp = compare_sessions(store, sid, sid2)
        assert cmp.both and all(d.delta is not None for d in cmp.both)


def test_exports() -> None:
    snap = Surveyor(DemoBackend()).scan_once()
    text = csv_string(snap.records)
    rows = list(csv.DictReader(io.StringIO(text)))
    assert len(rows) == len(snap.records) and rows[0]["BSSID"]
    doc = snapshot_json(snap.records, snap.analytics)
    json.dumps(doc)
    assert doc["networks"][0]["elements"] and "summary" in doc["analytics"]
    html = render_report(snap.records, snap.analytics, connection=snap.connection)
    assert "<svg" in html and "CorpWLAN" in html and "evil twin" in html and html.count("<tr>") > 20


def test_oui(tmp_path: Path) -> None:
    db = OuiDatabase()
    p = tmp_path / "oui.csv"
    p.write_text("Registry,Assignment,Organization Name,Organization Address\n"
                 "MA-L,ABCDEF,Example Corp,Somewhere\nMA-M,ABCDEF1,Sub Corp,Somewhere\n"
                 "MA-S,ABCDEF123,Tiny Corp,Somewhere\n")
    assert db.load_file(p) == 3
    assert db.lookup("ab:cd:ef:00:00:00") == "Example Corp"
    assert db.lookup("ab:cd:ef:10:00:00") == "Sub Corp"
    assert db.lookup("ab:cd:ef:12:30:00") == "Tiny Corp"
    m = tmp_path / "manuf"
    m.write_text("# comment\n00:11:22\tShort\tLong Name Inc\n00:55:DA:A0/28\tSub\tSub Name\n")
    db2 = OuiDatabase()
    assert db2.load_file(m) == 2 and db2.lookup("00:11:22:33:44:55") == "Long Name Inc"
    assert db2.lookup("00:55:da:a1:00:00") == "Sub Name"
    assert is_locally_administered("02:00:00:00:00:00") and not is_locally_administered("00:00:0c:00:00:00")


def test_parse_duration() -> None:
    assert parse_duration("90") == 90 and parse_duration("30s") == 30
    assert parse_duration("10m") == 600 and parse_duration("1h30m") == 5400


runner = CliRunner()


def test_cli_json_csv_and_band(tmp_path: Path) -> None:
    res = runner.invoke(app, ["scan", "--demo", "--json", "--band", "5"])
    assert res.exit_code == 0, res.output
    doc = json.loads(res.stdout)
    assert doc["networks"] and all(n["channel"]["band"] == "5 GHz" for n in doc["networks"])
    res = runner.invoke(app, ["scan", "--demo", "--csv", "--min-rssi", "-70"])
    assert res.exit_code == 0 and res.stdout.startswith("SSID,BSSID")
    log = tmp_path / "log.jsonl"
    db = tmp_path / "s.db"
    res = runner.invoke(app, ["scan", "--demo", "--duration", "2s", "--interval", "1", "--out", str(log),
                              "--session", str(db), "--tag", "Hall", "--json"])
    assert res.exit_code == 0, res.output
    lines = log.read_text().splitlines()
    assert len(lines) >= 2 and json.loads(lines[0])["location"] == "Hall"
    out = tmp_path / "r.html"
    assert runner.invoke(app, ["replay", str(db), "1", "--out", str(out)]).exit_code == 0
    assert "<svg" in out.read_text()
    assert runner.invoke(app, ["sessions", str(db)]).exit_code == 0


def test_cli_mutually_exclusive() -> None:
    assert runner.invoke(app, ["scan", "--demo", "--json", "--csv"]).exit_code == 2


@pytest.mark.skipif(sys.platform == "win32", reason="non-Windows behaviour")
def test_cli_non_windows_exit_code() -> None:
    res = runner.invoke(app, ["scan"])
    assert res.exit_code == EXIT_NOT_WINDOWS
