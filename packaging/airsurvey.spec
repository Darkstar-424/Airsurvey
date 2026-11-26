# PyInstaller spec: builds two single-file executables.
#   dist/AirSurvey.exe      windowed GUI (no console)
#   dist/airsurvey-cli.exe  console CLI (scan --json/--csv/--watch, sessions, replay, ...)
#
# Build from the repository root on Windows:
#   pyinstaller packaging/airsurvey.spec --clean --noconfirm
#
# PySide6 is handled by PyInstaller's built-in hooks (hook-PySide6.*); this spec only adds
# AirSurvey's package data (OUI CSV, Jinja2 template) and pyqtgraph's lazily imported
# submodules, and excludes Qt modules AirSurvey never uses to keep the binaries small.
# SPECPATH, Analysis, PYZ and EXE are injected by PyInstaller.
# ruff: noqa: F821

import os

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

ROOT = os.path.abspath(os.path.join(SPECPATH, ".."))

datas = collect_data_files("airsurvey", includes=["oui/data/*.csv", "export/templates/*.j2"])
hiddenimports = collect_submodules(
    "pyqtgraph",
    filter=lambda name: not any(x in name for x in (".opengl", ".examples", ".jupyter", ".canvas")),
) + collect_submodules("airsurvey")
excludes = [
    "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.QtWebEngineQuick", "PySide6.Qt3DCore",
    "PySide6.QtQuick", "PySide6.QtQml", "PySide6.QtMultimedia", "PySide6.QtPdf", "PySide6.QtCharts",
    "PySide6.QtDataVisualization", "PySide6.QtBluetooth", "PySide6.QtPositioning", "PySide6.QtSql",
    "PyQt5", "PyQt6", "tkinter", "matplotlib", "IPython", "pkg_resources", "setuptools",
]


def build(entry, name, console):
    a = Analysis(
        [os.path.join(SPECPATH, entry)],
        pathex=[ROOT],
        datas=datas,
        hiddenimports=hiddenimports,
        excludes=excludes,
        noarchive=False,
    )
    pyz = PYZ(a.pure)
    # Passing binaries and datas to EXE (and no COLLECT) produces a one-file executable.
    return EXE(
        pyz, a.scripts, a.binaries, a.datas, [],
        name=name, console=console, upx=False, strip=False, debug=False,
        disable_windowed_traceback=False,
    )


gui_exe = build("airsurvey_gui_entry.py", "AirSurvey", console=False)
cli_exe = build("airsurvey_cli_entry.py", "airsurvey-cli", console=True)
