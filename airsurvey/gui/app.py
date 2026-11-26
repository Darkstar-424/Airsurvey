"""GUI entry point."""

from __future__ import annotations

import argparse
import os
import sys

os.environ.setdefault("PYQTGRAPH_QT_LIB", "PySide6")


def run(demo: bool = False, backend: str = "auto") -> int:
    """Start the Qt event loop; returns the exit code."""
    from PySide6.QtWidgets import QApplication

    from .main_window import MainWindow

    app = QApplication.instance() or QApplication(sys.argv)
    assert isinstance(app, QApplication)
    app.setApplicationName("AirSurvey")
    app.setOrganizationName("AirSurvey")
    win = MainWindow("demo" if demo else backend)
    win.show()
    return int(app.exec())


def main() -> None:
    """``airsurvey-gui`` console/gui script."""
    p = argparse.ArgumentParser(prog="airsurvey-gui")
    p.add_argument("--demo", action="store_true", help="synthetic data (any OS)")
    p.add_argument("--backend", default="auto", choices=["auto", "native", "netsh"])
    args = p.parse_args()
    sys.exit(run(args.demo, args.backend))


if __name__ == "__main__":
    main()
