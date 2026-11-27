"""Paths, constants and runtime options for a scan."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

APP_NAME = "GprzSS"
VERSION = "1.0.0"
ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
UI_DIR = ROOT / "ui"

# How much of one process image the memory scanner will walk through, in bytes.
DEFAULT_MEMORY_BUDGET = 512 * 1024 * 1024
MEMORY_CHUNK = 4 * 1024 * 1024
MEMORY_OVERLAP = 4096


@dataclass
class ScanContext:
    """Everything a module needs, plus the knobs the UI can turn."""

    signatures: dict
    options: dict = field(default_factory=dict)
    progress: object = None  # callable(module_key, message, pct)
    cancel: object = None  # callable() -> bool
    findings: list = field(default_factory=list)

    def emit(self, module_key: str, message: str, pct: float = -1.0) -> None:
        if callable(self.progress):
            self.progress(module_key, message, pct)

    def stopped(self) -> bool:
        return bool(callable(self.cancel) and self.cancel())

    def get(self, key, default=None):
        return self.options.get(key, default)


def user_dirs() -> dict:
    """Folders the file modules look at, resolved for the current user."""
    home = Path(os.environ.get("USERPROFILE", str(Path.home())))
    appdata = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
    local = Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local"))
    temp = Path(os.environ.get("TEMP", local / "Temp"))
    return {
        "home": home,
        "appdata": appdata,
        "local": local,
        "temp": temp,
        "downloads": home / "Downloads",
        "desktop": home / "Desktop",
        "documents": home / "Documents",
        "minecraft": appdata / ".minecraft",
        "windir": Path(os.environ.get("SystemRoot", r"C:\Windows")),
    }
