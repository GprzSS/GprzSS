"""Machine baseline: who ran this scan, on what, with what protection."""
from __future__ import annotations

import getpass
import os
import platform
import shutil
import socket
from datetime import datetime, timezone

from core import winapi
from core.config import user_dirs
from core.finding import Finding, CLEAN, INFO, WARNING, DETECTED


def _uptime_hours() -> float:
    try:
        import ctypes

        ticks = ctypes.windll.kernel32.GetTickCount64()
        return ticks / 1000.0 / 3600.0
    except Exception:
        return 0.0


def _defender_off() -> bool | None:
    """Real-time protection state, or None when we cannot tell."""
    try:
        import subprocess

        out = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-MpComputerStatus).RealTimeProtectionEnabled",
            ],
            capture_output=True,
            text=True,
            timeout=12,
            creationflags=0x08000000,
        ).stdout.strip().lower()
        if out in ("true", "false"):
            return out == "false"
    except Exception:
        pass
    return None


def run(ctx) -> list:
    out: list = []
    dirs = user_dirs()

    host = socket.gethostname()
    out.append(
        Finding(
            module="system",
            title="Scanned " + host + " as " + getpass.getuser(),
            detail="Privilege level: " + ("Administrator" if winapi.is_admin() else "Standard user"),
            severity=INFO,
            category="overview",
            evidence={
                "host": host,
                "user": getpass.getuser(),
                "admin": winapi.is_admin(),
            },
        )
    )

    build = platform.version()
    release = platform.release()
    arch = platform.machine()
    out.append(
        Finding(
            module="system",
            title="Windows " + release + " build " + build,
            detail=arch + " architecture, uptime " + ("%.1f" % _uptime_hours()) + " hours",
            severity=INFO,
            category="overview",
            evidence={"release": release, "build": build, "arch": arch},
        )
    )

    total, used, free = shutil.disk_usage(os.environ.get("SystemDrive", "C:") + "\\")
    out.append(
        Finding(
            module="system",
            title="System drive %.0f GB free of %.0f GB" % (free / 1e9, total / 1e9),
            detail="A nearly full drive is a common reason artefacts go missing",
            severity=INFO,
            category="overview",
        )
    )

    if not winapi.is_admin():
        out.append(
            Finding(
                module="system",
                title="Not running as Administrator",
                detail=(
                    "GprzSS asks Windows for elevation on every launch, so this run either had the UAC prompt declined "
                    "or was started with --no-elevate. The memory scan of javaw.exe and several registry hives are skipped."
                ),
                severity=WARNING,
                category="overview",
                tags=["elevation"],
            )
        )
    else:
        got_debug = winapi.enable_debug_privilege()
        out.append(
            Finding(
                module="system",
                title="Administrator access, SeDebugPrivilege " + ("granted" if got_debug else "denied"),
                detail="" if got_debug else "Memory scanning will skip processes it cannot open.",
                severity=CLEAN if got_debug else WARNING,
                category="overview",
            )
        )

    defender_off = _defender_off()
    if defender_off is True:
        out.append(
            Finding(
                module="system",
                title="Windows Defender real-time protection is off",
                detail="Frequently disabled before running a cheat client so the injector is not quarantined",
                severity=WARNING,
                category="system",
                tags=["defender"],
            )
        )
    elif defender_off is False:
        out.append(
            Finding(
                module="system",
                title="Windows Defender real-time protection is on",
                detail="",
                severity=CLEAN,
                category="system",
                tags=["defender"],
            )
        )

    return out
