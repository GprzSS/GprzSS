"""Amcache: executables that ran on this machine, with their first-seen time."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import winreg
from datetime import datetime, timedelta, timezone

from core import signatures
from core.config import user_dirs
from core.finding import Finding, INFO, WARNING

HIVE_KEY = r"HKLM\GprzSSAmcache"
MAX_ROWS = 600


def _load_hive(hive_path: str, temp_dir: str) -> str | None:
    """Copy the hive (it is locked) and load it under our own key."""
    copy = os.path.join(temp_dir, "amcache.hve")
    try:
        shutil.copy2(hive_path, copy)
    except OSError:
        return None
    result = subprocess.run(
        ["reg", "load", HIVE_KEY, copy],
        capture_output=True,
        text=True,
        timeout=30,
        creationflags=0x08000000,
    )
    if result.returncode != 0:
        return None
    return copy


def _unload() -> None:
    subprocess.run(
        ["reg", "unload", HIVE_KEY],
        capture_output=True,
        timeout=20,
        creationflags=0x08000000,
    )


def _filetime(value: int):
    if not value:
        return ""
    try:
        return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value / 10)).isoformat()
    except Exception:
        return ""


def run(ctx) -> list:
    out: list = []
    dirs = user_dirs()
    hive_path = str(dirs["windir"] / "AppCompat" / "Programs" / "Amcache.hve")
    if not os.path.exists(hive_path):
        out.append(
            Finding(
                module="amcache",
                title="Amcache hive not present",
                detail=hive_path,
                severity=INFO,
                category="file_activity",
                tags=["precondition"],
            )
        )
        return out

    temp_dir = tempfile.mkdtemp(prefix="gprzss-")
    loaded = _load_hive(hive_path, temp_dir)
    if not loaded:
        out.append(
            Finding(
                module="amcache",
                title="Amcache could not be loaded",
                detail="Run as Administrator to read the AppCompat hive",
                severity=WARNING,
                category="file_activity",
                tags=["precondition"],
            )
        )
        return out

    rows = []
    try:
        base = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"GprzSSAmcache\Root\InventoryApplicationFile")
        index = 0
        while index < MAX_ROWS:
            try:
                sub_name = winreg.EnumKey(base, index)
            except OSError:
                break
            index += 1
            if ctx.stopped():
                break
            try:
                with winreg.OpenKey(base, sub_name) as sub:
                    def get(name):
                        try:
                            return winreg.QueryValueEx(sub, name)[0]
                        except OSError:
                            return None

                    rows.append(
                        {
                            "key": sub_name,
                            "path": get("LowerCaseLongPath") or get("Name") or "",
                            "name": get("Name") or "",
                            "link_date": _filetime(get("LinkDate") or 0),
                            "size": get("Size") or 0,
                        }
                    )
            except OSError:
                continue
            if index % 50 == 0:
                ctx.emit("amcache", "read %d amcache records" % index, -1)
        winreg.CloseKey(base)
    except OSError as exc:
        out.append(
            Finding(
                module="amcache",
                title="Amcache key unreadable",
                detail=str(exc),
                severity=WARNING,
                category="file_activity",
            )
        )
    finally:
        _unload()
        shutil.rmtree(temp_dir, ignore_errors=True)

    flagged = 0
    for row in rows:
        basis = os.path.basename(row["path"] or row["name"] or "")
        hits = signatures.all_matches(basis, ctx.signatures, "processes")
        if not hits:
            continue
        flagged += 1
        entry = hits[0]
        out.append(
            Finding(
                module="amcache",
                title=str(entry.get("name", basis)) + " is in the Amcache",
                detail=row["path"] or row["name"],
                severity=str(entry.get("severity", WARNING)),
                category="file_activity",
                signature=str(entry.get("match", "")),
                evidence={
                    "name": basis,
                    "path": row["path"],
                    "link_date": row["link_date"],
                    "size": row["size"],
                    "note": entry.get("note", ""),
                },
                tags=["amcache", str(entry.get("kind", ""))],
            )
        )

    out.append(
        Finding(
            module="amcache",
            title="%d Amcache records, %d matched a signature" % (len(rows), flagged),
            detail="Amcache keeps executables after the file itself is deleted",
            severity=INFO if flagged == 0 else WARNING,
            category="file_activity",
            evidence={"count": len(rows), "flagged": flagged},
        )
    )
    return out
