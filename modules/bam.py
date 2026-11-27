"""BAM: the last execution time of every binary, kept by the kernel."""
from __future__ import annotations

import os
import subprocess
import winreg
from datetime import datetime, timedelta, timezone

from core import signatures
from core.finding import Finding, INFO, WARNING


def _current_sids() -> list:
    """SIDs that have a BAM entry."""
    out = []
    try:
        base = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings",
        )
    except OSError:
        try:
            base = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services\bam\UserSettings",
            )
        except OSError:
            return out
    try:
        index = 0
        while True:
            try:
                out.append(winreg.EnumKey(base, index))
            except OSError:
                break
            index += 1
    finally:
        winreg.CloseKey(base)
    return out


def _filetime_to_dt(raw: bytes):
    if not raw or len(raw) < 8:
        return ""
    value = int.from_bytes(raw[:8], "little")
    if value == 0:
        return ""
    try:
        return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value / 10)).isoformat()
    except Exception:
        return ""


def run(ctx) -> list:
    out: list = []
    sids = _current_sids()
    if not sids:
        out.append(
            Finding(
                module="bam",
                title="No BAM execution history",
                detail="Either the key is protected, or execution history was cleared",
                severity=INFO,
                category="file_activity",
                tags=["precondition"],
            )
        )
        return out

    total = 0
    flagged = 0
    for sid in sids:
        for root in (
            r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\\" + sid,
            r"SYSTEM\CurrentControlSet\Services\bam\UserSettings\\" + sid,
        ):
            if ctx.stopped():
                break
            try:
                key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root)
            except OSError:
                continue
            try:
                index = 0
                while True:
                    try:
                        name, value, _kind = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    index += 1
                    total += 1
                    exe = name.split("\\")[-1]
                    hits = signatures.all_matches(exe, ctx.signatures, "processes")
                    if not hits:
                        continue
                    flagged += 1
                    entry = hits[0]
                    out.append(
                        Finding(
                            module="bam",
                            title=str(entry.get("name", exe)) + " was executed",
                            detail=name,
                            severity=str(entry.get("severity", WARNING)),
                            category="file_activity",
                            signature=str(entry.get("match", "")),
                            evidence={
                                "path": name,
                                "serid": sid,
                                "last_executed": _filetime_to_dt(value if isinstance(value, bytes) else b""),
                            },
                            tags=["bam", str(entry.get("kind", ""))],
                        )
                    )
            finally:
                winreg.CloseKey(key)

    out.append(
        Finding(
            module="bam",
            title="%d BAM entries, %d matched a signature" % (total, flagged),
            detail="BAM records every executable the kernel started, even one deleted afterwards",
            severity=INFO if flagged == 0 else WARNING,
            category="file_activity",
            evidence={"count": total, "flagged": flagged},
        )
    )
    return out
