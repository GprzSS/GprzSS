"""Parse Prefetch files for what ran recently, including deleted binaries."""
from __future__ import annotations

import os
import struct
from datetime import datetime, timedelta, timezone

from core import signatures
from core.config import user_dirs
from core.finding import Finding, INFO, WARNING, DETECTED

MAX_FILES = 400
MIN_RUNS = 1


def _filetime_to_dt(value: int):
    if not value:
        return None
    try:
        return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value / 10)
    except Exception:
        return None


def _read_prefetch(path: str) -> dict | None:
    """Extract the executable name, run count and last run time.

    The format is undocumented and versioned, so this reads the fields whose
    offsets have been stable since Windows 7 and falls back to a name derived
    from the file name when the header does not parse.
    """
    try:
        with open(path, "rb") as fh:
            data = fh.read(4096)
    except OSError:
        return None
    if len(data) < 84 or data[4:8] != b"SCCA":
        return None

    version = struct.unpack_from("<I", data, 0)[0]
    name = ""
    run_count = 0
    last_run = None

    try:
        if version == 17:  # Windows 7
            name = data[16:76].split(b"\x00", 1)[0].decode("utf-16-le", "ignore")
            run_count = struct.unpack_from("<I", data, 0x98)[0]
            last_run = _filetime_to_dt(struct.unpack_from("<Q", data, 0x80)[0])
        elif version == 23:  # Windows 8 / 8.1
            name = data[16:76].split(b"\x00", 1)[0].decode("utf-16-le", "ignore")
            run_count = struct.unpack_from("<I", data, 0xD0)[0]
            last_run = _filetime_to_dt(struct.unpack_from("<Q", data, 0xB0)[0])
        elif version in (26, 30, 31, 33):  # Windows 10 / 11
            name_offset = struct.unpack_from("<I", data, 0x84)[0]
            name_chars = 60
            raw_name = data[name_offset : name_offset + name_chars * 2]
            # Decode first: splitting the raw bytes on a null pair can cut an
            # odd-aligned character in half and lose the last letter.
            name = raw_name.decode("utf-16-le", "ignore").split("\x00", 1)[0]
            last_run = _filetime_to_dt(struct.unpack_from("<Q", data, 0x80)[0])
            run_count = struct.unpack_from("<I", data, 0x98)[0] if len(data) > 0x9C else 0
    except (struct.error, UnicodeDecodeError):
        pass

    if not name:
        stem = os.path.basename(path)
        name = stem.split("-")[0] + ".EXE"

    return {
        "name": name,
        "path": path,
        "run_count": int(run_count),
        "last_run": last_run.isoformat() if last_run else "",
        "version": version,
    }


def run(ctx) -> list:
    out: list = []
    dirs = user_dirs()
    pf_dir = dirs["windir"] / "Prefetch"
    if not pf_dir.is_dir():
        out.append(
            Finding(
                module="prefetch",
                title="Prefetch folder is not readable",
                detail=str(pf_dir) + " (needs Administrator, or prefetch is disabled)",
                severity=WARNING,
                category="file_activity",
                tags=["precondition"],
            )
        )
        return out

    entries = []
    try:
        names = [p for p in os.listdir(pf_dir) if p.lower().endswith(".pf")]
    except OSError as exc:
        names = []
        out.append(
            Finding(
                module="prefetch",
                title="Prefetch folder denied",
                detail=str(exc),
                severity=WARNING,
                category="file_activity",
            )
        )

    for index, filename in enumerate(names[:MAX_FILES]):
        if ctx.stopped():
            break
        record = _read_prefetch(str(pf_dir / filename))
        if record:
            entries.append(record)
        if index % 25 == 0:
            ctx.emit("prefetch", "parsed %d of %d prefetch entries" % (index, min(len(names), MAX_FILES)), index)

    entries.sort(key=lambda e: e["last_run"], reverse=True)

    flagged = 0
    for record in entries:
        hits = signatures.all_matches(record["name"], ctx.signatures, "processes")
        if not hits:
            continue
        flagged += 1
        entry = hits[0]
        out.append(
            Finding(
                module="prefetch",
                title=str(entry.get("name", record["name"])) + " was executed",
                detail=record["name"] + "  last run " + (record["last_run"] or "unknown"),
                severity=str(entry.get("severity", WARNING)),
                category="file_activity",
                signature=str(entry.get("match", "")),
                evidence={
                    "prefetch": record["path"],
                    "name": record["name"],
                    "run_count": record["run_count"],
                    "last_run": record["last_run"],
                    "note": entry.get("note", ""),
                },
                tags=["prefetch", str(entry.get("kind", ""))],
            )
        )

    out.append(
        Finding(
            module="prefetch",
            title="%d prefetch entries, %d matched a signature" % (len(entries), flagged),
            detail="Prefetch only exists when the Windows feature is enabled",
            severity=INFO if flagged == 0 else WARNING,
            category="file_activity",
            evidence={"count": len(entries), "flagged": flagged},
        )
    )
    return out
