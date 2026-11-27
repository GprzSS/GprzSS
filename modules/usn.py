"""The USN change journal: files that were deleted off the volume."""
from __future__ import annotations

import os
import re
import subprocess

from core import signatures
from core.finding import Finding, INFO, WARNING, DETECTED

MAX_BYTES = 48 * 1024 * 1024
INTERESTING = (".exe", ".jar", ".dll", ".bat", ".ps1", ".zip")
DELETE_REASON = "0x80000200"


def _read_journal(drive: str) -> str:
    """Stream the journal as CSV, capped so a busy volume cannot hang the scan."""
    cmd = ["fsutil", "usn", "readjournal", drive, "csv"]
    collected = []
    size = 0
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            creationflags=0x08000000,
        )
    except OSError:
        return ""
    try:
        for raw in proc.stdout:
            line = raw.decode("utf-8", "ignore")
            if any(token in line.lower() for token in INTERESTING):
                collected.append(line)
                size += len(line)
                if size > MAX_BYTES:
                    break
    finally:
        try:
            proc.kill()
        except Exception:
            pass
    return "".join(collected)


def _parse(line: str) -> dict | None:
    parts = [p.strip().strip('"') for p in line.split(",")]
    if len(parts) < 6:
        return None
    return {
        "usn": parts[0],
        "file": parts[1],
        "reason": parts[2] if parts[2].startswith("0x") else "",
        "timestamp": parts[3] if re.match(r"\d", parts[3]) else "",
        "raw": line.strip(),
    }


def run(ctx) -> list:
    out: list = []
    drive = (os.environ.get("SystemDrive") or "C:") + "\\"
    ctx.emit("usn", "reading the change journal on " + drive, 0)
    text = _read_journal(drive)
    if not text:
        out.append(
            Finding(
                module="usn",
                title="Change journal is empty or unreadable",
                detail="fsutil needs Administrator, and the journal can be deleted with fsutil usn deletejournal",
                severity=WARNING,
                category="file_activity",
                tags=["precondition"],
            )
        )
        return out

    deleted = []
    for line in text.splitlines():
        record = _parse(line)
        if not record:
            continue
        name = record["file"].split("\\")[-1]
        if not name or "." not in name:
            continue
        if not name.lower().endswith(INTERESTING):
            continue
        if DELETE_REASON in record["reason"] or "delete" in record["raw"].lower():
            deleted.append(record)

    flagged = 0
    for record in deleted[:400]:
        name = record["file"].split("\\")[-1]
        hits = signatures.all_matches(name, ctx.signatures, "processes")
        if not hits:
            flagged += 0
            continue
        entry = hits[0]
        flagged += 1
        out.append(
            Finding(
                module="usn",
                title=str(entry.get("name", name)) + " was created and deleted",
                detail=record["file"],
                severity=DETECTED if entry.get("severity") == DETECTED else WARNING,
                category="file_activity",
                signature=str(entry.get("match", "")),
                evidence={
                    "file": record["file"],
                    "usn": record["usn"],
                    "reason": record["reason"],
                    "timestamp": record["timestamp"],
                },
                tags=["usn", "deleted"],
            )
        )

    out.append(
        Finding(
            module="usn",
            title="%d deleted executables in the journal, %d matched" % (len(deleted), flagged),
            detail="A file deleted seconds after it ran is the classic cleanup move",
            severity=INFO if flagged == 0 else WARNING,
            category="file_activity",
            evidence={"deleted": len(deleted), "flagged": flagged},
        )
    )
    return out
