"""Loose files: the recycle bin, Temp, Downloads and the Minecraft logs."""
from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

from core import signatures
from core.config import user_dirs
from core.finding import Finding, INFO, WARNING, DETECTED

INTERESTING = (".exe", ".jar", ".dll", ".bat", ".ps1", ".msi", ".zip")
RECENT_SECONDS = 14 * 24 * 3600


def _recent(path: Path, seconds: int = RECENT_SECONDS) -> bool:
    try:
        return (datetime.now().timestamp() - path.stat().st_mtime) < seconds
    except OSError:
        return False


def _walk_capped(root: Path, max_files: int = 3000) -> list:
    out = []
    if not root.is_dir():
        return out
    try:
        for entry in os.scandir(root):
            if len(out) >= max_files:
                break
            try:
                if entry.is_file() and entry.name.lower().endswith(INTERESTING):
                    out.append(Path(entry.path))
            except OSError:
                continue
    except OSError:
        pass
    return out


def run(ctx) -> list:
    out: list = []
    dirs = user_dirs()

    # 1. Recycle bin, which is where a deleted client usually lands.
    recycle_roots = []
    for drive in ("C:", "D:", "E:"):
        candidate = Path(drive + "\\$Recycle.Bin")
        if candidate.is_dir():
            recycle_roots.append(candidate)

    recycle_hits = 0
    for root in recycle_roots:
        if ctx.stopped():
            break
        for entry in _walk_capped(root):
            hits = signatures.all_matches(entry.name, ctx.signatures, "processes")
            if not hits:
                continue
            entry_sig = hits[0]
            recycle_hits += 1
            out.append(
                Finding(
                    module="files",
                    title=str(entry_sig.get("name", entry.name)) + " in the recycle bin",
                    detail=str(entry),
                    severity=str(entry_sig.get("severity", WARNING)),
                    category="file_activity",
                    signature=str(entry_sig.get("match", "")),
                    evidence={"path": str(entry), "source": "recycle-bin"},
                    tags=["recycle-bin", "deleted"],
                )
            )

    # 2. Temp and Downloads, where a dropped client runs from.
    for label, folder in (("Temp", dirs["temp"]), ("Downloads", dirs["downloads"])):
        flagged_here = 0
        for entry in _walk_capped(folder):
            hits = signatures.all_matches(entry.name, ctx.signatures, "processes")
            if not hits:
                continue
            flagged_here += 1
            entry_sig = hits[0]
            out.append(
                Finding(
                    module="files",
                    title=str(entry_sig.get("name", entry.name)) + " sitting in " + label,
                    detail=str(entry),
                    severity=str(entry_sig.get("severity", WARNING)),
                    category="file_activity",
                    signature=str(entry_sig.get("match", "")),
                    evidence={"path": str(entry), "source": label.lower()},
                    tags=[label.lower()],
                )
            )
        if flagged_here == 0:
            out.append(
                Finding(
                    module="files",
                    title="Nothing flagged in " + label,
                    detail=str(folder),
                    severity=INFO,
                    category="file_activity",
                    evidence={"folder": str(folder), "flagged": 0},
                )
            )

    # 3. Minecraft logs: a client name often appears in chat or crash logs.
    mc = dirs["minecraft"]
    logs = mc / "logs" / "latest.log"
    if logs.is_file():
        try:
            text = logs.read_text(encoding="utf-8", errors="ignore")[-400_000:].lower()
        except OSError:
            text = ""
        if text:
            for entry in ctx.signatures.get("memory_strings", []):
                needle = str(entry.get("match", "")).lower()
                if not needle or entry.get("severity") == "clean":
                    continue
                if signatures.match_web(text, {"memory_strings": [entry]}, "memory_strings"):
                    out.append(
                        Finding(
                            module="files",
                            title=str(entry.get("name", needle)) + " named in latest.log",
                            detail=str(logs),
                            severity=WARNING,
                            category="file_activity",
                            signature=needle,
                            evidence={"log": str(logs), "signature": needle},
                            tags=["log"],
                        )
                    )

    if recycle_hits == 0:
        out.append(
            Finding(
                module="files",
                title="No flagged executables in the recycle bin",
                detail="",
                severity=INFO,
                category="file_activity",
            )
        )

    return out
