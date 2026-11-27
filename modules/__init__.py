"""Scan modules, in the order the report reads them."""
from __future__ import annotations

from . import (
    accounts,
    amcache,
    bam,
    browsers,
    files,
    memory,
    mods,
    prefetch,
    processes,
    services,
    system,
    usn,
)

# key, label, section, weight (roughly the share of the scan clock)
MODULES = [
    ("system", "System Baseline", "overview", 3),
    ("processes", "Running Processes", "suspicious", 8),
    ("memory", "JVM Memory Scan", "suspicious", 30),
    ("prefetch", "Prefetch History", "file_activity", 8),
    ("amcache", "Amcache Register", "file_activity", 10),
    ("bam", "Execution History", "file_activity", 5),
    ("usn", "Deleted Executables", "file_activity", 12),
    ("browsers", "Browser Artifacts", "file_activity", 6),
    ("files", "Filesystem Traces", "file_activity", 6),
    ("services", "Services and Drivers", "system", 5),
    ("accounts", "Accounts", "accounts", 4),
    ("mods", "Minecraft Mods", "tools", 7),
]

BY_KEY = {
    "system": system,
    "processes": processes,
    "memory": memory,
    "prefetch": prefetch,
    "amcache": amcache,
    "bam": bam,
    "usn": usn,
    "browsers": browsers,
    "files": files,
    "services": services,
    "accounts": accounts,
    "mods": mods,
}


def run_all(ctx) -> None:
    """Run every module in order, appending findings to ctx.findings."""
    for key, label, section, _weight in MODULES:
        if ctx.stopped():
            break
        ctx.emit(key, "starting " + label, -1)
        module = BY_KEY[key]
        try:
            produced = module.run(ctx) or []
        except Exception as exc:  # a broken module must never kill the scan
            from core.finding import Finding, WARNING

            produced = [
                Finding(
                    module=key,
                    title=label + " could not complete",
                    detail=str(exc)[:300],
                    severity=WARNING,
                    category=section,
                )
            ]
        for finding in produced:
            finding.module = key
            if not finding.category or finding.category == "general":
                finding.category = section
        ctx.findings.extend(produced)
