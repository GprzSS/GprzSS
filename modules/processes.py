"""Every running process, matched against the signature database."""
from __future__ import annotations

import os

from core import signatures, winapi
from core.config import user_dirs
from core.finding import Finding, INFO, WARNING, DETECTED, CLEAN

MINECRAFT_NAMES = {"javaw.exe", "java.exe", "minecraft.windows.exe", "minecraftlauncher.exe"}


def command_line(pid: int) -> str:
    """Full command line of a pid, read through CIM."""
    try:
        import subprocess

        out = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-CimInstance Win32_Process -Filter 'ProcessId=%d').CommandLine" % pid,
            ],
            capture_output=True,
            text=True,
            timeout=8,
            creationflags=0x08000000,
        ).stdout.strip()
        return out
    except Exception:
        return ""


def run(ctx) -> list:
    out: list = []
    sigs = ctx.signatures
    procs = winapi.list_processes()
    dirs = user_dirs()
    seen_minecraft = False

    for proc in procs:
        name = proc["name"] or ""
        if not name or name.lower() in ("system idle process", "system"):
            continue
        hit = signatures.match_name(name, sigs, "processes")
        is_minecraft = name.lower() in MINECRAFT_NAMES
        if is_minecraft:
            seen_minecraft = True

        if not hit and not is_minecraft:
            continue

        handle = winapi.open_process(proc["pid"])
        path = winapi.process_path(handle) if handle else ""
        if handle:
            winapi.close_handle(handle)

        if hit:
            sev = str(hit.get("severity", WARNING))
            out.append(
                Finding(
                    module="processes",
                    title=str(hit.get("name", name)) + " is running",
                    detail=path or name,
                    severity=sev,
                    category="suspicious",
                    signature=str(hit.get("match", "")),
                    evidence={
                        "pid": proc["pid"],
                        "ppid": proc["ppid"],
                        "process": name,
                        "path": path,
                        "kind": hit.get("kind", ""),
                        "note": hit.get("note", ""),
                    },
                    tags=[str(hit.get("kind", "process"))],
                )
            )
            continue

        if is_minecraft:
            cmd = command_line(proc["pid"])
            modded = "--tweakClass" in cmd or "fabric" in cmd.lower() or "forge" in cmd.lower()
            out.append(
                Finding(
                    module="processes",
                    title="Minecraft process: " + name,
                    detail=path or name,
                    severity=INFO,
                    category="suspicious",
                    signature="javaw",
                    evidence={
                        "pid": proc["pid"],
                        "ppid": proc["ppid"],
                        "command": cmd[:1200],
                        "modded": modded,
                    },
                    tags=["minecraft"],
                )
            )

    cheat_count = sum(1 for x in out if x.severity == DETECTED)
    if not seen_minecraft:
        out.append(
            Finding(
                module="processes",
                title="No Minecraft process is running",
                detail="Run the game first, then rescan, so the JVM memory scan has something to read",
                severity=WARNING,
                category="suspicious",
                tags=["precondition"],
            )
        )
    elif cheat_count == 0:
        out.append(
            Finding(
                module="processes",
                title="No flagged process names in the process list",
                detail="Names alone prove little, the memory scan is the part that matters",
                severity=CLEAN,
                category="suspicious",
            )
        )

    return out
