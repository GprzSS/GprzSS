"""Every running process, matched against the signature database.

The game is found through core.java, which means it is found under whichever
JDK the player installed: Zulu, Temurin, Oracle, Corretto, anything. The report
names that runtime the way Task Manager does, and flags any java process that
carries no sign of being the game.
"""
from __future__ import annotations

from core import java, signatures, winapi
from core.finding import Finding, INFO, WARNING, DETECTED, CLEAN

command_line = java.command_line


def run(ctx) -> list:
    out: list = []
    sigs = ctx.signatures
    procs = winapi.list_processes()
    runtimes = java.discover(procs=procs)
    by_pid = {proc["pid"]: proc for proc in runtimes}
    games = [proc for proc in runtimes if proc["is_game"] and not proc["launcher"]]
    flagged: set = set()

    for proc in procs:
        name = proc["name"] or ""
        if not name or name.lower() in ("system idle process", "system"):
            continue
        hit = signatures.match_name(name, sigs, "processes")
        if not hit:
            continue

        handle = winapi.open_process(proc["pid"])
        path = winapi.process_path(handle) if handle else ""
        if handle:
            winapi.close_handle(handle)

        flagged.add(proc["pid"])
        runtime = by_pid.get(proc["pid"], {}).get("runtime", "")
        out.append(
            Finding(
                module="processes",
                title=str(hit.get("name", name)) + " is running",
                detail=path or name,
                severity=str(hit.get("severity", WARNING)),
                category="suspicious",
                signature=str(hit.get("match", "")),
                evidence={
                    "pid": proc["pid"],
                    "ppid": proc["ppid"],
                    "process": name,
                    "path": path,
                    "runtime": runtime,
                    "kind": hit.get("kind", ""),
                    "note": hit.get("note", ""),
                },
                tags=[str(hit.get("kind", "process"))],
            )
        )

    for proc in runtimes:
        if proc["pid"] in flagged:
            continue
        evidence = {
            "pid": proc["pid"],
            "process": proc["name"],
            "runtime": proc["runtime"],
            "path": proc["path"],
            "window": proc["title"],
            "command": proc["command"][:1200],
            "detectedBy": proc["why"],
            "workingSetMB": round(proc["size"] / 1e6, 1),
        }
        if proc["launcher"]:
            out.append(
                Finding(
                    module="processes",
                    title="Minecraft Launcher is open",
                    detail=proc["path"] or proc["name"],
                    severity=INFO,
                    category="suspicious",
                    signature="launcher",
                    evidence=evidence,
                    tags=["launcher"],
                )
            )
        elif proc["server"]:
            out.append(
                Finding(
                    module="processes",
                    title="Minecraft server running on " + proc["runtime"],
                    detail=proc["path"] or proc["name"],
                    severity=INFO,
                    category="suspicious",
                    signature="server",
                    evidence=evidence,
                    tags=["minecraft", "server"],
                )
            )
        elif proc["is_game"]:
            out.append(
                Finding(
                    module="processes",
                    title="Minecraft running on " + proc["runtime"],
                    detail=proc["path"] or proc["name"],
                    severity=INFO,
                    category="suspicious",
                    signature="jvm",
                    evidence=evidence,
                    tags=["minecraft", "jvm"],
                )
            )
        else:
            out.append(
                Finding(
                    module="processes",
                    title="Java process with no Minecraft markers: " + proc["runtime"],
                    detail=proc["path"] or proc["name"],
                    severity=INFO,
                    category="suspicious",
                    signature="jvm",
                    evidence=evidence,
                    tags=["jvm"],
                )
            )

    if not games:
        out.append(
            Finding(
                module="processes",
                title="No Minecraft process is running",
                detail=(
                    "Start the game on whichever Java it uses (Zulu, Temurin, Oracl"
                    "e, anything), then rescan so the memory scan has a heap to read"
                ),
                severity=WARNING,
                category="suspicious",
                tags=["precondition"],
            )
        )
    elif not any(f.severity == DETECTED for f in out):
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
