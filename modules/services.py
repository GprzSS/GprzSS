"""Services and drivers, with the ones a cheat turns off called out."""
from __future__ import annotations

import json
import subprocess

from core import signatures
from core.finding import Finding, INFO, WARNING, DETECTED


def _services() -> list:
    try:
        out = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Get-CimInstance Win32_Service | "
                "Select-Object Name,DisplayName,State,StartMode,PathName | "
                "ConvertTo-Json -Compress",
            ],
            capture_output=True,
            text=True,
            timeout=40,
            creationflags=0x08000000,
        ).stdout.strip()
        if not out:
            return []
        data = json.loads(out)
        return data if isinstance(data, list) else [data]
    except Exception:
        return []


def _drivers() -> list:
    try:
        out = subprocess.run(
            ["driverquery", "/fo", "csv", "/nh"],
            capture_output=True,
            text=True,
            timeout=30,
            creationflags=0x08000000,
        ).stdout
    except Exception:
        return []
    rows = []
    for line in out.splitlines():
        parts = [p.strip().strip('"') for p in line.split('","')]
        if len(parts) >= 2:
            rows.append({"module": parts[0].strip('"'), "name": parts[1]})
    return rows


def run(ctx) -> list:
    out: list = []
    services = _services()
    if not services:
        out.append(
            Finding(
                module="services",
                title="Service list unavailable",
                detail="Get-CimInstance returned nothing, likely blocked by policy",
                severity=INFO,
                category="system",
                tags=["precondition"],
            )
        )
    flagged = 0
    for svc in services:
        if ctx.stopped():
            break
        name = str(svc.get("Name") or "")
        state = str(svc.get("State") or "")
        start_mode = str(svc.get("StartMode") or "")
        sig = signatures.service_signature(name, ctx.signatures)
        if not sig:
            continue
        disabled = start_mode.lower() == "disabled" or state.lower() == "stopped"
        if not disabled:
            continue
        flagged += 1
        out.append(
            Finding(
                module="services",
                title=name + " is " + ("disabled" if start_mode.lower() == "disabled" else "stopped"),
                detail=str(sig.get("note", "")),
                severity=str(sig.get("severity", WARNING)),
                category="system",
                signature=name,
                evidence={
                    "service": name,
                    "display": svc.get("DisplayName"),
                    "state": state,
                    "start_mode": start_mode,
                    "path": svc.get("PathName"),
                },
                tags=["service", "antiforensic"],
            )
        )

    drivers = _drivers()
    for drv in drivers[:400]:
        sig = signatures.service_signature(drv.get("module", ""), ctx.signatures)
        if sig:
            out.append(
                Finding(
                    module="services",
                    title=drv.get("module", "") + " driver is loaded",
                    detail=str(sig.get("note", "")),
                    severity=str(sig.get("severity", WARNING)),
                    category="system",
                    signature=drv.get("module", ""),
                    evidence={"module": drv.get("module"), "name": drv.get("name")},
                    tags=["driver"],
                )
            )

    out.append(
        Finding(
            module="services",
            title="%d services checked, %d turned off" % (len(services), flagged),
            detail="Turned-off telemetry services are the usual cover for a cleanup",
            severity="clean" if flagged == 0 else WARNING,
            category="system",
            evidence={"services": len(services), "flagged": flagged, "drivers": len(drivers)},
        )
    )
    return out
