"""Read the Minecraft JVM heap and look for client artefacts.

This is the part that catches a client whose files were renamed or deleted:
the loaded classes and their strings are still in memory until the game closes.
"""
from __future__ import annotations

import time

from core import signatures, winapi
from core.config import DEFAULT_MEMORY_BUDGET, MEMORY_CHUNK, MEMORY_OVERLAP
from core.finding import Finding, INFO, WARNING, DETECTED, CLEAN

TARGETS = ("javaw.exe", "java.exe")
MAX_HITS_PER_SIGNATURE = 4


def _targets(ctx) -> list:
    """Java processes that are actually running Minecraft.

    A JVM without the game in its command line is some other application, and
    walking its heap would burn the time budget for nothing.
    """
    out = []
    from .processes import command_line

    for proc in winapi.list_processes():
        name = (proc["name"] or "").lower()
        if name not in TARGETS:
            continue
        cmd = command_line(proc["pid"]).lower()
        looks_like_game = any(
            token in cmd for token in ("minecraft", "net.minecraft", "fabric", "forge", "lunar", "badlion")
        )
        if looks_like_game or proc["pid"] == int(ctx.get("force_pid", -1)):
            proc["command"] = cmd
            out.append(proc)
    return out


def _scan_process(ctx, proc, patterns, budget, modules) -> tuple[list, int]:
    """Return (hits, bytes_read). A hit is (signature_entry, address, encoding)."""
    hits: list = []
    hits_by_sig: dict = {}
    bytes_read = 0
    handle = winapi.open_process(proc["pid"])
    if not handle:
        return hits, 0

    try:
        deadline = time.time() + float(ctx.get("memory_seconds", 90))
        for base, size in winapi.iter_readable_regions(handle):
            if ctx.stopped() or bytes_read >= budget or time.time() > deadline:
                break
            # Skip absurd regions such as reserved graphics apertures.
            if size > 1024 * 1024 * 1024:
                continue
            offset = 0
            while offset < size:
                if ctx.stopped() or bytes_read >= budget or time.time() > deadline:
                    break
                chunk_size = min(MEMORY_CHUNK, size - offset)
                data = winapi.read_memory(handle, base + offset, chunk_size)
                if data:
                    bytes_read += len(data)
                    lowered = data.lower()
                    for needle_lower, entry in patterns:
                        if hits_by_sig.get(id(entry), 0) >= MAX_HITS_PER_SIGNATURE:
                            continue
                        idx = lowered.find(needle_lower)
                        while idx != -1:
                            if hits_by_sig.get(id(entry), 0) >= MAX_HITS_PER_SIGNATURE:
                                break
                            address = base + offset + idx
                            hits_by_sig[id(entry)] = hits_by_sig.get(id(entry), 0) + 1
                            hits.append(
                                (
                                    entry,
                                    address,
                                    winapi.module_for_address(modules, address),
                                )
                            )
                            idx = lowered.find(needle_lower, idx + len(needle_lower))
                    pct = min(99.0, (bytes_read / float(budget)) * 100.0) if budget else 0.0
                    ctx.emit("memory", "scanned %.0f MB of %s" % (bytes_read / 1e6, proc["name"]), pct)
                offset += max(1, len(data) - MEMORY_OVERLAP) if data and len(data) > MEMORY_OVERLAP else chunk_size
    finally:
        winapi.close_handle(handle)

    return hits, bytes_read


# Java extracts its own natives into Temp, so a temp path alone means nothing.
# These prefixes are the bundles every launcher and mod loader ships.
NATIVE_BUNDLES = (
    "jna", "jinput", "lwjgl", "libopus", "librnnoise", "libspeex", "liblame",
    "discord", "glfw", "openal", "sodium", "netty", "tcnative", "jline",
)


def _suspicious_modules(modules: list) -> list:
    """Modules that are not where a legitimate native belongs.

    A DLL read out of Temp is normal for Minecraft. What is not normal is one
    loaded from Temp that no longer exists on disk, because that image only
    lives in the process now, which is what an injected payload looks like.
    """
    import os

    out = []
    for mod in modules:
        path = mod.get("path") or ""
        lowered = path.lower()
        if not lowered:
            continue
        in_temp = "\\temp\\" in lowered or "\\downloads\\" in lowered
        if not in_temp:
            continue
        name = (mod.get("name") or "").lower()
        if any(name.startswith(prefix) or prefix in name for prefix in NATIVE_BUNDLES):
            continue
        out.append({**mod, "missing": not os.path.exists(path)})
    return out


def run(ctx) -> list:
    out: list = []
    sigs = ctx.signatures
    targets = _targets(ctx)
    if not targets:
        out.append(
            Finding(
                module="memory",
                title="Memory scan skipped, no java process running",
                detail="Start Minecraft, stay on the server, then run a new scan",
                severity=WARNING,
                category="suspicious",
                tags=["precondition"],
            )
        )
        return out

    patterns = []
    for raw, entry in signatures.memory_patterns(sigs):
        patterns.append((raw.lower(), entry))

    budget = int(ctx.get("memory_budget", DEFAULT_MEMORY_BUDGET))
    total_hits = 0
    total_bytes = 0
    clean_hits = []

    for proc in targets:
        ctx.emit("memory", "attaching to " + proc["name"] + " (" + str(proc["pid"]) + ")", 0)
        modules = winapi.list_modules(proc["pid"])
        hits, read = _scan_process(ctx, proc, patterns, budget, modules)
        total_bytes += read

        # One finding per signature, with every address gathered under it.
        grouped: dict = {}
        for entry, address, mod_name in hits:
            key = str(entry.get("name", ""))
            grouped.setdefault(key, {"entry": entry, "addresses": [], "modules": set()})
            grouped[key]["addresses"].append(address)
            if mod_name:
                grouped[key]["modules"].add(mod_name)

        for key, group in grouped.items():
            entry = group["entry"]
            sev = str(entry.get("severity", WARNING))
            if sev == CLEAN:
                clean_hits.append(key)
                continue
            total_hits += 1
            addr_list = ", ".join("0x%X" % a for a in group["addresses"][:MAX_HITS_PER_SIGNATURE])
            out.append(
                Finding(
                    module="memory",
                    title=key + " found in " + proc["name"] + " memory",
                    detail=addr_list,
                    severity=sev,
                    category="suspicious",
                    signature=str(entry.get("match", "")),
                    evidence={
                        "pid": proc["pid"],
                        "name": key,
                        "signature": entry.get("match", ""),
                        "addresses": ["0x%X" % a for a in group["addresses"][:MAX_HITS_PER_SIGNATURE]],
                        "modules": sorted(group["modules"]),
                        "kind": entry.get("kind", ""),
                        "note": entry.get("note", ""),
                        "hits": len(group["addresses"]),
                    },
                    tags=["memory", str(entry.get("kind", ""))],
                )
            )

        for mod in _suspicious_modules(modules):
            missing = bool(mod.get("missing"))
            out.append(
                Finding(
                    module="memory",
                    title=(
                        "Module loaded from Temp, file no longer exists"
                        if missing
                        else "Unrecognised module loaded from Temp"
                    ),
                    detail=mod.get("path", ""),
                    severity=DETECTED if missing else WARNING,
                    category="suspicious",
                    signature="module-path",
                    evidence={
                        "module": mod.get("name"),
                        "path": mod.get("path"),
                        "pid": proc["pid"],
                        "onDisk": not missing,
                    },
                    tags=["injection"],
                )
            )

    if total_hits == 0:
        detail = "Read %.0f MB across %d process(es)" % (total_bytes / 1e6, len(targets))
        if clean_hits:
            detail += ". Known-good markers present: " + ", ".join(sorted(set(clean_hits))[:4])
        out.append(
            Finding(
                module="memory",
                title="No client signatures in JVM memory",
                detail=detail,
                severity=CLEAN,
                category="suspicious",
                tags=["memory"],
            )
        )

    return out
