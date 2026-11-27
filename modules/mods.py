"""The mods folder: what is actually in the game's class path."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

from core import signatures
from core.config import user_dirs
from core.finding import Finding, INFO, WARNING, DETECTED, CLEAN

MAX_HASH_BYTES = 64 * 1024 * 1024


def _sha1(path: Path) -> str:
    digest = hashlib.sha1()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                digest.update(chunk)
    except OSError:
        return ""
    return digest.hexdigest()


def run(ctx) -> list:
    out: list = []
    dirs = user_dirs()
    mc = dirs["minecraft"]
    mods_dir = mc / "mods"

    if not mc.is_dir():
        out.append(
            Finding(
                module="mods",
                title="No .minecraft folder for this user",
                detail=str(mc),
                severity=INFO,
                category="tools",
                tags=["precondition"],
            )
        )
        return out

    if not mods_dir.is_dir():
        out.append(
            Finding(
                module="mods",
                title="No mods folder installed",
                detail=str(mods_dir),
                severity=INFO,
                category="tools",
            )
        )
        return out

    jars = sorted(p for p in mods_dir.glob("*.jar"))
    flagged = 0
    for jar in jars:
        hits = signatures.all_matches(jar.name, ctx.signatures, "mods")
        try:
            stat = jar.stat()
        except OSError:
            continue
        entry = hits[0] if hits else None
        if entry:
            flagged += 1
        out.append(
            Finding(
                module="mods",
                title=(str(entry.get("name", jar.name)) if entry else jar.name),
                detail=str(jar),
                severity=str(entry.get("severity", WARNING)) if entry else CLEAN,
                category="tools",
                signature=str(entry.get("match", "")) if entry else "mod",
                evidence={
                    "file": str(jar),
                    "size": stat.st_size,
                    "modified": stat.st_mtime,
                    "sha1": _sha1(jar) if stat.st_size <= MAX_HASH_BYTES else "",
                    "note": entry.get("note", "") if entry else "No signature match",
                },
                tags=["mod"] + (["flagged"] if entry else []),
            )
        )

    # Versions that are not plain vanilla point at an injected client.
    versions = mc / "versions"
    custom = []
    if versions.is_dir():
        for child in versions.iterdir():
            if child.is_dir() and child.name.lower() not in ("1.8.9", "1.21", "latest-release", "latest-snapshot"):
                jar = child / (child.name + ".jar")
                if jar.is_file():
                    custom.append(child.name)
    if custom:
        out.append(
            Finding(
                module="mods",
                title="%d non-standard version folders" % len(custom),
                detail=", ".join(custom[:12]),
                severity=WARNING,
                category="tools",
                evidence={"versions": custom[:50]},
                tags=["version"],
            )
        )

    out.append(
        Finding(
            module="mods",
            title="%d mod jars, %d flagged" % (len(jars), flagged),
            detail=str(mods_dir),
            severity=CLEAN if flagged == 0 else DETECTED,
            category="tools",
            evidence={"jars": len(jars), "flagged": flagged},
        )
    )
    return out
