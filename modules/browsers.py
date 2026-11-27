"""Browser history and downloads, matched against the signature database."""
from __future__ import annotations

import os
import shutil
import sqlite3
import tempfile
import time
from pathlib import Path

from core import signatures
from core.config import user_dirs
from core.finding import Finding, INFO, WARNING

BROWSERS = {
    "Chrome": ("Google", "Chrome", "User Data", "History"),
    "Edge": ("Microsoft", "Edge", "User Data", "History"),
    "Brave": ("BraveSoftware", "Brave-Browser", "User Data", "History"),
    "Opera": ("Opera Software", "Opera Stable", "History", ""),
}

MAX_ROWS = 4000


def _candidate_profiles(dirs: dict) -> list:
    out = []
    for label, parts in BROWSERS.items():
        if parts[3]:
            base = dirs["local"].joinpath(parts[0], parts[1], parts[2])
        else:
            base = dirs["appdata"].joinpath(parts[0], parts[1])
        if not base.is_dir():
            continue
        for profile in sorted(base.glob("Default")) + sorted(base.glob("Profile *")):
            history = profile / parts[3] if parts[3] else profile / "History"
            if history.is_file():
                out.append((label, profile.name, history))
    firefox = dirs["appdata"] / "Mozilla" / "Firefox" / "Profiles"
    if firefox.is_dir():
        for profile in firefox.glob("*"):
            history = profile / "places.sqlite"
            if history.is_file():
                out.append(("Firefox", profile.name, history))
    return out


def _query(history_path: Path) -> list:
    """Copy the (locked) database, then read urls and downloads."""
    rows = []
    temp_dir = tempfile.mkdtemp(prefix="gprzss-browser-")
    copy = os.path.join(temp_dir, "history.sqlite")
    try:
        shutil.copy2(history_path, copy)
        # WAL/SHM carry the newest rows; copy them alongside when present.
        for suffix in ("-wal", "-shm"):
            src = Path(str(history_path) + suffix)
            if src.exists():
                shutil.copy2(src, copy + suffix)
        conn = sqlite3.connect(copy, timeout=5)
        try:
            cur = conn.cursor()
            is_firefox = "places" in str(history_path).lower()
            if is_firefox:
                cur.execute(
                    "SELECT url, title, last_visit_date FROM moz_places "
                    "WHERE url IS NOT NULL ORDER BY last_visit_date DESC LIMIT ?",
                    (MAX_ROWS,),
                )
                for url, title, ts in cur.fetchall():
                    rows.append(
                        {
                            "url": url or "",
                            "title": title or "",
                            "when": (ts or 0) / 1e6,
                            "kind": "visit",
                        }
                    )
            else:
                cur.execute(
                    "SELECT url, title, last_visit_time FROM urls "
                    "ORDER BY last_visit_time DESC LIMIT ?",
                    (MAX_ROWS,),
                )
                for url, title, ts in cur.fetchall():
                    rows.append(
                        {
                            "url": url or "",
                            "title": title or "",
                            "when": ((ts or 0) / 1e6) - 11644473600,
                            "kind": "visit",
                        }
                    )
                try:
                    cur.execute(
                        "SELECT target_path, tab_url, start_time FROM downloads "
                        "ORDER BY start_time DESC LIMIT 500"
                    )
                    for target, tab_url, ts in cur.fetchall():
                        rows.append(
                            {
                                "url": tab_url or "",
                                "title": target or "",
                                "when": ((ts or 0) / 1e6) - 11644473600,
                                "kind": "download",
                            }
                        )
                except sqlite3.Error:
                    pass
        finally:
            conn.close()
    except (sqlite3.Error, OSError):
        pass
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
    return rows


def run(ctx) -> list:
    out: list = []
    dirs = user_dirs()
    profiles = _candidate_profiles(dirs)
    if not profiles:
        out.append(
            Finding(
                module="browsers",
                title="No browser history found",
                detail="Chrome, Edge, Brave, Opera and Firefox profiles were all checked",
                severity=INFO,
                category="file_activity",
                tags=["precondition"],
            )
        )
        return out

    total = 0
    flagged = 0
    for label, profile, path in profiles:
        if ctx.stopped():
            break
        ctx.emit("browsers", "reading " + label + " (" + profile + ")", -1)
        rows = _query(path)
        total += len(rows)
        for row in rows:
            haystack = (row["url"] + " " + row["title"]).lower()
            hit = signatures.match_web(haystack, ctx.signatures, "processes")
            hits = [hit] if hit else []
            if not hits:
                continue
            flagged += 1
            entry = hits[0]
            out.append(
                Finding(
                    module="browsers",
                    title=str(entry.get("name", "")) + " in " + label + " " + row["kind"] + " history",
                    detail=row["url"][:220] or row["title"][:220],
                    severity=WARNING if entry.get("kind") != "client" else "detected",
                    category="file_activity",
                    signature=str(entry.get("match", "")),
                    evidence={
                        "browser": label,
                        "profile": profile,
                        "url": row["url"][:500],
                        "title": row["title"][:300],
                        "when": row["when"],
                        "kind": row["kind"],
                    },
                    tags=["browser", label.lower()],
                )
            )

    out.append(
        Finding(
            module="browsers",
            title="%d history rows across %d profiles, %d matched" % (total, len(profiles), flagged),
            detail="Downloads straight to a client site are worth a second look",
            severity=INFO if flagged == 0 else WARNING,
            category="file_activity",
            evidence={"rows": total, "profiles": len(profiles), "flagged": flagged},
        )
    )
    return out
