"""Load and match the signature database."""
from __future__ import annotations

import json
import re
from pathlib import Path

from .config import DATA_DIR, ScanContext

_CACHE: dict | None = None


def _empty() -> dict:
    return {
        "version": "0.0.0",
        "processes": [],
        "memory_strings": [],
        "mods": [],
        "services": [],
        "paths": [],
    }


def load(path: Path | None = None) -> dict:
    global _CACHE
    if _CACHE is not None and path is None:
        return _CACHE
    target = path or (DATA_DIR / "signatures.json")
    data = _empty()
    try:
        with open(target, "r", encoding="utf-8") as fh:
            loaded = json.load(fh)
        for key, value in loaded.items():
            if isinstance(value, (list, str)):
                data[key] = value
            else:
                data[key] = value
    except (OSError, ValueError):
        data["loadError"] = str(target)
    if path is None:
        _CACHE = data
    return data


def reload(path: Path | None = None) -> dict:
    global _CACHE
    _CACHE = None
    return load(path)


def _entries(sigs: dict, key: str) -> list:
    value = sigs.get(key)
    return value if isinstance(value, list) else []


def match_name(name: str, sigs: dict, key: str = "processes") -> dict | None:
    """First signature whose match string appears in the name, lowercased."""
    haystack = (name or "").lower()
    if not haystack:
        return None
    for entry in _entries(sigs, key):
        needle = str(entry.get("match", "")).lower()
        if needle and needle in haystack:
            return entry
    return None


def match_exact(name: str, sigs: dict, key: str) -> dict | None:
    wanted = (name or "").lower()
    for entry in _entries(sigs, key):
        if str(entry.get("match", "")).lower() == wanted:
            return entry
    return None


def match_web(text: str, sigs: dict, key: str = "processes") -> dict | None:
    """Match inside a URL, a log line or a page title.

    Free text has far more accidental collisions than a file name, so the
    needle has to stand as its own token: "flare" must not fire on
    "cloudflare". A signature can opt out with "loose": true.
    """
    haystack = (text or "").lower()
    if not haystack:
        return None
    for entry in _entries(sigs, key):
        needle = str(entry.get("match", "")).lower()
        if not needle:
            continue
        if entry.get("loose"):
            if needle in haystack:
                return entry
            continue
        # Only the left edge is guarded: "flare" must not fire inside
        # "cloudflare", but it should still fire on "flareclient".
        pattern = r"(?<![a-z0-9])" + re.escape(needle)
        if re.search(pattern, haystack):
            return entry
    return None


def all_matches(name: str, sigs: dict, key: str = "processes") -> list:
    haystack = (name or "").lower()
    out = []
    for entry in _entries(sigs, key):
        needle = str(entry.get("match", "")).lower()
        if needle and needle in haystack:
            out.append(entry)
    return out


def memory_patterns(sigs: dict) -> list:
    """(bytes_pattern, signature entry) pairs for the memory scanner."""
    out = []
    for entry in _entries(sigs, "memory_strings"):
        needle = str(entry.get("match", ""))
        if not needle:
            continue
        out.append((needle.encode("utf-8", "ignore"), entry))
        out.append((needle.encode("utf-16-le", "ignore"), entry))
    return out


def service_signature(name: str, sigs: dict) -> dict | None:
    return match_exact(name, sigs, "services")


def path_signature(path: str, sigs: dict) -> dict | None:
    return match_name(path, sigs, "paths")
