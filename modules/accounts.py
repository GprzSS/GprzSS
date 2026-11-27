"""Windows accounts and Minecraft launcher profiles on this machine."""
from __future__ import annotations

import json
import os
import subprocess

from core.config import user_dirs
from core.finding import Finding, INFO, WARNING


def _local_users() -> list:
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command",
             "Get-LocalUser | Select-Object Name,Enabled,LastLogon | ConvertTo-Json -Compress"],
            capture_output=True,
            text=True,
            timeout=25,
            creationflags=0x08000000,
        ).stdout.strip()
        data = json.loads(out) if out else []
        return data if isinstance(data, list) else [data]
    except Exception:
        return []


def _launcher_profiles() -> list:
    dirs = user_dirs()
    path = dirs["minecraft"] / "launcher_profiles.json"
    out = []
    if not path.is_file():
        return out
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, ValueError):
        return out
    for key, profile in (data.get("profiles") or {}).items():
        if not isinstance(profile, dict):
            continue
        out.append(
            {
                "id": key,
                "name": profile.get("name") or key,
                "type": profile.get("type") or "",
                "last_used": profile.get("lastUsed") or "",
                "game_dir": profile.get("gameDir") or "",
                "java_args": profile.get("javaArgs") or "",
                "last_version": profile.get("lastVersionId") or "",
            }
        )
    return out


def run(ctx) -> list:
    out: list = []
    users = _local_users()
    for user in users:
        out.append(
            Finding(
                module="accounts",
                title=str(user.get("Name", "unknown")) + (" (enabled)" if user.get("Enabled") else " (disabled)"),
                detail="Last logon: " + str(user.get("LastLogon") or "never"),
                severity=INFO,
                category="accounts",
                evidence=user,
                tags=["windows-account"],
            )
        )

    profiles = _launcher_profiles()
    for profile in profiles:
        args = str(profile.get("java_args") or "")
        suspicious = any(token in args.lower() for token in ("javaagent", "-noverify", "tweakclass"))
        out.append(
            Finding(
                module="accounts",
                title="Launcher profile: " + str(profile.get("name")),
                detail=(profile.get("last_version") or "") + "  " + (profile.get("game_dir") or ""),
                severity=WARNING if suspicious else INFO,
                category="accounts",
                evidence=profile,
                tags=["minecraft-profile"] + (["injection-args"] if suspicious else []),
            )
        )

    if not profiles:
        out.append(
            Finding(
                module="accounts",
                title="No Minecraft launcher profiles",
                detail="launcher_profiles.json was not found, so no launcher account data is available",
                severity=INFO,
                category="accounts",
            )
        )
    return out
