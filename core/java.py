r"""Which running process is Minecraft, and which Java runtime hosts it.

Task Manager groups the game under the runtime that runs it ("Zulu Platform x64
Architecture" with Minecraft underneath), and a scan has to work the same way:
find the game whatever JDK the player installed, name that JDK in the report,
and hand its pid to the memory module.

Signals, in order of trust:

1. the command line mentions the client, a mod loader or a known launcher
2. the process owns a window titled "Minecraft* 1.21.11 - Multiplayer"
3. a java process with a heap this big is the game even if the launcher hid both

A server jar is none of those. A path is not a command line, so "D:\minecraft
\servers\server.jar" must not read as the client.
"""
from __future__ import annotations

import json
import subprocess

from core import winapi

JAVA_NAMES = {"javaw.exe", "java.exe"}
GAME_EXE_NAMES = {"minecraft.windows.exe"}
LAUNCHER_NAMES = {"minecraftlauncher.exe", "minecraftlauncher2.exe"}

# Only need the client's own markers, never the bare word "minecraft", because
# that word turns up in file paths of servers, plugins and dev projects.
GAME_TOKENS = (
    "net.minecraft.client",
    "minecraft.client.main",
    "mojangtricks",
    "fabric-loader",
    "quilt-loader",
    "net.fabricmc",
    "net.minecraftforge",
    "cpw.mods",
    "optifine",
    "--gamedir",
    "lunarclient",
    "badlion",
    "labymod",
    "feather",
)

# A dedicated server is a JVM with the game's jar but no game window.
SERVER_TOKENS = ("--nogui", "server.jar", "-jar server")

# Window titles the game gives itself, lowercased.
TITLE_PREFIXES = ("minecraft", "lunar client", "badlion client", "feather", "labymod")

# A java process this large without a telling command line is worth reading
# anyway: a stock server jar does not sit at half a gigabyte of heap.
PROBABLE_GAME_BYTES = 300 * 1024 * 1024

# Path or product-name fragment -> the name Task Manager would show.
RUNTIME_VENDORS = (
    ("zulu", "Zulu Platform"),
    ("azul", "Azul Zulu"),
    ("temurin", "Eclipse Temurin"),
    ("adoptium", "Eclipse Temurin"),
    ("adoptopenjdk", "AdoptOpenJDK"),
    ("corretto", "Amazon Corretto"),
    ("liberica", "BellSoft Liberica"),
    ("semeru", "IBM Semeru"),
    ("graalvm", "GraalVM"),
    ("microsoft", "Microsoft OpenJDK"),
    ("oracle", "Oracle Java"),
    ("openjdk", "OpenJDK"),
)

# Version resources that say nothing useful about the runtime.
GENERIC_PRODUCTS = {
    "java(tm) platform se binary",
    "openjdk platform binary",
    "java",
    "javaw",
    "javaw.exe",
    "microsoft windows operating system",
}

CREATE_NO_WINDOW = 0x08000000


def is_java_process(name: str) -> bool:
    """True for the process names a Minecraft JVM can appear under."""
    low = (name or "").strip().lower()
    return low in JAVA_NAMES or low in GAME_EXE_NAMES


def is_launcher(name: str) -> bool:
    return (name or "").strip().lower() in LAUNCHER_NAMES


def looks_like_command(command: str) -> bool:
    low = (command or "").lower()
    return any(token in low for token in GAME_TOKENS)


def looks_like_title(title: str) -> bool:
    low = (title or "").strip().lower()
    return any(low.startswith(prefix) for prefix in TITLE_PREFIXES)


def looks_like_game(command: str = "", title: str = "") -> bool:
    """True when the command line or the window title says this is the client."""
    return looks_like_command(command) or looks_like_title(title)


def is_server(command: str) -> bool:
    """A dedicated server, which runs the game's jar but is not the game."""
    low = (command or "").lower()
    return any(token in low for token in SERVER_TOKENS)


def runtime_label(path: str = "", product: str = "") -> str:
    """Task-Manager-style name for the Java runtime running a process."""
    prod = (product or "").strip()
    if prod and prod.lower() not in GENERIC_PRODUCTS:
        return prod
    low = (path or "").lower()
    for needle, label in RUNTIME_VENDORS:
        if needle in low:
            return label
    return prod or "Java"


def classify(name: str, command: str = "", title: str = "", size: int = 0) -> tuple:
    """(is_game, why) for one process. why is empty when it is not the client."""
    low = (name or "").strip().lower()
    if low in GAME_EXE_NAMES:
        return True, "game executable"
    if low not in JAVA_NAMES:
        return False, ""
    if is_server(command):
        return False, ""
    if looks_like_command(command):
        return True, "command line"
    if looks_like_title(title):
        return True, "window title"
    if size >= PROBABLE_GAME_BYTES:
        return True, "heap size"
    return False, ""


def command_lines() -> dict:
    """pid -> command line for every java process, in one CIM query.

    One query for the whole list, because a screenshare has a clock on it and
    powershell takes a third of a second per spawn.
    """
    script = (
        "Get-CimInstance Win32_Process "
        "-Filter \"Name='java.exe' OR Name='javaw.exe'\" "
        "| Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress"
    )
    try:
        filled = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            timeout=20,
            creationflags=CREATE_NO_WINDOW,
        ).stdout.strip()
    except Exception:
        return {}
    if not filled:
        return {}
    try:
        rows = json.loads(filled)
    except ValueError:
        return {}
    if isinstance(rows, dict):
        rows = [rows]
    out = {}
    for row in rows or []:
        try:
            out[int(row.get("ProcessId"))] = str(row.get("CommandLine") or "")
        except (TypeError, ValueError, AttributeError):
            continue
    return out


def command_line(pid: int) -> str:
    """Command line of one pid, for a module that already knows the pid."""
    return command_lines().get(int(pid), "")


def summarise(path: str = "", product: str = "") -> str:
    """Short label for a JVM in one line, safe to put in a report."""
    return runtime_label(path, product)


def discover(procs=None, titles=None, details=None) -> list:
    """Every java process on the machine, with its JDK and whether it is the client.

    procs, titles and details can be passed in, which is how the tests drive
    this on a machine with no Minecraft running.
    """
    procs = winapi.list_processes() if procs is None else procs
    titles = winapi.window_titles() if titles is None else titles
    candidates = [
        proc for proc in procs if is_java_process(proc.get("name")) or is_launcher(proc.get("name"))
    ]
    if not candidates:
        return []

    if details is None:
        commands = command_lines()
        details = {}
        for proc in candidates:
            pid = int(proc["pid"])
            handle = winapi.open_process(pid)
            path = winapi.process_path(handle) if handle else ""
            size = winapi.working_set_size(handle) if handle else 0
            if handle:
                winapi.close_handle(handle)
            details[pid] = {"path": path, "size": size, "command": commands.get(pid, "")}

    out = []
    for proc in candidates:
        pid = int(proc["pid"])
        info = details.get(pid) or {}
        name = proc.get("name") or ""
        path = info.get("path", "") or ""
        command = info.get("command", "") or ""
        size = int(info.get("size", 0) or 0)
        title = titles.get(pid, "") or ""
        is_game, why = classify(name, command, title, size)
        out.append(
            {
                "pid": pid,
                "ppid": int(proc.get("ppid", 0) or 0),
                "name": name,
                "path": path,
                "command": command,
                "title": title,
                "size": size,
                "runtime": runtime_label(path, winapi.product_name(path) if path else ""),
                "is_game": is_game,
                "why": why,
                "launcher": is_launcher(name),
                "server": is_server(command),
            }
        )
    return out


def games(procs=None, titles=None, details=None) -> list:
    """Only the processes that are the client, launchers excluded, biggest first.

    Biggest first because the memory module reads them in this order, and the
    real game is the one with the heap.
    """
    found = [
        proc
        for proc in discover(procs=procs, titles=titles, details=details)
        if proc["is_game"] and not proc["launcher"]
    ]
    return sorted(found, key=lambda proc: -proc["size"])
