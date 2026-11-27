# GprzSS

Windows screenshare scanner for Minecraft: Python 3.10+ stdlib only, JSON API served on 127.0.0.1, single-page web UI.

## Status (Updated 2026-11-27)

Live at https://github.com/GprzSS/GprzSS (public, MIT). Pushes to `main` run the test job; a `v*` tag runs build.ps1 and attaches `dist/GprzSS.exe` to the release. v1.0.0 shipped 2026-11-27, v1.1.0 adds the JDK finder and self-elevation, v1.1.1 strips every comment from the tree.
Works: 12 modules (system, processes, memory, prefetch, amcache, bam, usn, browsers, files, services, accounts, mods), GUI, markdown and JSON export, 60 tests pass, `dist\GprzSS.exe` builds via PyInstaller.
`core/java.py` finds the game under any JDK (Zulu, Temurin, Oracle, Corretto, Liberica, Semeru, GraalVM) by command-line markers, window title, or a heap over 300 MB, and names the runtime the way Task Manager does; a dedicated server jar is labelled a server, not the client.
GprzSS self-elevates on every launch through `core/elevate.py`; `--no-elevate` skips it, which is what tests and CI use.
`tools/strip_comments.py` removed the comments: tokenize for Python (keeps shebangs, `noqa`, `type:`, `pragma`, `pylint:`), a block scanner for CSS/JS/HTML. Docstrings stayed, and the suite still passes.
Open: a protected process reports "unreadable" rather than clean. Nothing is code-signed, so SmartScreen warns on first run. Pushing a workflow file from here needs the `workflow` token scope: `gh auth refresh -h github.com -s workflow`.

## Run

`python gprzss.py` opens the UI at http://127.0.0.1:8765. `--scan` prints a markdown report to stdout, `--scan --json` the raw session. Run elevated for prefetch, amcache, BAM and USN; without admin those modules report skipped, not clean.

Tests: `python -m pytest -q`. Build: `powershell -ExecutionPolicy Bypass -File build.ps1`.

## Map

- `gprzss.py` — CLI entry and argument parsing
- `core/scan.py` — ScanSession, worker thread, report rendering
- `core/server.py` — HTTP server, `/api/` routes, static UI
- `core/winapi.py` — ctypes bindings: process snapshot, modules, window titles, exe product names, ReadProcessMemory, UAC relaunch
- `core/java.py` — which JVM is the game, which JDK hosts it
- `core/elevate.py` — the UAC handoff and its `--elevated` loop guard
- `core/finding.py`, `core/signatures.py`, `core/config.py`
- `modules/__init__.py` — MODULES list; a module is a dict with key, label, section, run
- `data/signatures.json` — cheat-client and injector signatures
- `ui/` — index.html, style.css, app.js

## Decisions

- Stdlib only. No pip deps at runtime, so the exe is one file and no environment can break it.
- Signatures live in JSON so new entries need no code change.
- A module returns findings, never raises: an unreadable artifact is an "info" finding with the reason, so a clean verdict is never a false clean.
- PyInstaller onefile with `--add-data ui;ui` and `--add-data data;data`; `dist/` and `build/` are gitignored, the exe ships as a release asset.
