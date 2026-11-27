# GprzSS

A screenshare scanner for Minecraft servers. One click walks the machine, then
gives you a report you can read out loud on a call and paste into Discord.

![GprzSS overview](docs/screenshot-overview.png)

## What it checks

| Module | What it reads | Why it matters |
| --- | --- | --- |
| Running processes | Process list, image paths, command lines | A client left open under its own name |
| Java runtime finder | Every `java.exe` / `javaw.exe`, its JDK and its window title | Finds the game under Zulu, Temurin, Oracle, Corretto, anything, and names that runtime |
| JVM memory scan | The heap of the running game | Catches a client after its file is renamed or deleted |
| Prefetch history | `C:\Windows\Prefetch\*.pf` | Proves what ran, including files that no longer exist |
| Amcache | `Amcache.hve` | Executables that ran, with first-seen timestamps |
| Execution history | BAM registry keys | Kernel-recorded last run time per binary |
| Deleted executables | The NTFS change journal | A file deleted seconds after it ran |
| Browser artefacts | Chrome, Edge, Brave, Opera, Firefox history and downloads | How the client got onto the machine |
| Filesystem traces | Recycle bin, Temp, Downloads, `latest.log` | Where a dropped client is left sitting |
| Services and drivers | Service list, driver list | Telemetry services turned off to hide a cleanup |
| Accounts | Local users, Minecraft launcher profiles | Alt accounts and injected launch arguments |
| Minecraft install | `mods`, `versions` | A client jar sitting in the class path |

Each check returns findings with a severity: **detected**, **warning**, **clean**
or **info**. The report verdict is the worst one present.

## Requirements

- Windows 10 or 11
- Python 3.10 or newer (3.12 recommended)
- No third-party packages. Standard library only.

## Administrator, automatically

GprzSS asks Windows for elevation every time it starts, so there is no
right-click step to forget. If the UAC prompt is declined it still runs, and the
report says which checks were skipped instead of pretending they passed.
`--no-elevate` turns the prompt off, which is what CI and the tests use.

## Run it

```powershell
python gprzss.py
```

Then open http://127.0.0.1:8765 (it opens on its own). Press **Run Scan**.

It elevates itself, so the memory scan, Prefetch, Amcache and the change
journal are readable without you doing anything. If UAC is declined, those
modules report the reason rather than a clean result.

### Headless

```powershell
python gprzss.py --scan                 # markdown report to stdout
python gprzss.py --scan --json          # the same scan as JSON
```

### Build a single exe

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
```

That produces `dist\GprzSS.exe`. Right click, **Run as administrator**.

## Adding your own signatures

`data/signatures.json` is read at scan time, so a new entry is live on the next
scan with no code change.

```json
{
  "processes": [
    { "match": "yourclient", "name": "YourClient", "severity": "detected", "kind": "client", "note": "seen on your server" }
  ],
  "memory_strings": [
    { "match": "com.yourclient", "name": "YourClient", "severity": "detected" }
  ]
}
```

- `processes` is matched against process names, file names, prefetch names and
  Amcache paths. A substring match, case insensitive.
- `memory_strings` is matched against JVM memory as ASCII and UTF-16, and
  against browser history as whole tokens.
- Set `"loose": true` on a short needle that should match inside a longer word.

Keep needles specific. `flare` is safe because matching requires the needle to
start a token, so `cloudflare.com` does not trip it, but `client` would match
half the internet.

## Layout

```
gprzss.py            entry point, CLI and server
core/
  winapi.py          ctypes wrappers: process list, modules, window titles, ReadProcessMemory
  java.py            finds the game under any installed JDK
  elevate.py         the UAC handoff
  signatures.py      signature loading and matching
  scan.py            the scan session, its thread, its report
  server.py          local HTTP server and JSON API
modules/             one file per check, each exports run(ctx) -> list[Finding]
ui/                  the interface: index.html, style.css, app.js
data/signatures.json the signature database
tests/               unittest suite, no external dependencies
```

## Tests

```powershell
python -m unittest discover -s tests
```

## Limits worth knowing

- The memory scan reads up to 512 MB of the JVM heap by default, with a 90
  second deadline, whichever comes first. Both are options in the scan request.
- The game is found by its command line, its window title, or a heap over
  300 MB. A dedicated server jar is reported as a server, never as the client.
- A client that unpacks itself only while the game is closed leaves nothing in
  memory. That is what the disk checks are for.
- Prefetch can be disabled at the OS level, and the change journal can be
  deleted. Both are reported as `warning`, never as `clean`.

## Credit

The approach follows the tools the Minecraft screen-share community already
uses. In particular the JVM string scanning idea comes from
[@p1aegg/javaw](https://github.com/p1aegg/javaw), and the launcher-plus-scripts
shape from [@p1aegg/SSTool](https://github.com/p1aegg/SSTool) and
[@p1aegg/powershell](https://github.com/p1aegg/powershell). The checks and the
reports here are written from scratch.

Layout and colour language take cues from detect.ac and echo.ac, without
copying either.

## License

MIT. See [LICENSE](LICENSE).
