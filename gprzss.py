#!/usr/bin/env python3
"""GprzSS: a screenshare scanner for Minecraft servers.

GprzSS asks Windows for Administrator on launch, because the memory scan and
half the registry checks need it:

    python gprzss.py

Then open the printed address. Use --no-open to keep the browser shut, --scan to
print a markdown report to stdout and exit, --no-elevate to skip the UAC prompt.
"""
from __future__ import annotations

import argparse
import sys
import time


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="GprzSS screenshare scanner")
    parser.add_argument("--port", type=int, default=8765, help="port for the local UI (default 8765)")
    parser.add_argument("--no-open", action="store_true", help="do not open a browser window")
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    parser.add_argument("--scan", action="store_true", help="run one scan, print the report, exit")
    parser.add_argument("--json", action="store_true", help="with --scan, print JSON instead of markdown")
    parser.add_argument("--no-elevate", action="store_true", help="never ask Windows for elevation")
    parser.add_argument("--elevated", action="store_true", help="internal: this copy is the elevated relaunch")
    args = parser.parse_args(argv)

    from core import elevate

    outcome = elevate.ensure_admin(argv)
    if outcome == elevate.RELAUNCHED:
        # The elevated copy owns the run now; this one is done.
        return 0
    if outcome == elevate.DECLINED:
        print(
            "Administrator was declined, so the memory scan and the registry checks will report as skipped.",
            file=sys.stderr,
        )

    if args.scan:
        from core.scan import ScanSession
        import modules
        from core import signatures
        from core.config import ScanContext

        session = ScanSession(id="cli")
        sigs = signatures.load()
        ctx = ScanContext(
            signatures=sigs,
            progress=lambda key, msg, pct=-1.0: print("[" + key + "] " + msg, file=sys.stderr),
            cancel=session.stopped,
        )
        started = time.time()
        modules.run_all(ctx)
        session.findings = ctx.findings
        session.finished_at = time.time()
        session.state = "done"
        if args.json:
            import json

            print(json.dumps(session.to_dict(), indent=2))
        else:
            print(session.markdown())
        print("\nscan took %.1fs" % (time.time() - started), file=sys.stderr)
        return 0

    from core.server import serve

    serve(port=args.port, open_browser=not args.no_open, host=args.host)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
