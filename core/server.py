"""A local HTTP server that serves the UI and the scan API."""
from __future__ import annotations

import json
import mimetypes
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from core import signatures as signature_store
from core.config import APP_NAME, UI_DIR, VERSION
from core.scan import ScanManager


def make_handler(manager: ScanManager):
    class Handler(BaseHTTPRequestHandler):
        server_version = APP_NAME + "/" + VERSION

        def log_message(self, fmt, *args):  # keep the console readable
            pass

        # -- helpers ---------------------------------------------------
        def _send(self, code: int, body: bytes, content_type: str, extra: dict | None = None):
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, payload, code: int = 200):
            self._send(code, json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8")

        def _error(self, code: int, message: str):
            self._json({"error": message}, code)

        # -- routes ----------------------------------------------------
        def do_GET(self):
            parsed = urlparse(self.path)
            path = parsed.path

            if path in ("/", "/index.html"):
                return self._serve_static(UI_DIR / "index.html")
            if path.startswith("/ui/"):
                return self._serve_static(UI_DIR / path[4:].replace("/", "\\"))
            if path == "/api/version":
                return self._json({"name": APP_NAME, "version": VERSION})
            if path == "/api/signatures":
                return self._json(signature_store.load())
            if path == "/api/latest":
                session = manager.latest()
                return self._json(session.to_dict() if session else {"state": "idle"})
            if path.startswith("/api/scan/"):
                scan_id = path[len("/api/scan/"):]
                session = manager.get(scan_id)
                if not session:
                    return self._error(404, "unknown scan")
                return self._json(session.to_dict())
            if path.startswith("/api/report/"):
                rest = path[len("/api/report/"):]
                scan_id, _, fmt = rest.partition(".")
                session = manager.get(scan_id)
                if not session:
                    return self._error(404, "unknown scan")
                if fmt == "md":
                    body = session.markdown().encode("utf-8")
                    return self._send(
                        200,
                        body,
                        "text/markdown; charset=utf-8",
                        {"Content-Disposition": 'attachment; filename="' + scan_id + '.md"'},
                    )
                return self._json(session.to_dict())
            return self._error(404, "not found")

        def do_POST(self):
            parsed = urlparse(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b"{}"
            try:
                payload = json.loads(body or b"{}")
            except ValueError:
                payload = {}

            if parsed.path == "/api/scan":
                options = payload if isinstance(payload, dict) else {}
                session = manager.start(options)
                return self._json({"id": session.id, "state": session.state})
            if parsed.path == "/api/cancel":
                scan_id = payload.get("id", "")
                session = manager.get(scan_id)
                if not session:
                    return self._error(404, "unknown scan")
                session.cancel()
                return self._json({"cancelled": True})
            return self._error(404, "not found")

        def _serve_static(self, file_path: Path):
            try:
                resolved = Path(file_path).resolve()
                if UI_DIR.resolve() not in resolved.parents and resolved != (UI_DIR / "index.html").resolve():
                    return self._error(403, "forbidden")
                data = resolved.read_bytes()
            except (OSError, ValueError):
                return self._error(404, "not found")
            mime, _ = mimetypes.guess_type(str(resolved))
            return self._send(200, data, mime or "application/octet-stream")

    return Handler


def serve(port: int = 8765, open_browser: bool = True, host: str = "127.0.0.1"):
    manager = ScanManager()
    handler = make_handler(manager)
    server = ThreadingHTTPServer((host, port), handler)
    url = "http://" + host + ":" + str(port) + "/"
    print(APP_NAME + " " + VERSION + " listening on " + url)
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down")
    finally:
        server.server_close()
    return manager
