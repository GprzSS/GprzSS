"""One scan run: its thread, its progress, its findings and its report."""
from __future__ import annotations

import json
import platform
import threading
import time
import traceback
import uuid
from dataclasses import dataclass, field

import modules
from core import signatures as signature_store
from core.config import APP_NAME, VERSION, ScanContext
from core.finding import DETECTED, WARNING, CLEAN, sort_findings

STATE_IDLE = "idle"
STATE_RUNNING = "running"
STATE_DONE = "done"
STATE_FAILED = "failed"


@dataclass
class ScanSession:
    id: str
    started_at: float = field(default_factory=time.time)
    finished_at: float = 0.0
    state: str = STATE_IDLE
    current_module: str = ""
    current_label: str = ""
    message: str = ""
    progress: float = 0.0
    findings: list = field(default_factory=list)
    error: str = ""
    options: dict = field(default_factory=dict)
    _cancelled: bool = False
    _lock: object = field(default_factory=threading.Lock, repr=False)

    # ---- lifecycle -------------------------------------------------------
    def cancel(self) -> None:
        self._cancelled = True

    def stopped(self) -> bool:
        return self._cancelled

    def on_progress(self, module_key: str, message: str, pct: float = -1.0) -> None:
        with self._lock:
            self.message = message
            if module_key != self.current_module:
                self.current_module = module_key
                keys = [m[0] for m in modules.MODULES]
                index = keys.index(module_key) if module_key in keys else 0
                total = len(keys) or 1
                self.current_label = next(
                    (m[1] for m in modules.MODULES if m[0] == module_key), module_key
                )
                base = (index / float(total)) * 100.0
                self.progress = min(99.0, base + (pct / 100.0) * (100.0 / total)) if pct >= 0 else base
            elif pct >= 0:
                keys = [m[0] for m in modules.MODULES]
                index = keys.index(module_key) if module_key in keys else 0
                total = len(keys) or 1
                base = (index / float(total)) * 100.0
                self.progress = min(99.0, base + (pct / 100.0) * (100.0 / total))

    # ---- reporting -------------------------------------------------------
    def counts(self) -> dict:
        counts = {CLEAN: 0, "info": 0, WARNING: 0, DETECTED: 0}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def verdict(self) -> str:
        counts = self.counts()
        if counts.get(DETECTED, 0) > 0:
            return DETECTED
        if counts.get(WARNING, 0) > 0:
            return WARNING
        return CLEAN

    def to_dict(self, include_findings: bool = True) -> dict:
        counts = self.counts()
        payload = {
            "id": self.id,
            "state": self.state,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "elapsed": round((self.finished_at or time.time()) - self.started_at, 1),
            "module": self.current_module,
            "moduleLabel": self.current_label,
            "message": self.message,
            "progress": round(self.progress, 1),
            "counts": counts,
            "verdict": self.verdict(),
            "error": self.error,
            "modules": [
                {"key": k, "label": label, "section": section}
                for k, label, section, _w in modules.MODULES
            ],
        }
        if include_findings:
            payload["findings"] = [f.to_dict() for f in self.findings]
        return payload

    def markdown(self) -> str:
        counts = self.counts()
        verdict = self.verdict().upper()
        lines = [
            "# " + APP_NAME + " scan report",
            "",
            "- Verdict: **" + verdict + "**",
            "- Machine: " + platform.node() + " (" + platform.platform() + ")",
            "- Started: " + time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.started_at)),
            "- Finished: " + time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.finished_at or time.time())),
            "- Detected: " + str(counts.get(DETECTED, 0))
            + "  Warnings: " + str(counts.get(WARNING, 0))
            + "  Clean: " + str(counts.get(CLEAN, 0)),
            "",
        ]
        sections = {}
        for finding in sort_findings(self.findings):
            sections.setdefault(finding.category, []).append(finding)
        order = ["suspicious", "file_activity", "system", "accounts", "tools", "overview", "general"]
        titles = {
            "suspicious": "Suspicious Entries",
            "file_activity": "File Activity",
            "system": "System",
            "accounts": "Accounts",
            "tools": "Minecraft",
            "overview": "Overview",
            "general": "Other",
        }
        for key in order:
            group = sections.get(key)
            if not group:
                continue
            lines.append("## " + titles.get(key, key.title()))
            lines.append("")
            for finding in group:
                badge = finding.severity.upper()
                lines.append("- **[" + badge + "]** " + finding.title)
                if finding.detail:
                    lines.append("  - " + finding.detail.replace("\n", " ")[:400])
                if finding.signature:
                    lines.append("  - signature: " + finding.signature)
            lines.append("")
        lines.append("---")
        lines.append("Generated by " + APP_NAME + " " + VERSION)
        return "\n".join(lines)


class ScanManager:
    """Keeps every scan session, one at a time."""

    def __init__(self) -> None:
        self.sessions: dict = {}
        self.current: ScanSession | None = None
        self._lock = threading.Lock()

    def start(self, options: dict | None = None) -> ScanSession:
        session = ScanSession(id="scan_" + uuid.uuid4().hex[:10], options=options or {})
        self.sessions[session.id] = session
        with self._lock:
            self.current = session
        thread = threading.Thread(target=self._run, args=(session,), daemon=True)
        thread.start()
        return session

    def _run(self, session: ScanSession) -> None:
        session.state = STATE_RUNNING
        try:
            sigs = signature_store.load()
            ctx = ScanContext(
                signatures=sigs,
                options=session.options,
                progress=session.on_progress,
                cancel=session.stopped,
            )
            # Share the live list so the UI fills in as each module finishes,
            # instead of staying empty until the whole scan ends.
            session.findings = ctx.findings
            modules.run_all(ctx)
            session.state = STATE_DONE
            session.progress = 100.0
            session.message = "Scan complete"
        except Exception as exc:
            session.state = STATE_FAILED
            session.error = str(exc)
            session.message = "Scan failed"
            traceback.print_exc()
        finally:
            session.finished_at = time.time()

    def get(self, scan_id: str) -> ScanSession | None:
        return self.sessions.get(scan_id)

    def latest(self) -> ScanSession | None:
        return self.current
